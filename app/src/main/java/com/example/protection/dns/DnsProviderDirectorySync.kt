package com.example.protection.dns

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Fetches the Gemini-discovered DNS provider directory from a fixed HTTPS location.
 * Gemini runs only in GitHub Actions; its API key is never shipped in this APK.
 * Remote data can change only DoT hostnames. Provider IDs and filtering capabilities remain
 * app-owned. Each proposed endpoint must pass a real DoT DNS query with TLS hostname verification.
 */
class DnsProviderDirectorySync(
    context: Context,
    private val healthMonitor: DotHealthMonitor,
    private val selector: DnsUpstreamSelector,
    private val responseCache: DnsResponseCache,
    private val clockMs: () -> Long = System::currentTimeMillis
) {
    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Call from an IO thread; network and DoT operations are synchronous. */
    fun refreshIfDue(force: Boolean = false): Boolean {
        val now = clockMs()
        val lastSuccess = prefs.getLong(KEY_LAST_SUCCESS_MS, 0L)
        val lastAttempt = prefs.getLong(KEY_LAST_ATTEMPT_MS, 0L)
        // Even emergency refreshes obey retry backoff to avoid repeated network wakeups.
        if (now - lastAttempt < RETRY_BACKOFF_MS) return false
        if (!force && now - lastSuccess < REFRESH_INTERVAL_MS) return false

        prefs.edit().putLong(KEY_LAST_ATTEMPT_MS, now).apply()
        return try {
            val parsed = parseDirectory(downloadDirectory(), now)
            val current = DnsProviders.ALL_FILTERED_PROVIDERS.associateBy { it.id }
            if (parsed.all { (id, hostname) -> current[id]?.dotHostname == hostname }) {
                // New directory metadata, same endpoints: store it without repeating DNS probes.
                prefs.edit()
                    .putString(KEY_LAST_GOOD_DIRECTORY, cachedDirectoryText)
                    .putLong(KEY_LAST_SUCCESS_MS, now)
                    .apply()
                return true
            }
            val candidates = parsed.map { (id, hostname) ->
                val base = current[id] ?: error("Unknown DNS provider: $id")
                base.copy(dotHostname = hostname)
            }

            // Validate every endpoint before accepting any part of the update.
            val changedCandidates = candidates.filter { candidate ->
                current[candidate.id]?.dotHostname != candidate.dotHostname
            }
            val validationMonitor = DotHealthMonitor(providers = changedCandidates)
            val probes = changedCandidates.map { provider ->
                val result = validationMonitor.probeProvider(provider, overrideHost = provider.dotHostname)
                check(result.succeeded) {
                    "DoT validation failed for ${provider.id}: ${result.errorMessage ?: result.errorClass}"
                }
                if (provider.safeSearchGuaranteed) {
                    check(result.safeSearchVipMatched) {
                        "SafeSearch verification failed for ${provider.id}"
                    }
                }
                result
            }

            check(DnsProviders.installHostnameOverrides(parsed)) { "Provider directory rejected" }
            val installed = DnsProviders.ALL_FILTERED_PROVIDERS
            selector.updateProviders(installed)
            healthMonitor.updateProviders(installed)
            probes.forEach(selector::recordProbeResult)
            healthMonitor.publishHealthSnapshot(selector.currentHealthSnapshot())
            responseCache.clearOnNetworkChange()
            prefs.edit()
                .putString(KEY_LAST_GOOD_DIRECTORY, cachedDirectoryText)
                .putLong(KEY_LAST_SUCCESS_MS, now)
                .apply()
            true
        } catch (_: Throwable) {
            false
        }
    }

    @Volatile
    private var cachedDirectoryText: String = ""

    private fun downloadDirectory(): String {
        val connection = (URL(DIRECTORY_URL).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            instanceFollowRedirects = false
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "Smaranam-DNS-Directory/1")
        }
        try {
            check(connection.responseCode == HttpURLConnection.HTTP_OK) {
                "Directory HTTP ${connection.responseCode}"
            }
            val declaredSize = connection.contentLengthLong
            check(declaredSize == -1L || declaredSize in 1..MAX_DIRECTORY_BYTES.toLong()) {
                "Invalid directory size"
            }
            val bytes = connection.inputStream.use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    check(total <= MAX_DIRECTORY_BYTES) { "Directory too large" }
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            check(bytes.isNotEmpty()) { "Empty DNS directory" }
            return bytes.toString(Charsets.UTF_8).also { cachedDirectoryText = it }
        } finally {
            connection.disconnect()
        }
    }

    private fun parseDirectory(text: String, nowMs: Long): Map<String, String> {
        val root = JSONObject(text)
        require(root.optInt("schemaVersion", -1) == SCHEMA_VERSION) { "Unsupported directory schema" }
        val generatedAtMs = root.optLong("generatedAtEpochMs", 0L)
        require(generatedAtMs > 0L && generatedAtMs <= nowMs + MAX_CLOCK_SKEW_MS) {
            "Invalid directory generation time"
        }
        require(nowMs - generatedAtMs <= MAX_DIRECTORY_AGE_MS) { "Directory is stale" }
        require(root.optString("model").isNotBlank()) { "Missing discovery model provenance" }

        val entries = root.optJSONArray("providers") ?: error("Missing provider list")
        require(entries.length() == REQUIRED_PROVIDER_IDS.size) { "Unexpected provider count" }
        val result = LinkedHashMap<String, String>()
        for (index in 0 until entries.length()) {
            val entry = entries.getJSONObject(index)
            val id = entry.getString("id")
            val hostname = entry.getString("dotHostname")
            val sources = entry.optJSONArray("sources") ?: error("Missing sources for $id")
            require(sources.length() > 0) { "No source links for $id" }
            require((0 until sources.length()).any { sourceIndex ->
                val source = URL(sources.getString(sourceIndex))
                source.protocol == "https" && isOfficialSource(id, source.host)
            }) { "No official source for $id" }
            require(result.put(id, hostname) == null) { "Duplicate provider ID: $id" }
        }
        require(result.keys == REQUIRED_PROVIDER_IDS) { "Provider IDs do not match app providers" }

        // Validate candidate syntax without disturbing the last-known-good runtime configuration.
        val previous = DnsProviders.ALL_FILTERED_PROVIDERS.associate { it.id to it.dotHostname }
        require(DnsProviders.installHostnameOverrides(result)) { "Hostname not allowed" }
        require(DnsProviders.installHostnameOverrides(previous)) { "Could not restore active hostnames" }
        return result
    }

    private fun isOfficialSource(id: String, host: String): Boolean {
        val normalized = host.lowercase()
        return when (id) {
            DnsProviders.CLEANBROWSING_FAMILY_ID ->
                normalized == "cleanbrowsing.org" || normalized.endsWith(".cleanbrowsing.org")
            DnsProviders.ADGUARD_FAMILY_ID ->
                normalized == "adguard.com" || normalized.endsWith(".adguard.com") ||
                    normalized == "adguard-dns.com" || normalized.endsWith(".adguard-dns.com")
            DnsProviders.CLOUDFLARE_FAMILY_ID ->
                normalized == "cloudflare.com" || normalized.endsWith(".cloudflare.com")
            else -> false
        }
    }

    companion object {
        const val DIRECTORY_URL =
            "https://raw.githubusercontent.com/shakaratmakshaktimusic-eng/smaranam/dns-provider-directory/dns-providers.json"
        private const val PREFS_NAME = "smaranam_dns_provider_directory"
        private const val KEY_LAST_GOOD_DIRECTORY = "last_good_directory"
        private const val KEY_LAST_SUCCESS_MS = "last_success_ms"
        private const val KEY_LAST_ATTEMPT_MS = "last_attempt_ms"
        private const val SCHEMA_VERSION = 1
        private const val MAX_DIRECTORY_BYTES = 32 * 1024
        private const val CONNECT_TIMEOUT_MS = 8_000
        private const val READ_TIMEOUT_MS = 12_000
        private const val RETRY_BACKOFF_MS = 6L * 60L * 60L * 1_000L
        private const val REFRESH_INTERVAL_MS = 90L * 24L * 60L * 60L * 1_000L
        private const val MAX_DIRECTORY_AGE_MS = 180L * 24L * 60L * 60L * 1_000L
        private const val MAX_CLOCK_SKEW_MS = 24L * 60L * 60L * 1_000L
        private val REQUIRED_PROVIDER_IDS = setOf(
            DnsProviders.CLEANBROWSING_FAMILY_ID,
            DnsProviders.ADGUARD_FAMILY_ID,
            DnsProviders.CLOUDFLARE_FAMILY_ID
        )

        /** Restore a previously accepted directory before DNS services are constructed. */
        fun restoreCached(context: Context) {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val cached = prefs.getString(KEY_LAST_GOOD_DIRECTORY, null) ?: return
            runCatching {
                val root = JSONObject(cached)
                require(root.optInt("schemaVersion", -1) == SCHEMA_VERSION)
                val entries = root.getJSONArray("providers")
                require(entries.length() == REQUIRED_PROVIDER_IDS.size)
                val overrides = LinkedHashMap<String, String>()
                for (index in 0 until entries.length()) {
                    val item = entries.getJSONObject(index)
                    overrides[item.getString("id")] = item.getString("dotHostname")
                }
                require(overrides.keys == REQUIRED_PROVIDER_IDS)
                require(DnsProviders.installHostnameOverrides(overrides))
            }
        }
    }
}
