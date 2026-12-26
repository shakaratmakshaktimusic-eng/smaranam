package com.example.data.sync

import android.content.Context
import com.example.data.local.FastBlockStateStore
import com.example.data.local.FilterFeedStatusEntity
import com.example.data.local.FreedomDao
import com.example.domain.CompactDomainIndex
import com.example.domain.DomainBlockMatcher
import com.example.domain.FilterUpdateFrequency
import com.example.domain.WebsiteCatalog
import com.example.domain.WebsiteCategory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.Arrays
import java.util.Locale
import java.util.Properties

data class FilterSyncUiState(
    val isSyncing: Boolean = false,
    val progressFraction: Float = 0f,
    val currentStatusText: String = "Protection lists ready",
    val totalIndexedDomains: Int = 0,
    val lastSyncedMs: Long = 0L,
    val lastError: String? = null
)

/**
 * uBlock-Origin-style lightweight streaming filter list updater.
 *
 * Streams public open-source hosts/domain feeds line by line over HTTPS using ETag /
 * If-Modified-Since conditional requests (0 bytes downloaded when unchanged), enforces strict
 * streaming byte and hash caps, hashes each valid domain to a primitive 64-bit FNV-1a Long
 * (zero boxed ArrayList<Long> overhead), tracks per-feed metadata & exponential backoff in
 * `sync_meta.properties`, and atomically reloads [CompactDomainIndex].
 */
class FilterListSyncEngine(
    context: Context,
    private val dao: FreedomDao,
    private val fastStore: FastBlockStateStore,
    val domainIndex: CompactDomainIndex
) {
    private val cacheDir: File = File(context.applicationContext.filesDir, "filter_lists")
    private val metaFile: File = File(cacheDir, SYNC_META_FILE_NAME)

    private val _syncState = MutableStateFlow(
        FilterSyncUiState(
            totalIndexedDomains = domainIndex.totalIndexedDomainCount(),
            lastSyncedMs = fastStore.getLastFilterSyncMs()
        )
    )
    val syncState: StateFlow<FilterSyncUiState> = _syncState.asStateFlow()

    suspend fun loadCachedIndexIntoMemory() = withContext(Dispatchers.IO) {
        cacheDir.mkdirs()
        domainIndex.reloadFromCacheDir(cacheDir)
        val learned = dao.getAllAutoLearnedHashes()
        val grouped = HashMap<WebsiteCategory, MutableSet<Long>>()
        for (item in learned) {
            val cat = WebsiteCategory.fromId(item.categoryId) ?: continue
            grouped.getOrPut(cat) { HashSet() }.add(item.domainHash64)
        }
        domainIndex.replaceAutoLearnedHashes(grouped)
        _syncState.value = _syncState.value.copy(
            totalIndexedDomains = domainIndex.totalIndexedDomainCount(),
            lastSyncedMs = fastStore.getLastFilterSyncMs()
        )
    }

    suspend fun syncIfDue() = withContext(Dispatchers.IO) {
        val freq = fastStore.getFilterUpdateFrequency()
        if (freq == FilterUpdateFrequency.MANUAL) return@withContext
        val metaMap = readSyncMetadata(metaFile)
        val now = System.currentTimeMillis()
        val anyDue = WebsiteCatalog.COMMUNITY_FEEDS.any { feed ->
            shouldAttemptFeed(metaMap[feed.id], freq, now, forceDownload = false)
        }
        if (anyDue) {
            syncAllFeeds(forceDownload = false)
        }
    }

    suspend fun syncAllFeeds(forceDownload: Boolean = true): Result<Int> = withContext(Dispatchers.IO) {
        if (_syncState.value.isSyncing) {
            return@withContext Result.success(domainIndex.totalIndexedDomainCount())
        }
        cacheDir.mkdirs()
        _syncState.value = _syncState.value.copy(
            isSyncing = true,
            progressFraction = 0.05f,
            currentStatusText = "Checking community filter feeds…",
            lastError = null
        )

        val feeds = WebsiteCatalog.COMMUNITY_FEEDS
        val freq = fastStore.getFilterUpdateFrequency()
        val existingStatuses = dao.getFilterFeedStatuses().associateBy { it.feedId }
        val metaMap = readSyncMetadata(metaFile).toMutableMap()
        val hashesByCategory = HashMap<WebsiteCategory, LongBuffer>()
        val updatedCategories = HashSet<WebsiteCategory>()
        val failedCategories = HashSet<WebsiteCategory>()
        val notModifiedCategories = HashSet<WebsiteCategory>()
        var notModifiedCount = 0
        var anyFailure: String? = null

        try {
            feeds.forEachIndexed { index, feed ->
                val progress = ((index + 1).toFloat() / (feeds.size + 1).toFloat()).coerceIn(0.08f, 0.92f)
                _syncState.value = _syncState.value.copy(
                    progressFraction = progress,
                    currentStatusText = "Updating ${feed.category.title} protection (${index + 1}/${feeds.size})…"
                )

                val prev = existingStatuses[feed.id]
                val prevMeta = metaMap[feed.id]
                val nowAttempt = System.currentTimeMillis()

                // On incremental sync, respect per-feed due/backoff windows and preserve category hashes.
                if (!forceDownload && !shouldAttemptFeed(prevMeta, freq, nowAttempt, forceDownload = false)) {
                    failedCategories.add(feed.category)
                    return@forEachIndexed
                }

                val previousDomainCount = prevMeta?.lastDomainCount?.takeIf { it > 0 } ?: (prev?.domainCount ?: 0)
                val fetchResult = fetchAndHashFeed(
                    urlStr = feed.url,
                    previousEtag = if (forceDownload) null else (prevMeta?.etag ?: prev?.etag),
                    previousLastModified = if (forceDownload) null else prevMeta?.lastModified,
                    previousDomainCount = previousDomainCount
                )

                when (fetchResult) {
                    is FeedFetchResult.Updated -> {
                        val bucket = hashesByCategory.getOrPut(feed.category) {
                            LongBuffer(fetchResult.hashes.size.coerceAtLeast(16))
                        }
                        bucket.addAll(fetchResult.hashes)
                        updatedCategories.add(feed.category)
                        val doneMs = System.currentTimeMillis()
                        metaMap[feed.id] = FeedMeta(
                            lastSuccessMs = doneMs,
                            lastAttemptMs = nowAttempt,
                            lastDomainCount = fetchResult.hashes.size,
                            etag = fetchResult.etag,
                            lastModified = fetchResult.lastModified,
                            consecutiveFailures = 0,
                            nextRetryAfterMs = 0L,
                            lastError = null
                        )
                        dao.upsertFilterFeedStatus(
                            FilterFeedStatusEntity(
                                feedId = feed.id,
                                categoryId = feed.category.id,
                                domainCount = fetchResult.hashes.size,
                                etag = fetchResult.etag,
                                lastSyncedMs = doneMs,
                                lastError = null
                            )
                        )
                    }

                    is FeedFetchResult.NotModified -> {
                        notModifiedCategories.add(feed.category)
                        notModifiedCount++
                        val doneMs = System.currentTimeMillis()
                        metaMap[feed.id] = FeedMeta(
                            lastSuccessMs = doneMs,
                            lastAttemptMs = nowAttempt,
                            lastDomainCount = previousDomainCount,
                            etag = fetchResult.etag ?: prevMeta?.etag ?: prev?.etag,
                            lastModified = fetchResult.lastModified ?: prevMeta?.lastModified,
                            consecutiveFailures = 0,
                            nextRetryAfterMs = 0L,
                            lastError = null
                        )
                        dao.upsertFilterFeedStatus(
                            FilterFeedStatusEntity(
                                feedId = feed.id,
                                categoryId = feed.category.id,
                                domainCount = previousDomainCount,
                                etag = prevMeta?.etag ?: prev?.etag,
                                lastSyncedMs = doneMs,
                                lastError = null
                            )
                        )
                    }

                    is FeedFetchResult.Error -> {
                        anyFailure = fetchResult.message
                        failedCategories.add(feed.category)
                        val nextFailures = (prevMeta?.consecutiveFailures ?: 0) + 1
                        val backoffMs = computeBackoffMs(nextFailures)
                        metaMap[feed.id] = FeedMeta(
                            lastSuccessMs = prevMeta?.lastSuccessMs ?: (prev?.lastSyncedMs ?: 0L),
                            lastAttemptMs = nowAttempt,
                            lastDomainCount = previousDomainCount,
                            etag = prevMeta?.etag ?: prev?.etag,
                            lastModified = prevMeta?.lastModified,
                            consecutiveFailures = nextFailures,
                            nextRetryAfterMs = nowAttempt + backoffMs,
                            lastError = fetchResult.message
                        )
                        dao.upsertFilterFeedStatus(
                            FilterFeedStatusEntity(
                                feedId = feed.id,
                                categoryId = feed.category.id,
                                domainCount = previousDomainCount,
                                etag = prev?.etag,
                                lastSyncedMs = prev?.lastSyncedMs ?: 0L,
                                lastError = fetchResult.message
                            )
                        )
                    }
                }
            }

            writeSyncMetadata(metaFile, metaMap)

            // Persist merged compact binary hash files for every updated category.
            // Preserve existing on-disk hashes when merging incremental updates OR when another
            // feed in the same category failed, was skipped due to backoff, or returned 304.
            for (category in updatedCategories) {
                val collected = hashesByCategory[category] ?: continue
                if (collected.size == 0) continue
                val preserveExisting = shouldPreserveExistingHashesOnWrite(
                    forceDownload = forceDownload,
                    categoryHadFailure = category in failedCategories,
                    categoryHadNotModified = category in notModifiedCategories
                )
                val targetFile = File(cacheDir, CompactDomainIndex.fileNameForCategory(category))
                val existingOnDisk = if (preserveExisting) {
                    CompactDomainIndex.readHashFile(targetFile)
                } else {
                    LongArray(0)
                }
                val merged = LongArray(collected.size + existingOnDisk.size)
                collected.copyInto(merged, 0)
                System.arraycopy(existingOnDisk, 0, merged, collected.size, existingOnDisk.size)
                Arrays.sort(merged)
                val unique = CompactDomainIndex.deduplicateSorted(merged)
                CompactDomainIndex.writeSortedHashesToFile(
                    targetFile = targetFile,
                    sortedUniqueHashes = unique
                )
            }

            // Atomically reload full binary index into RAM
            domainIndex.reloadFromCacheDir(cacheDir)
            val anySuccess = updatedCategories.isNotEmpty() || notModifiedCount > 0
            val now = System.currentTimeMillis()
            val syncedTimestamp = if (anySuccess) {
                fastStore.setLastFilterSyncMs(now)
                now
            } else {
                fastStore.getLastFilterSyncMs()
            }

            val total = domainIndex.totalIndexedDomainCount()
            _syncState.value = FilterSyncUiState(
                isSyncing = false,
                progressFraction = if (anySuccess) 1f else 0f,
                currentStatusText = when {
                    anyFailure == null -> "Protection lists up to date"
                    anySuccess -> "Updated with partial offline fallback"
                    else -> "Using cached local protection lists"
                },
                totalIndexedDomains = total,
                lastSyncedMs = syncedTimestamp,
                lastError = anyFailure
            )
            Result.success(total)
        } catch (e: Exception) {
            runCatching { writeSyncMetadata(metaFile, metaMap) }
            val msg = e.message ?: "Unable to reach filter feeds"
            _syncState.value = _syncState.value.copy(
                isSyncing = false,
                progressFraction = 0f,
                currentStatusText = "Using cached local protection lists",
                lastError = msg
            )
            Result.failure(e)
        }
    }

    private sealed class FeedFetchResult {
        data class Updated(val hashes: LongArray, val etag: String?, val lastModified: String?) : FeedFetchResult()
        data class NotModified(val etag: String?, val lastModified: String?) : FeedFetchResult()
        data class Error(val message: String) : FeedFetchResult()
    }

    private fun fetchAndHashFeed(
        urlStr: String,
        previousEtag: String?,
        previousLastModified: String?,
        previousDomainCount: Int
    ): FeedFetchResult {
        if (!urlStr.startsWith("https://", ignoreCase = true)) {
            return FeedFetchResult.Error("Insecure non-HTTPS feed URL rejected")
        }
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 15_000
                requestMethod = "GET"
                setRequestProperty("User-Agent", USER_AGENT)
                if (!previousEtag.isNullOrBlank()) {
                    setRequestProperty("If-None-Match", previousEtag)
                }
                if (!previousLastModified.isNullOrBlank()) {
                    setRequestProperty("If-Modified-Since", previousLastModified)
                }
            }
            val code = conn.responseCode
            val etag = conn.getHeaderField("ETag")
            val lastModified = conn.getHeaderField("Last-Modified")
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                return FeedFetchResult.NotModified(etag = etag, lastModified = lastModified)
            }
            if (code !in 200..299) {
                return FeedFetchResult.Error("HTTP $code")
            }
            val contentLength = conn.contentLengthLong
            if (contentLength > MAX_FEED_BYTES) {
                return FeedFetchResult.Error("Feed exceeds size cap ($contentLength bytes)")
            }
            val contentType = conn.contentType?.lowercase(Locale.ROOT).orEmpty()
            if (contentType.contains("text/html")) {
                return FeedFetchResult.Error("Unexpected HTML response")
            }

            val uniqueHashes = parseFeedStream(
                input = conn.inputStream,
                maxBytes = MAX_FEED_BYTES,
                maxHashes = MAX_HASHES_PER_FEED
            )
            if (uniqueHashes.isEmpty()) {
                return FeedFetchResult.Error("Empty or unparseable filter feed response")
            }
            if (isSuspiciousShrink(uniqueHashes.size, previousDomainCount)) {
                return FeedFetchResult.Error(
                    "Suspiciously small feed response (${uniqueHashes.size} vs $previousDomainCount)"
                )
            }
            FeedFetchResult.Updated(
                hashes = uniqueHashes,
                etag = etag,
                lastModified = lastModified
            )
        } catch (e: FeedTooLargeException) {
            FeedFetchResult.Error(e.message ?: "Filter feed exceeded size limit")
        } catch (e: Exception) {
            FeedFetchResult.Error(e.message ?: "Network error")
        } finally {
            runCatching { conn?.disconnect() }
        }
    }

    internal data class FeedMeta(
        val lastSuccessMs: Long = 0L,
        val lastAttemptMs: Long = 0L,
        val lastDomainCount: Int = 0,
        val etag: String? = null,
        val lastModified: String? = null,
        val consecutiveFailures: Int = 0,
        val nextRetryAfterMs: Long = 0L,
        val lastError: String? = null
    )

    internal class FeedTooLargeException(message: String) : IOException(message)

    private class LimitedInputStream(
        delegate: InputStream,
        private val maxBytes: Long
    ) : FilterInputStream(delegate) {
        private var bytesRead: Long = 0L

        override fun read(): Int {
            val b = super.read()
            if (b != -1) {
                bytesRead++
                if (bytesRead > maxBytes) {
                    throw FeedTooLargeException("Filter feed exceeded byte limit ($maxBytes bytes)")
                }
            }
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = super.read(b, off, len)
            if (n > 0) {
                bytesRead += n.toLong()
                if (bytesRead > maxBytes) {
                    throw FeedTooLargeException("Filter feed exceeded byte limit ($maxBytes bytes)")
                }
            }
            return n
        }
    }

    private class LongBuffer(initialCapacity: Int = 4096) {
        private var data = LongArray(initialCapacity.coerceAtLeast(16))
        var size: Int = 0
            private set

        fun add(value: Long) {
            ensureCapacity(size + 1)
            data[size++] = value
        }

        fun addAll(values: LongArray) {
            if (values.isEmpty()) return
            ensureCapacity(size + values.size)
            System.arraycopy(values, 0, data, size, values.size)
            size += values.size
        }

        fun copyInto(dest: LongArray, destOffset: Int) {
            System.arraycopy(data, 0, dest, destOffset, size)
        }

        fun toSortedUniqueArray(): LongArray {
            if (size == 0) return LongArray(0)
            val arr = Arrays.copyOf(data, size)
            Arrays.sort(arr)
            return CompactDomainIndex.deduplicateSorted(arr)
        }

        private fun ensureCapacity(minCapacity: Int) {
            if (minCapacity <= data.size) return
            val grown = maxOf(data.size * 2, minCapacity)
            data = Arrays.copyOf(data, grown)
        }
    }

    companion object {
        const val MAX_FEED_BYTES: Long = 25L * 1024L * 1024L
        const val MAX_HASHES_PER_FEED: Int = 1_500_000
        private const val SYNC_META_FILE_NAME = "sync_meta.properties"
        private const val USER_AGENT = "SmaranamAndroid/2.1"

        private val WHITESPACE_REGEX = Regex("\\s+")

        private val IGNORED_HOST_ENTRIES: Set<String> = setOf(
            "localhost",
            "localhost.localdomain",
            "broadcasthost",
            "ip6-localhost",
            "ip6-loopback",
            "local",
            "0.0.0.0"
        )

        internal fun shouldPreserveExistingHashesOnWrite(
            forceDownload: Boolean,
            categoryHadFailure: Boolean,
            categoryHadNotModified: Boolean
        ): Boolean = !forceDownload || categoryHadFailure || categoryHadNotModified

        internal fun computeBackoffMs(consecutiveFailures: Int): Long = when {
            consecutiveFailures <= 0 -> 0L
            consecutiveFailures == 1 -> 5 * 60_000L
            consecutiveFailures == 2 -> 15 * 60_000L
            consecutiveFailures == 3 -> 45 * 60_000L
            consecutiveFailures == 4 -> 2 * 60 * 60_000L
            consecutiveFailures == 5 -> 6 * 60 * 60_000L
            else -> 24 * 60 * 60_000L
        }

        internal fun shouldAttemptFeed(
            meta: FeedMeta?,
            freq: FilterUpdateFrequency,
            nowMs: Long,
            forceDownload: Boolean
        ): Boolean {
            if (forceDownload) return true
            if (freq == FilterUpdateFrequency.MANUAL) return false
            if (meta == null) return true
            if (meta.nextRetryAfterMs > 0L && nowMs < meta.nextRetryAfterMs) return false
            if (meta.lastSuccessMs == 0L) return true
            return nowMs - meta.lastSuccessMs >= freq.intervalMs
        }

        internal fun isSuspiciousShrink(newCount: Int, previousCount: Int): Boolean =
            previousCount >= 100 && newCount < previousCount / 20

        internal fun parseFeedStream(
            input: InputStream,
            maxBytes: Long = MAX_FEED_BYTES,
            maxHashes: Int = MAX_HASHES_PER_FEED
        ): LongArray {
            val buffer = LongBuffer(4096)
            LimitedInputStream(input, maxBytes).use { limited ->
                BufferedReader(InputStreamReader(limited, Charsets.UTF_8), 16 * 1024).use { reader ->
                    var line = reader.readLine()
                    while (line != null) {
                        val domain = parseDomainFromFilterLine(line)
                        if (domain != null) {
                            if (buffer.size >= maxHashes) {
                                throw FeedTooLargeException("Filter feed exceeded hash cap ($maxHashes domains)")
                            }
                            buffer.add(DomainBlockMatcher.fnv1a64(domain))
                        }
                        line = reader.readLine()
                    }
                }
            }
            return buffer.toSortedUniqueArray()
        }

        internal fun readSyncMetadata(file: File): Map<String, FeedMeta> {
            if (!file.exists()) return emptyMap()
            return runCatching {
                val props = Properties()
                file.inputStream().buffered().use { props.load(it) }
                val feedIds = HashSet<String>()
                for (name in props.stringPropertyNames()) {
                    if (name.startsWith("feed.")) {
                        val id = name.removePrefix("feed.").substringBeforeLast('.')
                        if (id.isNotEmpty()) feedIds.add(id)
                    }
                }
                val result = HashMap<String, FeedMeta>(feedIds.size)
                for (id in feedIds) {
                    val prefix = "feed.$id."
                    result[id] = FeedMeta(
                        lastSuccessMs = props.getProperty("${prefix}lastSuccessMs")?.toLongOrNull() ?: 0L,
                        lastAttemptMs = props.getProperty("${prefix}lastAttemptMs")?.toLongOrNull() ?: 0L,
                        lastDomainCount = props.getProperty("${prefix}lastDomainCount")?.toIntOrNull() ?: 0,
                        etag = props.getProperty("${prefix}etag")?.takeIf { it.isNotEmpty() },
                        lastModified = props.getProperty("${prefix}lastModified")?.takeIf { it.isNotEmpty() },
                        consecutiveFailures = props.getProperty("${prefix}consecutiveFailures")?.toIntOrNull() ?: 0,
                        nextRetryAfterMs = props.getProperty("${prefix}nextRetryAfterMs")?.toLongOrNull() ?: 0L,
                        lastError = props.getProperty("${prefix}lastError")?.takeIf { it.isNotEmpty() }
                    )
                }
                result
            }.getOrDefault(emptyMap())
        }

        internal fun writeSyncMetadata(file: File, metaMap: Map<String, FeedMeta>) {
            file.parentFile?.mkdirs()
            val props = Properties()
            for ((id, meta) in metaMap) {
                val prefix = "feed.$id."
                props.setProperty("${prefix}lastSuccessMs", meta.lastSuccessMs.toString())
                props.setProperty("${prefix}lastAttemptMs", meta.lastAttemptMs.toString())
                props.setProperty("${prefix}lastDomainCount", meta.lastDomainCount.toString())
                props.setProperty("${prefix}etag", meta.etag.orEmpty())
                props.setProperty("${prefix}lastModified", meta.lastModified.orEmpty())
                props.setProperty("${prefix}consecutiveFailures", meta.consecutiveFailures.toString())
                props.setProperty("${prefix}nextRetryAfterMs", meta.nextRetryAfterMs.toString())
                props.setProperty("${prefix}lastError", meta.lastError.orEmpty())
            }
            val tmpFile = File(file.parentFile, "${file.name}.tmp")
            tmpFile.outputStream().buffered().use { out ->
                props.store(out, "Smaranam per-feed sync metadata")
            }
            if (!tmpFile.renameTo(file)) {
                if (file.exists()) file.delete()
                if (!tmpFile.renameTo(file)) tmpFile.delete()
            }
        }

        /**
         * Parses a single line from hosts (`0.0.0.0 example.com`), AdBlock/uBlock (`||example.com^`),
         * or raw domain-list (`example.com`) formats into a canonical normalized domain.
         */
        fun parseDomainFromFilterLine(rawLine: String): String? {
            var line = rawLine.trim { it <= ' ' || it == '\uFEFF' }
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("!") || line.startsWith("[")) {
                return null
            }
            // Strip inline comments
            val hashIdx = line.indexOf('#')
            if (hashIdx != -1) line = line.substring(0, hashIdx).trim()
            if (line.isEmpty()) return null

            // Hosts format: require whitespace delimiter after IP prefix
            if (isHostsIpPrefixLine(line)) {
                val parts = WHITESPACE_REGEX.split(line)
                if (parts.size < 2) return null
                val candidate = parts[1].lowercase(Locale.ROOT)
                if (candidate in IGNORED_HOST_ENTRIES || candidate.endsWith(".local")) {
                    return null
                }
                return DomainBlockMatcher.normalizeDomain(candidate)
            }

            // AdBlock / uBlock rule: "||domain.com^" (exceptions "@@||" naturally rejected)
            if (line.startsWith("||")) {
                val cleaned = line.removePrefix("||")
                    .substringBefore('^')
                    .substringBefore('$')
                    .substringBefore('/')
                return DomainBlockMatcher.normalizeDomain(cleaned)
            }

            // Raw domain-only line
            if (line.contains(' ') || line.contains('\t')) return null
            val lower = line.lowercase(Locale.ROOT)
            if (lower in IGNORED_HOST_ENTRIES || lower.endsWith(".local")) return null
            return DomainBlockMatcher.normalizeDomain(line)
        }

        private fun isHostsIpPrefixLine(line: String): Boolean {
            return (line.startsWith("0.0.0.0") && line.length > 7 && line[7].isWhitespace()) ||
                (line.startsWith("127.0.0.1") && line.length > 9 && line[9].isWhitespace()) ||
                (line.startsWith("::1") && line.length > 3 && line[3].isWhitespace()) ||
                (line.startsWith("::") && line.length > 2 && line[2].isWhitespace())
        }
    }
}
