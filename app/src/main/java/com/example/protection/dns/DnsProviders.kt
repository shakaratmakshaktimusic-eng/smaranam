package com.example.protection.dns

import java.util.Locale

/**
 * Verified free DoT Family DNS provider definitions (live-probed 2026-12-26).
 *
 * Important behavioral notes:
 * - CleanBrowsing Family hostname currently publishes NO AAAA record and strips `www.bing.com` IPv6.
 *   Keep that in mind for IPv6-only mobile networks (e.g. Reliance Jio NAT64/DNS64).
 * - AdGuard Family supports IPv4+IPv6, blocks Firefox canary (`REFUSED`), and enforces SafeSearch
 *   + YouTube Moderate, but does NOT block piracy sites or Reddit.
 * - Cloudflare Family requires TLS SNI (`1.1.1.3` is absent from its TLS certificate SAN).
 *   SafeSearch rewriting on Cloudflare Family is undocumented and NOT guaranteed.
 */
object DnsProviders {
    const val CLEANBROWSING_FAMILY_ID = "cleanbrowsing_family"
    const val ADGUARD_FAMILY_ID = "adguard_family"
    const val CLOUDFLARE_FAMILY_ID = "cloudflare_family"
    const val EMERGENCY_ISP_ID = "emergency_isp_dns"

    private val CLEANBROWSING_FAMILY_BASE = DnsProviderSpec(
        id = CLEANBROWSING_FAMILY_ID,
        displayName = "CleanBrowsing Family",
        dotHostname = "family-filter-dns.cleanbrowsing.org",
        ipv4Addresses = listOf("185.228.168.168", "185.228.169.168"),
        ipv6Addresses = listOf("2a0d:2a00:1::", "2a0d:2a00:2::"),
        sniRequired = false,
        safeSearchGuaranteed = true,
        youtubeRestrictedLevel = YouTubeRestrictedModePolicy.MODERATE,
        blocksAdult = true,
        blocksPiracy = true,
        blocksMixedContent = true,
        blocksFirefoxCanary = true,
        isEmergencyIsp = false
    )

    private val ADGUARD_FAMILY_BASE = DnsProviderSpec(
        id = ADGUARD_FAMILY_ID,
        displayName = "AdGuard Family",
        dotHostname = "family.adguard-dns.com",
        ipv4Addresses = listOf("94.140.14.15", "94.140.15.16"),
        ipv6Addresses = listOf("2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"),
        sniRequired = false,
        safeSearchGuaranteed = true,
        youtubeRestrictedLevel = YouTubeRestrictedModePolicy.MODERATE,
        blocksAdult = true,
        blocksPiracy = false,
        blocksMixedContent = false,
        blocksFirefoxCanary = true,
        isEmergencyIsp = false
    )

    private val CLOUDFLARE_FAMILY_BASE = DnsProviderSpec(
        id = CLOUDFLARE_FAMILY_ID,
        displayName = "Cloudflare Family",
        dotHostname = "family.cloudflare-dns.com",
        ipv4Addresses = listOf("1.1.1.3", "1.0.0.3"),
        ipv6Addresses = listOf("2606:4700:4700::1113", "2606:4700:4700::1003"),
        sniRequired = true,
        safeSearchGuaranteed = false,
        youtubeRestrictedLevel = YouTubeRestrictedModePolicy.OFF,
        blocksAdult = true,
        blocksPiracy = true,
        blocksMixedContent = false,
        blocksFirefoxCanary = false,
        isEmergencyIsp = false
    )

    @Volatile
    private var hostnameOverrides: Map<String, String> = emptyMap()

    val CLEANBROWSING_FAMILY: DnsProviderSpec
        get() = CLEANBROWSING_FAMILY_BASE.withCurrentHostname()

    val ADGUARD_FAMILY: DnsProviderSpec
        get() = ADGUARD_FAMILY_BASE.withCurrentHostname()

    val CLOUDFLARE_FAMILY: DnsProviderSpec
        get() = CLOUDFLARE_FAMILY_BASE.withCurrentHostname()

    val ALL_FILTERED_PROVIDERS: List<DnsProviderSpec>
        get() = listOf(CLEANBROWSING_FAMILY, ADGUARD_FAMILY, CLOUDFLARE_FAMILY)

    /**
     * Installs a fully validated directory's hostname overrides. Capability flags and provider
     * identities remain defined by the app; remote data can only change the DoT hostname.
     */
    @Synchronized
    fun installHostnameOverrides(overrides: Map<String, String>): Boolean {
        val allowedIds = setOf(CLEANBROWSING_FAMILY_ID, ADGUARD_FAMILY_ID, CLOUDFLARE_FAMILY_ID)
        if (overrides.keys != allowedIds) return false
        val sanitized = LinkedHashMap<String, String>()
        for ((id, rawHost) in overrides) {
            val host = rawHost.trim().trimEnd('.').lowercase(Locale.ROOT)
            val suffix = when (id) {
                CLEANBROWSING_FAMILY_ID -> "cleanbrowsing.org"
                ADGUARD_FAMILY_ID -> "adguard-dns.com"
                CLOUDFLARE_FAMILY_ID -> "cloudflare-dns.com"
                else -> return false
            }
            if (host.length !in 1..253 || !host.endsWith(".$suffix") ||
                host.split('.').any { label ->
                    label.isEmpty() || label.length > 63 ||
                        !label.matches(Regex("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"))
                }
            ) return false
            sanitized[id] = host
        }
        if (sanitized.isEmpty()) return false
        hostnameOverrides = sanitized.toMap()
        return true
    }

    @Synchronized
    fun clearHostnameOverrides() {
        hostnameOverrides = emptyMap()
    }

    private fun DnsProviderSpec.withCurrentHostname(): DnsProviderSpec =
        copy(dotHostname = hostnameOverrides[id] ?: dotHostname)

    fun byId(id: String?): DnsProviderSpec? {
        if (id.isNullOrBlank()) return null
        return ALL_FILTERED_PROVIDERS.firstOrNull { it.id.equals(id.trim(), ignoreCase = true) }
    }

    fun matchByPrivateDnsHostname(hostname: String?): DnsProviderSpec? {
        if (hostname.isNullOrBlank()) return null
        val normalized = hostname.trim().trimEnd('.').lowercase(Locale.ROOT)
        return ALL_FILTERED_PROVIDERS.firstOrNull {
            it.dotHostname.lowercase(Locale.ROOT) == normalized
        }
    }

    fun emergencyIspProvider(dnsServers: List<String>): DnsProviderSpec {
        val ipv4 = dnsServers.filter { DnsMessageCodec.parseIpv4(it) != null }
        val ipv6 = dnsServers.filter { DnsMessageCodec.parseIpv6(it) != null }
        return DnsProviderSpec(
            id = EMERGENCY_ISP_ID,
            displayName = "Mobile/ISP DNS (Emergency Fallback)",
            dotHostname = "",
            ipv4Addresses = ipv4,
            ipv6Addresses = ipv6,
            sniRequired = false,
            safeSearchGuaranteed = false,
            youtubeRestrictedLevel = YouTubeRestrictedModePolicy.OFF,
            blocksAdult = false,
            blocksPiracy = false,
            blocksMixedContent = false,
            blocksFirefoxCanary = false,
            isEmergencyIsp = true
        )
    }
}
