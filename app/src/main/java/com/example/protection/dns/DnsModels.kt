package com.example.protection.dns

enum class DnsEnforcementLayer {
    NETWORK_PRIVATE_DNS_VERIFIED,     // User Private DNS points to a known healthy filtered provider
    LOCAL_DOT_BRIDGE_POC,             // Only used in test/PoC harness on unprivileged port
    EMERGENCY_ACCESSIBILITY_FALLBACK, // Private DNS missing/unverified or filtered DoT providers unavailable
    UNKNOWN_PENDING_CHECK
}

enum class YouTubeRestrictedModePolicy {
    OFF,
    MODERATE,
    STRICT;

    companion object {
        fun fromId(id: String?): YouTubeRestrictedModePolicy =
            entries.firstOrNull { it.name.equals(id, ignoreCase = true) } ?: OFF
    }
}

data class DnsProviderSpec(
    val id: String,
    val displayName: String,
    val dotHostname: String,
    val ipv4Addresses: List<String>,
    val ipv6Addresses: List<String>,
    val sniRequired: Boolean,
    val safeSearchGuaranteed: Boolean,
    val youtubeRestrictedLevel: YouTubeRestrictedModePolicy,
    val blocksAdult: Boolean,
    val blocksPiracy: Boolean,
    val blocksMixedContent: Boolean,
    val blocksFirefoxCanary: Boolean,
    val isEmergencyIsp: Boolean = false
)

enum class DnsHealthState {
    HEALTHY,
    DEGRADED,
    UNREACHABLE
}

data class DotProbeResult(
    val providerId: String,
    val dotHostname: String,
    val endpointTried: String,
    val succeeded: Boolean,
    val rttMs: Long,
    val rcode: Int? = null,
    val safeSearchVipMatched: Boolean = false,
    val resolvedAddresses: List<String> = emptyList(),
    val errorClass: String? = null,
    val errorMessage: String? = null,
    val checkedAtMs: Long = 0L
)

data class DnsProtectionStatus(
    val privateDnsActive: Boolean,
    val privateDnsHostname: String?,
    val ispDnsServers: List<String>,
    val activeProviderId: String?,
    val providerHealth: Map<String, DnsHealthState>,
    val emergencyModeActive: Boolean,
    val effectiveLayer: DnsEnforcementLayer,
    val statusSummary: String
)

data class LocalDotProbeResult(
    val port853BindSucceeded: Boolean,
    val bindErrorClass: String?,
    val bindErrorMessage: String?,
    val privateDnsActive: Boolean,
    val privateDnsHostname: String?,
    val providerProbeResults: List<DotProbeResult>,
    val summary: String
)
