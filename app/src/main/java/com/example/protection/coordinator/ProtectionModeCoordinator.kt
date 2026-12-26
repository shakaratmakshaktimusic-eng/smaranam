package com.example.protection.coordinator

import com.example.protection.dns.DnsEnforcementLayer
import com.example.protection.dns.DnsHealthState
import com.example.protection.dns.DnsProtectionStatus
import com.example.protection.dns.DnsProviders
import com.example.protection.dns.DnsUpstreamSelector
import com.example.protection.dns.DotHealthMonitor
import com.example.protection.dns.PrivateDnsLinkState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * Coordinates read-only Android Private DNS state ([PrivateDnsLinkState]) and real outbound DoT
 * probe health ([DnsHealthState]) into a single [DnsProtectionStatus] stream.
 *
 * - Sets `emergencyModeActive = true` (`EMERGENCY_ACCESSIBILITY_FALLBACK`) whenever Private DNS
 *   is Off, Automatic/opportunistic, points to an unknown hostname, or the configured filtered
 *   provider fails DoT health checks.
 * - Clears `emergencyModeActive` automatically once Private DNS verifies healthy again.
 */
class ProtectionModeCoordinator(
    private val privateDnsStateFlow: StateFlow<PrivateDnsLinkState>,
    private val healthFlow: StateFlow<Map<String, DnsHealthState>>,
    private val selector: DnsUpstreamSelector,
    private val dotHealthMonitor: DotHealthMonitor? = null,
    private val emergencyFallbackEnabledProvider: () -> Boolean = { true },
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
) {
    private val _statusFlow = MutableStateFlow(
        computeStatus(
            linkState = privateDnsStateFlow.value,
            providerHealth = selector.currentHealthSnapshot(),
            fallbackEnabled = emergencyFallbackEnabledProvider()
        )
    )
    val statusFlow: StateFlow<DnsProtectionStatus> = _statusFlow.asStateFlow()

    @Volatile
    private var collectorJob: Job? = null

    fun start() {
        if (collectorJob != null) return
        collectorJob = scope.launch {
            combine(privateDnsStateFlow, healthFlow) { linkState, healthMap ->
                val mergedHealth = selector.currentHealthSnapshot().toMutableMap().apply {
                    putAll(healthMap)
                }
                computeStatus(
                    linkState = linkState,
                    providerHealth = mergedHealth,
                    fallbackEnabled = emergencyFallbackEnabledProvider()
                )
            }.collect { status ->
                _statusFlow.value = status
            }
        }
    }

    fun stop() {
        collectorJob?.cancel()
        collectorJob = null
    }

    fun currentStatus(): DnsProtectionStatus = _statusFlow.value

    fun refreshNow(): DnsProtectionStatus {
        val updated = computeStatus(
            linkState = privateDnsStateFlow.value,
            providerHealth = selector.currentHealthSnapshot().toMutableMap().apply {
                putAll(healthFlow.value)
            },
            fallbackEnabled = emergencyFallbackEnabledProvider()
        )
        _statusFlow.value = updated
        return updated
    }

    /**
     * Executes real outbound DoT DNS-answer probes for all providers due for probing, feeds results
     * into [selector], publishes health, and updates [statusFlow]. Must run off the main thread.
     */
    fun runHealthProbeCycle(): DnsProtectionStatus {
        val monitor = dotHealthMonitor ?: return refreshNow()
        val due = selector.providersDueForProbe().ifEmpty { selector.providers }
        val results = monitor.probeAll(due)
        for (res in results) {
            selector.recordProbeResult(res)
        }
        monitor.publishHealthSnapshot(selector.currentHealthSnapshot())
        return refreshNow()
    }

    companion object {
        fun computeStatus(
            linkState: PrivateDnsLinkState,
            providerHealth: Map<String, DnsHealthState>,
            fallbackEnabled: Boolean = true
        ): DnsProtectionStatus {
            val hostname = linkState.privateDnsHostname?.trim()?.takeIf { it.isNotEmpty() }
            val matchedProvider = DnsProviders.matchByPrivateDnsHostname(hostname)
            val allUnreachable = DnsProviders.ALL_FILTERED_PROVIDERS.all {
                providerHealth[it.id] == DnsHealthState.UNREACHABLE
            }

            if (linkState.updatedAtMs == 0L && !linkState.networkAvailable && hostname == null) {
                return DnsProtectionStatus(
                    privateDnsActive = false,
                    privateDnsHostname = null,
                    ispDnsServers = linkState.ispDnsServers,
                    activeProviderId = null,
                    providerHealth = providerHealth,
                    emergencyModeActive = false,
                    effectiveLayer = DnsEnforcementLayer.UNKNOWN_PENDING_CHECK,
                    statusSummary = "Checking Private DNS and DoT provider health..."
                )
            }

            if (linkState.privateDnsActive && matchedProvider != null) {
                val health = providerHealth[matchedProvider.id] ?: DnsHealthState.HEALTHY
                if (health != DnsHealthState.UNREACHABLE && !allUnreachable) {
                    val degradedNote = if (health == DnsHealthState.DEGRADED) " (slow/degraded)" else ""
                    return DnsProtectionStatus(
                        privateDnsActive = true,
                        privateDnsHostname = hostname,
                        ispDnsServers = linkState.ispDnsServers,
                        activeProviderId = matchedProvider.id,
                        providerHealth = providerHealth,
                        emergencyModeActive = false,
                        effectiveLayer = DnsEnforcementLayer.NETWORK_PRIVATE_DNS_VERIFIED,
                        statusSummary = "Network Private DNS active: ${matchedProvider.displayName}$degradedNote"
                    )
                }
                return DnsProtectionStatus(
                    privateDnsActive = true,
                    privateDnsHostname = hostname,
                    ispDnsServers = linkState.ispDnsServers,
                    activeProviderId = matchedProvider.id,
                    providerHealth = providerHealth,
                    emergencyModeActive = fallbackEnabled,
                    effectiveLayer = DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK,
                    statusSummary = "Configured Private DNS (${matchedProvider.displayName}) is unreachable — Accessibility Emergency Fallback active."
                )
            }

            val reason = when {
                !linkState.privateDnsActive ->
                    "Private DNS is Off"
                hostname == null ->
                    "Private DNS is Automatic (may silently fall back to ISP DNS)"
                else ->
                    "Private DNS host ($hostname) is unverified"
            }
            return DnsProtectionStatus(
                privateDnsActive = linkState.privateDnsActive,
                privateDnsHostname = hostname,
                ispDnsServers = linkState.ispDnsServers,
                activeProviderId = null,
                providerHealth = providerHealth,
                emergencyModeActive = fallbackEnabled,
                effectiveLayer = DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK,
                statusSummary = "$reason — Accessibility Emergency Fallback active."
            )
        }
    }
}
