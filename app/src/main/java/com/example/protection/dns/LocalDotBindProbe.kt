package com.example.protection.dns

import java.net.InetAddress
import java.net.ServerSocket

/**
 * On-demand diagnostic probe for Phase 2 real-device verification.
 *
 * Attempts a loopback TCP port 853 bind inside try/catch (recording the exact OS exception,
 * expected `BindException` / `EACCES` on stock unmodified Android), reads current LinkProperties
 * Private DNS state, and executes real outbound DoT DNS-answer probes across configured providers.
 */
class LocalDotBindProbe(
    private val privateDnsStatusMonitor: PrivateDnsStatusMonitor,
    private val healthMonitor: DotHealthMonitor
) {
    fun runDiagnostic(
        providers: List<DnsProviderSpec> = DnsProviders.ALL_FILTERED_PROVIDERS
    ): LocalDotProbeResult {
        var bindSucceeded = false
        var bindErrorClass: String? = null
        var bindErrorMessage: String? = null

        var socket: ServerSocket? = null
        try {
            socket = ServerSocket(DotClient.DEFAULT_DOT_PORT, 1, InetAddress.getByName("127.0.0.1"))
            bindSucceeded = true
        } catch (t: Throwable) {
            bindErrorClass = t::class.java.simpleName
            bindErrorMessage = t.message
        } finally {
            runCatching { socket?.close() }
        }

        val linkState = privateDnsStatusMonitor.refreshCurrentActiveNetwork()
        val probeResults = healthMonitor.probeAll(providers)
        val healthyCount = probeResults.count { it.succeeded }
        val bindSummary = if (bindSucceeded) {
            "TCP 127.0.0.1:853 bind succeeded (unusual — check device/OS privilege policy; TLS system CA still blocks stock Private DNS)."
        } else {
            "TCP 127.0.0.1:853 blocked ($bindErrorClass: ${bindErrorMessage ?: "permission denied"})."
        }
        val dnsSummary = when {
            linkState.privateDnsActive && !linkState.privateDnsHostname.isNullOrBlank() ->
                "Private DNS Strict: ${linkState.privateDnsHostname}."
            linkState.privateDnsActive ->
                "Private DNS Automatic (opportunistic — falls back to ISP DNS)."
            else ->
                "Private DNS Off."
        }
        return LocalDotProbeResult(
            port853BindSucceeded = bindSucceeded,
            bindErrorClass = bindErrorClass,
            bindErrorMessage = bindErrorMessage,
            privateDnsActive = linkState.privateDnsActive,
            privateDnsHostname = linkState.privateDnsHostname,
            providerProbeResults = probeResults,
            summary = "$bindSummary $dnsSummary Reachable DoT providers: $healthyCount/${probeResults.size}."
        )
    }
}
