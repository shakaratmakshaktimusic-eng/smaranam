package com.example.protection.dns

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Probes DoT providers with a real DNS `A www.google.com` query over TLS/853 (not ping/TCP connect)
 * and records NOERROR validity, RTT, and whether Google's SafeSearch VIP (`216.239.38.120`) matched.
 */
class DotHealthMonitor(
    private val dotClient: DotClient = DotClient(),
    providers: List<DnsProviderSpec> = DnsProviders.ALL_FILTERED_PROVIDERS,
    private val clockMs: () -> Long = System::currentTimeMillis
) {
    @Volatile
    private var providers: List<DnsProviderSpec> = providers.toList()

    private val _lastProbesFlow = MutableStateFlow<Map<String, DotProbeResult>>(emptyMap())
    val lastProbesFlow: StateFlow<Map<String, DotProbeResult>> = _lastProbesFlow.asStateFlow()

    private val _healthFlow = MutableStateFlow<Map<String, DnsHealthState>>(
        providers.associate { it.id to DnsHealthState.HEALTHY }
    )
    val healthFlow: StateFlow<Map<String, DnsHealthState>> = _healthFlow.asStateFlow()

    @Synchronized
    fun updateProviders(updated: List<DnsProviderSpec>) {
        require(updated.map { it.id }.toSet() == providers.map { it.id }.toSet()) {
            "Provider directory may not add, remove, or rename provider identities"
        }
        providers = updated.toList()
        _healthFlow.value = providers.associate { it.id to DnsHealthState.HEALTHY }
        _lastProbesFlow.value = emptyMap()
    }

    fun probeProvider(provider: DnsProviderSpec, overrideHost: String? = null): DotProbeResult {
        val checkedAt = clockMs()
        val endpoint = overrideHost ?: provider.dotHostname.ifBlank {
            provider.ipv4Addresses.firstOrNull().orEmpty()
        }
        val queryId = dotClient.nextQueryId()
        val queryPacket = DnsMessageCodec.encodeQuery(
            id = queryId,
            qname = PROBE_HOSTNAME,
            qtype = DnsMessageCodec.TYPE_A
        )
        val result = try {
            val exchange = dotClient.sendQuery(
                provider = provider,
                queryPacket = queryPacket,
                overrideHost = overrideHost
            )
            val decoded = exchange.decoded
            val expectedQuestion = DnsMessageCodec.decodeMessage(queryPacket).questions
            val isValidNoError = decoded.isResponse &&
                decoded.id == queryId &&
                decoded.questions == expectedQuestion &&
                decoded.rcode == DnsMessageCodec.RCODE_NOERROR &&
                decoded.answers.isNotEmpty()
            val ipv4Answers = decoded.answers.mapNotNull { it.asIpv4String() }
            val safeSearchMatched = ipv4Answers.any { it == DnsSafeSearchRewriter.GOOGLE_SAFESEARCH_IPV4 }
            DotProbeResult(
                providerId = provider.id,
                dotHostname = provider.dotHostname,
                endpointTried = exchange.endpointTried,
                succeeded = isValidNoError,
                rttMs = exchange.rttMs,
                rcode = decoded.rcode,
                safeSearchVipMatched = safeSearchMatched,
                resolvedAddresses = ipv4Answers,
                errorClass = if (isValidNoError) null else "InvalidDnsResponse",
                errorMessage = if (isValidNoError) null else "rcode=${decoded.rcode}, answers=${decoded.answers.size}",
                checkedAtMs = checkedAt
            )
        } catch (t: Throwable) {
            DotProbeResult(
                providerId = provider.id,
                dotHostname = provider.dotHostname,
                endpointTried = endpoint,
                succeeded = false,
                rttMs = (clockMs() - checkedAt).coerceAtLeast(0L),
                errorClass = t::class.java.simpleName,
                errorMessage = t.message,
                checkedAtMs = checkedAt
            )
        }

        val updatedProbes = _lastProbesFlow.value.toMutableMap()
        updatedProbes[provider.id] = result
        _lastProbesFlow.value = updatedProbes

        val updatedHealth = _healthFlow.value.toMutableMap()
        updatedHealth[provider.id] = when {
            !result.succeeded -> DnsHealthState.UNREACHABLE
            result.rttMs >= DnsUpstreamSelector.DEFAULT_SLOW_THRESHOLD_MS -> DnsHealthState.DEGRADED
            else -> DnsHealthState.HEALTHY
        }
        _healthFlow.value = updatedHealth
        return result
    }

    fun probeAll(targetProviders: List<DnsProviderSpec> = providers): List<DotProbeResult> =
        targetProviders.map { probeProvider(it) }

    fun publishHealthSnapshot(snapshot: Map<String, DnsHealthState>) {
        _healthFlow.value = snapshot.toMap()
    }

    companion object {
        const val PROBE_HOSTNAME = "www.google.com"
    }
}
