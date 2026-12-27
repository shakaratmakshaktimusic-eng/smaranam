package com.example.protection.dns

import android.os.SystemClock

/**
 * Stateful, thread-safe DoT upstream health, hysteresis, backoff, failover, and recovery selector.
 *
 * Designed for unreliable mobile networks (e.g. India rural/weak signal):
 * - Ignores isolated single transient failures (configurable hysteresis threshold, default 2).
 * - Flags slow responses (>= slowThresholdMs, default 2500ms) as DEGRADED.
 * - Uses exponential backoff (30s .. 300s) before re-probing UNREACHABLE providers.
 * - Switches across filtered providers before falling back to [DnsProviders.emergencyIspProvider].
 * - Requires consecutive healthy probes (recoverySuccessThreshold = 2) before restoring preferred provider.
 */
class DnsUpstreamSelector(
    providers: List<DnsProviderSpec> = DnsProviders.ALL_FILTERED_PROVIDERS,
    private val preferredProviderId: String = DnsProviders.CLEANBROWSING_FAMILY_ID,
    private val slowThresholdMs: Long = DEFAULT_SLOW_THRESHOLD_MS,
    private val failureThreshold: Int = DEFAULT_FAILURE_THRESHOLD,
    private val recoverySuccessThreshold: Int = DEFAULT_RECOVERY_SUCCESS_THRESHOLD,
    private val initialBackoffMs: Long = DEFAULT_INITIAL_BACKOFF_MS,
    private val maxBackoffMs: Long = DEFAULT_MAX_BACKOFF_MS,
    private val clockMs: () -> Long = { SystemClock.elapsedRealtime() }
) {
    @Volatile
    var providers: List<DnsProviderSpec> = providers.toList()
        private set

    private data class ProviderRuntimeState(
        var health: DnsHealthState = DnsHealthState.HEALTHY,
        var consecutiveFailures: Int = 0,
        var consecutiveSuccesses: Int = 0,
        var backoffMs: Long = 0L,
        var retryAfterMs: Long = 0L,
        var lastRttMs: Long? = null,
        var lastError: String? = null
    )

    private val states = LinkedHashMap<String, ProviderRuntimeState>().apply {
        for (p in providers) {
            put(p.id, ProviderRuntimeState())
        }
    }

    @Volatile
    private var activeProviderId: String = providers.firstOrNull { it.id == preferredProviderId }?.id
        ?: providers.firstOrNull()?.id
        ?: DnsProviders.EMERGENCY_ISP_ID

    @Volatile
    private var currentPreferredId: String = activeProviderId

    // Starts only when every filtered provider has crossed the unreachable threshold.
    private var allFilteredUnavailableSinceMs: Long? = null

    @Synchronized
    fun updateProviders(updated: List<DnsProviderSpec>) {
        require(updated.map { it.id }.toSet() == providers.map { it.id }.toSet()) {
            "Provider directory may not add, remove, or rename provider identities"
        }
        providers = updated.toList()
        states.clear()
        for (provider in providers) states[provider.id] = ProviderRuntimeState()
        activeProviderId = providers.firstOrNull { it.id == currentPreferredId }?.id
            ?: providers.firstOrNull()?.id
            ?: DnsProviders.EMERGENCY_ISP_ID
        allFilteredUnavailableSinceMs = null
    }

    @Synchronized
    fun setPreferredProvider(providerId: String) {
        if (providers.any { it.id == providerId }) {
            currentPreferredId = providerId
            reselectActiveLocked(clockMs())
        }
    }

    @Synchronized
    fun recordProbeResult(result: DotProbeResult) {
        if (result.succeeded) {
            recordSuccess(result.providerId, result.rttMs)
        } else {
            recordFailure(result.providerId, result.errorMessage ?: result.errorClass ?: "probe_failed")
        }
    }

    @Synchronized
    fun recordSuccess(providerId: String, rttMs: Long) {
        val state = states[providerId] ?: return
        val now = clockMs()
        state.lastRttMs = rttMs
        state.lastError = null
        state.consecutiveFailures = 0
        state.consecutiveSuccesses += 1

        val isSlow = rttMs >= slowThresholdMs
        if (isSlow) {
            state.health = DnsHealthState.DEGRADED
            state.backoffMs = 0L
            state.retryAfterMs = 0L
        } else {
            when (state.health) {
                DnsHealthState.UNREACHABLE -> {
                    // A valid answer proves this provider is no longer continuously unreachable.
                    // Keep it DEGRADED until the recovery threshold is met, but cancel backoff
                    // and the all-providers-unavailable timer immediately.
                    state.health = if (state.consecutiveSuccesses >= recoverySuccessThreshold) {
                        DnsHealthState.HEALTHY
                    } else {
                        DnsHealthState.DEGRADED
                    }
                    state.backoffMs = 0L
                    state.retryAfterMs = 0L
                }
                DnsHealthState.DEGRADED -> {
                    if (state.consecutiveSuccesses >= recoverySuccessThreshold) {
                        state.health = DnsHealthState.HEALTHY
                    }
                }
                DnsHealthState.HEALTHY -> {
                    state.backoffMs = 0L
                    state.retryAfterMs = 0L
                }
            }
        }
        updateAllFilteredUnavailableSinceLocked(now)
        reselectActiveLocked(now)
    }

    @Synchronized
    fun recordFailure(providerId: String, reason: String) {
        val state = states[providerId] ?: return
        val now = clockMs()
        state.consecutiveSuccesses = 0
        state.consecutiveFailures += 1
        state.lastError = reason

        if (state.consecutiveFailures >= failureThreshold) {
            state.health = DnsHealthState.UNREACHABLE
            val nextBackoff = if (state.backoffMs <= 0L) {
                initialBackoffMs
            } else {
                (state.backoffMs * 2L).coerceAtMost(maxBackoffMs)
            }
            state.backoffMs = nextBackoff
            state.retryAfterMs = now + nextBackoff
        } else {
            // Hysteresis: single failure marks DEGRADED without immediate flapping off preferred.
            if (state.health == DnsHealthState.HEALTHY) {
                state.health = DnsHealthState.DEGRADED
            }
        }
        updateAllFilteredUnavailableSinceLocked(now)
        reselectActiveLocked(now)
    }

    @Synchronized
    fun selectUpstream(ispDnsServers: List<String> = emptyList()): DnsProviderSpec {
        val now = clockMs()
        reselectActiveLocked(now)
        return providers.firstOrNull { it.id == activeProviderId }
            ?: DnsProviders.emergencyIspProvider(ispDnsServers)
    }

    /**
     * Ordered list of filtered providers to attempt for a single query (active first, then remaining
     * non-UNREACHABLE providers, then any providers whose backoff window has expired).
     */
    @Synchronized
    fun candidateOrder(): List<DnsProviderSpec> {
        val now = clockMs()
        val prioritized = ArrayList<DnsProviderSpec>(providers.size)
        val orderedSpecs = buildList {
            providers.firstOrNull { it.id == currentPreferredId }?.let { add(it) }
            providers.filter { it.id != currentPreferredId }.forEach { add(it) }
        }
        // 1. Healthy
        orderedSpecs.filter { states[it.id]?.health == DnsHealthState.HEALTHY }.forEach { prioritized.add(it) }
        // 2. Degraded (still usable before failover/ISP)
        orderedSpecs.filter { states[it.id]?.health == DnsHealthState.DEGRADED }.forEach { prioritized.add(it) }
        // 3. Unreachable whose backoff elapsed (recovery candidates)
        orderedSpecs.filter {
            val s = states[it.id]
            s != null && s.health == DnsHealthState.UNREACHABLE && now >= s.retryAfterMs
        }.forEach { prioritized.add(it) }
        return prioritized
    }

    @Synchronized
    fun providersDueForProbe(): List<DnsProviderSpec> {
        val now = clockMs()
        return providers.filter { spec ->
            val st = states[spec.id] ?: return@filter false
            st.health != DnsHealthState.UNREACHABLE || now >= st.retryAfterMs
        }
    }

    @Synchronized
    fun currentActiveProviderId(): String = activeProviderId

    @Synchronized
    fun currentHealthSnapshot(): Map<String, DnsHealthState> =
        states.mapValues { it.value.health }

    @Synchronized
    fun allFilteredProvidersUnreachable(): Boolean = allFilteredProvidersUnreachableLocked()

    /** True only after every filtered upstream has stayed unreachable for the full grace period. */
    @Synchronized
    fun isEmergencyIspFallbackReady(): Boolean {
        val unavailableSince = allFilteredUnavailableSinceMs ?: return false
        val now = clockMs()
        return allFilteredProvidersUnreachableLocked() &&
            now >= unavailableSince &&
            now - unavailableSince >= EMERGENCY_ISP_FALLBACK_GRACE_MS
    }

    @Synchronized
    fun currentBackoffMs(providerId: String): Long = states[providerId]?.backoffMs ?: 0L

    @Synchronized
    fun resetOnNetworkChange() {
        for (state in states.values) {
            state.retryAfterMs = 0L
        }
        // Give a new network a fresh grace period before using its system DNS servers.
        allFilteredUnavailableSinceMs = null
        updateAllFilteredUnavailableSinceLocked(clockMs())
    }

    private fun allFilteredProvidersUnreachableLocked(): Boolean =
        providers.isNotEmpty() && providers.all { states[it.id]?.health == DnsHealthState.UNREACHABLE }

    private fun updateAllFilteredUnavailableSinceLocked(nowMs: Long) {
        if (allFilteredProvidersUnreachableLocked()) {
            if (allFilteredUnavailableSinceMs == null) allFilteredUnavailableSinceMs = nowMs
        } else {
            allFilteredUnavailableSinceMs = null
        }
    }

    private fun reselectActiveLocked(now: Long) {
        val ordered = buildList {
            providers.firstOrNull { it.id == currentPreferredId }?.let { add(it) }
            providers.filter { it.id != currentPreferredId }.forEach { add(it) }
        }
        val preferredState = states[currentPreferredId]
        val activeState = states[activeProviderId]

        // Switch back to preferred ONLY once it is HEALTHY (recovery threshold met).
        if (preferredState?.health == DnsHealthState.HEALTHY) {
            activeProviderId = currentPreferredId
            return
        }

        // Stay on current active filtered provider if it is still HEALTHY or DEGRADED
        // (prevents flapping during single transient glitches).
        if (activeState != null && activeProviderId != DnsProviders.EMERGENCY_ISP_ID &&
            activeState.health != DnsHealthState.UNREACHABLE
        ) {
            return
        }

        // Otherwise pick the first HEALTHY filtered provider, else first DEGRADED.
        val healthy = ordered.firstOrNull { states[it.id]?.health == DnsHealthState.HEALTHY }
        if (healthy != null) {
            activeProviderId = healthy.id
            return
        }
        val degraded = ordered.firstOrNull { states[it.id]?.health == DnsHealthState.DEGRADED }
        if (degraded != null) {
            activeProviderId = degraded.id
            return
        }

        // All filtered providers are UNREACHABLE. Keep the preferred filtered selection
        // during the grace period; expose emergency ISP DNS only after the full 30 seconds.
        val unavailableSince = allFilteredUnavailableSinceMs
        val graceElapsed = unavailableSince != null &&
            now >= unavailableSince &&
            now - unavailableSince >= EMERGENCY_ISP_FALLBACK_GRACE_MS
        activeProviderId = if (graceElapsed) DnsProviders.EMERGENCY_ISP_ID else currentPreferredId
    }

    companion object {
        const val DEFAULT_SLOW_THRESHOLD_MS = 2_500L
        const val DEFAULT_FAILURE_THRESHOLD = 2
        const val DEFAULT_RECOVERY_SUCCESS_THRESHOLD = 2
        const val DEFAULT_INITIAL_BACKOFF_MS = 30_000L
        const val DEFAULT_MAX_BACKOFF_MS = 300_000L
        const val EMERGENCY_ISP_FALLBACK_GRACE_MS = 30_000L
    }
}
