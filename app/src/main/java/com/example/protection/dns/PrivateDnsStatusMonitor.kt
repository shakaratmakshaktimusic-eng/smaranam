package com.example.protection.dns

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.os.Build
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class PrivateDnsLinkState(
    val privateDnsActive: Boolean = false,
    val privateDnsHostname: String? = null,
    val ispDnsServers: List<String> = emptyList(),
    val networkAvailable: Boolean = false,
    val updatedAtMs: Long = 0L
)

/**
 * Read-only Android Private DNS & ISP DNS observer using ConnectivityManager.NetworkCallback
 * and LinkProperties (API 28+ guarded for Private DNS methods).
 *
 * Uses zero WRITE_SECURE_SETTINGS and zero VpnService.
 */
class PrivateDnsStatusMonitor(
    context: Context,
    private val onNetworkChanged: (() -> Unit)? = null
) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    private val _statusFlow = MutableStateFlow(PrivateDnsLinkState())
    val statusFlow: StateFlow<PrivateDnsLinkState> = _statusFlow.asStateFlow()

    @Volatile
    private var registered = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            refreshFromLinkProperties(network)
            onNetworkChanged?.invoke()
        }

        override fun onLost(network: Network) {
            refreshCurrentActiveNetwork()
            onNetworkChanged?.invoke()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            updateFromLinkProperties(linkProperties)
        }
    }

    fun start() {
        val cm = connectivityManager ?: return
        if (registered) return
        refreshCurrentActiveNetwork()
        runCatching {
            cm.registerDefaultNetworkCallback(networkCallback)
            registered = true
        }
    }

    fun stop() {
        val cm = connectivityManager ?: return
        if (!registered) return
        runCatching { cm.unregisterNetworkCallback(networkCallback) }
        registered = false
    }

    fun refreshCurrentActiveNetwork(): PrivateDnsLinkState {
        val cm = connectivityManager ?: return _statusFlow.value
        val activeNetwork = runCatching { cm.activeNetwork }.getOrNull()
        return if (activeNetwork != null) {
            refreshFromLinkProperties(activeNetwork)
        } else {
            val state = PrivateDnsLinkState(
                privateDnsActive = false,
                privateDnsHostname = null,
                ispDnsServers = emptyList(),
                networkAvailable = false,
                updatedAtMs = System.currentTimeMillis()
            )
            _statusFlow.value = state
            state
        }
    }

    private fun refreshFromLinkProperties(network: Network): PrivateDnsLinkState {
        val cm = connectivityManager ?: return _statusFlow.value
        val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
            ?: return _statusFlow.value
        return updateFromLinkProperties(lp)
    }

    private fun updateFromLinkProperties(linkProperties: LinkProperties): PrivateDnsLinkState {
        val dnsServers = runCatching {
            linkProperties.dnsServers.mapNotNull { it.hostAddress }
        }.getOrDefault(emptyList())

        val privateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { linkProperties.isPrivateDnsActive }.getOrDefault(false)
        } else {
            false
        }
        val privateDnsHost = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { linkProperties.privateDnsServerName }.getOrNull()
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
        } else {
            null
        }
        val state = PrivateDnsLinkState(
            privateDnsActive = privateDnsActive,
            privateDnsHostname = privateDnsHost,
            ispDnsServers = dnsServers,
            networkAvailable = true,
            updatedAtMs = System.currentTimeMillis()
        )
        _statusFlow.value = state
        return state
    }
}
