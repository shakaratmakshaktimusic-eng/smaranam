package com.example

import android.app.Application
import com.example.blocker.PermissionStatusChecker
import com.example.blocker.SessionAlarmScheduler
import com.example.data.local.FastBlockStateStore
import com.example.data.local.FreedomDatabase
import com.example.data.repository.FreedomRepository
import com.example.data.repository.InstalledAppsProvider
import com.example.data.sync.FilterListSyncEngine
import com.example.domain.CompactDomainIndex
import com.example.protection.coordinator.DnsHealthCheckJobService
import com.example.protection.coordinator.DnsProviderDirectoryJobService
import com.example.protection.coordinator.FilterListSyncJobService
import com.example.protection.coordinator.ProtectionModeCoordinator
import com.example.protection.dns.DnsProviderDirectorySync
import com.example.protection.dns.DnsResponseCache
import com.example.protection.dns.DnsUpstreamSelector
import com.example.protection.dns.DotClient
import com.example.protection.dns.DotHealthMonitor
import com.example.protection.dns.LocalDotBindProbe
import com.example.protection.dns.PrivateDnsStatusMonitor
import com.example.protection.web.WebPolicyEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Minimal application graph for explicit app/site blocking, focus sessions and devotional content.
 * No Companion, conversational model, semantic/visual classifier, voice agent or cloud-AI runtime
 * is created or started from Application.onCreate().
 */
class FreedomContainer(app: Application) {
    val database: FreedomDatabase = FreedomDatabase.getInstance(app)
    val fastStore: FastBlockStateStore = FastBlockStateStore(app)
    val domainIndex: CompactDomainIndex = CompactDomainIndex()
    val webPolicyEngine: WebPolicyEngine = WebPolicyEngine(domainIndex)
    val installedAppsProvider: InstalledAppsProvider = InstalledAppsProvider(app)
    val alarmScheduler: SessionAlarmScheduler = SessionAlarmScheduler(app)
    val permissionChecker: PermissionStatusChecker = PermissionStatusChecker(app)
    val youtubeChannelResolver: com.example.data.remote.YouTubeChannelResolver =
        com.example.data.remote.YouTubeChannelResolver()
    val filterSyncEngine: FilterListSyncEngine = FilterListSyncEngine(
        context = app,
        dao = database.freedomDao(),
        fastStore = fastStore,
        domainIndex = domainIndex
    )
    val dnsResponseCache: DnsResponseCache = DnsResponseCache()
    val dnsUpstreamSelector: DnsUpstreamSelector = DnsUpstreamSelector(
        preferredProviderId = fastStore.getPreferredDnsProviderId()
    )
    val dotHealthMonitor: DotHealthMonitor = DotHealthMonitor(dotClient = DotClient())
    val dnsProviderDirectorySync: DnsProviderDirectorySync = DnsProviderDirectorySync(
        context = app,
        healthMonitor = dotHealthMonitor,
        selector = dnsUpstreamSelector,
        responseCache = dnsResponseCache
    )
    val privateDnsStatusMonitor: PrivateDnsStatusMonitor = PrivateDnsStatusMonitor(
        context = app,
        onNetworkChanged = {
            dnsResponseCache.clearOnNetworkChange()
            dnsUpstreamSelector.resetOnNetworkChange()
        }
    )
    val localDotBindProbe: LocalDotBindProbe = LocalDotBindProbe(
        privateDnsStatusMonitor = privateDnsStatusMonitor,
        healthMonitor = dotHealthMonitor
    )
    val protectionModeCoordinator: ProtectionModeCoordinator = ProtectionModeCoordinator(
        privateDnsStateFlow = privateDnsStatusMonitor.statusFlow,
        healthFlow = dotHealthMonitor.healthFlow,
        selector = dnsUpstreamSelector,
        dotHealthMonitor = dotHealthMonitor,
        emergencyFallbackEnabledProvider = { fastStore.isEmergencyDnsFallbackEnabled() }
    )
    /**
     * Shared throttle for process startup and JobScheduler. No timers or busy polling:
     * at most one full DoT probe pass per hour, with Android free to batch the periodic job.
     */
    fun runDnsHealthProbeIfDue(): Boolean {
        val now = System.currentTimeMillis()
        if (now - fastStore.getLastDnsHealthProbeMs() < DNS_HEALTH_INTERVAL_MS) return false
        protectionModeCoordinator.runHealthProbeCycle()
        fastStore.setLastDnsHealthProbeMs(now)
        if (dnsUpstreamSelector.allFilteredProvidersUnreachable()) {
            // Emergency discovery is separately backoff-limited by DnsProviderDirectorySync.
            dnsProviderDirectorySync.refreshIfDue(force = true)
        }
        protectionModeCoordinator.refreshNow()
        return true
    }

    companion object {
        private const val DNS_HEALTH_INTERVAL_MS = 60L * 60L * 1_000L
    }

    val repository: FreedomRepository = FreedomRepository(
        context = app,
        dao = database.freedomDao(),
        fastStore = fastStore,
        installedAppsProvider = installedAppsProvider,
        alarmScheduler = alarmScheduler,
        filterSyncEngine = filterSyncEngine,
        youtubeChannelResolver = youtubeChannelResolver
    )
}

class FreedomApplication : Application() {
    lateinit var container: FreedomContainer
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        // Apply the last verified endpoint directory before constructing the DNS selector.
        DnsProviderDirectorySync.restoreCached(this)
        container = FreedomContainer(this)
        runCatching { DnsProviderDirectoryJobService.schedule(this) }
        runCatching { DnsHealthCheckJobService.schedule(this) }
        runCatching { container.privateDnsStatusMonitor.start() }
        runCatching { container.protectionModeCoordinator.start() }
        runCatching {
            FilterListSyncJobService.schedule(this, container.fastStore.getFilterUpdateFrequency())
        }
        appScope.launch {
            runCatching { container.repository.initialize() }
            runCatching { container.runDnsHealthProbeIfDue() }
            // The Gemini-backed hostname directory is checked at most every 90 days.
            runCatching { container.dnsProviderDirectorySync.refreshIfDue() }
            runCatching { container.protectionModeCoordinator.refreshNow() }
        }
    }
}
