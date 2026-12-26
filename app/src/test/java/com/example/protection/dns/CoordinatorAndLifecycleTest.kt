package com.example.protection.dns

import com.example.data.repository.FreedomRepository
import com.example.protection.coordinator.ProtectionModeCoordinator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CoordinatorAndLifecycleTest {

    @Test
    fun providerSpecs_recordAccurateCapabilitiesAndSniRequirement() {
        assertFalse(DnsProviders.CLEANBROWSING_FAMILY.sniRequired)
        assertTrue(DnsProviders.CLEANBROWSING_FAMILY.safeSearchGuaranteed)
        assertTrue(DnsProviders.CLEANBROWSING_FAMILY.blocksPiracy)
        assertTrue(DnsProviders.CLEANBROWSING_FAMILY.blocksFirefoxCanary)
        assertEquals(YouTubeRestrictedModePolicy.MODERATE, DnsProviders.CLEANBROWSING_FAMILY.youtubeRestrictedLevel)

        assertFalse(DnsProviders.ADGUARD_FAMILY.blocksPiracy)
        assertFalse(DnsProviders.ADGUARD_FAMILY.blocksMixedContent)
        assertTrue(DnsProviders.ADGUARD_FAMILY.blocksFirefoxCanary)

        assertTrue(DnsProviders.CLOUDFLARE_FAMILY.sniRequired)
        assertFalse(DnsProviders.CLOUDFLARE_FAMILY.safeSearchGuaranteed)
        assertEquals(YouTubeRestrictedModePolicy.OFF, DnsProviders.CLOUDFLARE_FAMILY.youtubeRestrictedLevel)
        assertFalse(DnsProviders.CLOUDFLARE_FAMILY.blocksFirefoxCanary)

        val isp = DnsProviders.emergencyIspProvider(listOf("192.168.1.1", "2001:4860:4860::8888"))
        assertTrue(isp.isEmergencyIsp)
        assertEquals(listOf("192.168.1.1"), isp.ipv4Addresses)
        assertEquals(listOf("2001:4860:4860::8888"), isp.ipv6Addresses)
    }

    @Test
    fun coordinator_transitionsBetweenVerifiedPrivateDnsAndEmergencyFallback() {
        val linkFlow = MutableStateFlow(PrivateDnsLinkState())
        val healthFlow = MutableStateFlow(
            DnsProviders.ALL_FILTERED_PROVIDERS.associate { it.id to DnsHealthState.HEALTHY }
        )
        val selector = DnsUpstreamSelector()
        val coordinator = ProtectionModeCoordinator(
            privateDnsStateFlow = linkFlow,
            healthFlow = healthFlow,
            selector = selector,
            scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        )

        assertEquals(DnsEnforcementLayer.UNKNOWN_PENDING_CHECK, coordinator.currentStatus().effectiveLayer)

        // Strict CleanBrowsing healthy -> verified
        linkFlow.value = PrivateDnsLinkState(
            privateDnsActive = true,
            privateDnsHostname = "family-filter-dns.cleanbrowsing.org",
            ispDnsServers = listOf("49.45.0.1"),
            networkAvailable = true,
            updatedAtMs = 1_000L
        )
        var status = coordinator.refreshNow()
        assertEquals(DnsEnforcementLayer.NETWORK_PRIVATE_DNS_VERIFIED, status.effectiveLayer)
        assertFalse(status.emergencyModeActive)
        assertEquals(DnsProviders.CLEANBROWSING_FAMILY_ID, status.activeProviderId)

        // Configured provider unreachable -> emergency fallback
        healthFlow.value = healthFlow.value.toMutableMap().apply {
            put(DnsProviders.CLEANBROWSING_FAMILY_ID, DnsHealthState.UNREACHABLE)
        }
        status = coordinator.refreshNow()
        assertEquals(DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK, status.effectiveLayer)
        assertTrue(status.emergencyModeActive)

        // Recovery clears emergency fallback automatically
        healthFlow.value = healthFlow.value.toMutableMap().apply {
            put(DnsProviders.CLEANBROWSING_FAMILY_ID, DnsHealthState.HEALTHY)
        }
        status = coordinator.refreshNow()
        assertEquals(DnsEnforcementLayer.NETWORK_PRIVATE_DNS_VERIFIED, status.effectiveLayer)
        assertFalse(status.emergencyModeActive)

        // Automatic (opportunistic) -> emergency fallback
        linkFlow.value = linkFlow.value.copy(privateDnsActive = true, privateDnsHostname = null, updatedAtMs = 2_000L)
        status = coordinator.refreshNow()
        assertEquals(DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK, status.effectiveLayer)
        assertTrue(status.emergencyModeActive)

        // Off -> emergency fallback
        linkFlow.value = linkFlow.value.copy(privateDnsActive = false, privateDnsHostname = null, updatedAtMs = 3_000L)
        status = coordinator.refreshNow()
        assertEquals(DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK, status.effectiveLayer)
        assertTrue(status.emergencyModeActive)

        // Unknown hostname -> emergency fallback
        linkFlow.value = linkFlow.value.copy(privateDnsActive = true, privateDnsHostname = "dns.example.invalid", updatedAtMs = 4_000L)
        status = coordinator.refreshNow()
        assertEquals(DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK, status.effectiveLayer)
        assertTrue(status.emergencyModeActive)
    }

    @Test
    fun shouldExpireSessionOnReconcile_fixesRebootStuckBugWithoutWeakeningClockTamperGuard() {
        val startWall = 1_000_000L
        val endWall = startWall + 600_000L // 10 min session
        val endElapsedBeforeReboot = 10_000_000L + 600_000L

        // Same boot, wall clock not expired -> stays active
        assertFalse(
            FreedomRepository.shouldExpireSessionOnReconcile(
                startWallMs = startWall,
                endWallMs = endWall,
                endElapsedRealtimeMs = endElapsedBeforeReboot,
                nowWallMs = startWall + 300_000L,
                nowElapsedRealtimeMs = 10_300_000L
            )
        )

        // Same boot, user rolls wall clock forward by +2 hours -> MUST remain active (anti-tamper!)
        assertFalse(
            FreedomRepository.shouldExpireSessionOnReconcile(
                startWallMs = startWall,
                endWallMs = endWall,
                endElapsedRealtimeMs = endElapsedBeforeReboot,
                nowWallMs = endWall + 7_200_000L,
                nowElapsedRealtimeMs = 10_100_000L
            )
        )

        // Reboot occurred after session expired: elapsedRealtime reset to 15s (remainingMono > plannedDuration) -> EXPIRES
        assertTrue(
            FreedomRepository.shouldExpireSessionOnReconcile(
                startWallMs = startWall,
                endWallMs = endWall,
                endElapsedRealtimeMs = endElapsedBeforeReboot,
                nowWallMs = endWall + 60_000L,
                nowElapsedRealtimeMs = 15_000L
            )
        )

        // Explicit zeroed endElapsedRealtimeMs from onDeviceBooted() -> EXPIRES
        assertTrue(
            FreedomRepository.shouldExpireSessionOnReconcile(
                startWallMs = startWall,
                endWallMs = endWall,
                endElapsedRealtimeMs = 0L,
                nowWallMs = endWall,
                nowElapsedRealtimeMs = 20_000L
            )
        )
    }

    @Test
    fun androidManifest_excludesForbiddenPermissionsAndRegistersExpectedComponents() {
        val candidates = listOf(
            File("src/main/AndroidManifest.xml"),
            File("app/src/main/AndroidManifest.xml")
        )
        val manifestFile = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate AndroidManifest.xml from ${File(".").absolutePath}")
        val xml = manifestFile.readText()
        val xmlNoComments = xml.replace(Regex("<!--[\\s\\S]*?-->"), "")

        assertFalse("SYSTEM_ALERT_WINDOW must be removed", xmlNoComments.contains("SYSTEM_ALERT_WINDOW"))
        assertFalse(
            "BIND_VPN_SERVICE must not be requested as a runtime permission",
            xmlNoComments.contains("<uses-permission android:name=\"android.permission.BIND_VPN_SERVICE\"")
        )
        assertTrue(
            "The VPN service must be protected by Android's binding permission",
            xmlNoComments.contains("android:permission=\"android.permission.BIND_VPN_SERVICE\"")
        )
        assertFalse("WRITE_SECURE_SETTINGS is forbidden", xmlNoComments.contains("WRITE_SECURE_SETTINGS"))
        assertFalse("QUERY_ALL_PACKAGES is forbidden", xmlNoComments.contains("QUERY_ALL_PACKAGES"))

        assertTrue(xmlNoComments.contains("android.permission.ACCESS_NETWORK_STATE"))
        assertTrue(xmlNoComments.contains(".protection.coordinator.FilterListSyncJobService"))
        assertTrue(xmlNoComments.contains("android.permission.BIND_JOB_SERVICE"))
        assertTrue(xmlNoComments.contains(".blocker.FreedomAccessibilityService"))
        assertTrue(xmlNoComments.contains(".protection.dns.DnsOnlyVpnService"))
        assertTrue(xmlNoComments.contains(".ui.SmaranamSettingsTileService"))

        assertFalse(
            "Smaranam must stay hidden from the launcher",
            xmlNoComments.contains("<category android:name=\"android.intent.category.LAUNCHER\" />")
        )
        assertTrue(
            "App info must expose the in-app settings entry",
            xmlNoComments.contains("<action android:name=\"android.intent.action.APPLICATION_PREFERENCES\" />") &&
                xmlNoComments.contains("<category android:name=\"android.intent.category.DEFAULT\" />")
        )
    }

    @Test
    fun providerDirectoryMayChangeHostnamesButCannotChangeProviderIdentityOrCapabilities() {
        val original = DnsProviders.ALL_FILTERED_PROVIDERS.associate { it.id to it.dotHostname }
        val proposed = mapOf(
            DnsProviders.CLEANBROWSING_FAMILY_ID to "family-alt.cleanbrowsing.org",
            DnsProviders.ADGUARD_FAMILY_ID to "family-alt.adguard-dns.com",
            DnsProviders.CLOUDFLARE_FAMILY_ID to "family-alt.cloudflare-dns.com"
        )
        try {
            assertFalse(
                DnsProviders.installHostnameOverrides(
                    proposed + (DnsProviders.ADGUARD_FAMILY_ID to "attacker.example")
                )
            )
            assertTrue(DnsProviders.installHostnameOverrides(proposed))
            val updated = DnsProviders.ALL_FILTERED_PROVIDERS.associateBy { it.id }
            assertEquals(proposed[DnsProviders.CLEANBROWSING_FAMILY_ID], updated[DnsProviders.CLEANBROWSING_FAMILY_ID]?.dotHostname)
            assertEquals(proposed[DnsProviders.ADGUARD_FAMILY_ID], updated[DnsProviders.ADGUARD_FAMILY_ID]?.dotHostname)
            assertEquals(proposed[DnsProviders.CLOUDFLARE_FAMILY_ID], updated[DnsProviders.CLOUDFLARE_FAMILY_ID]?.dotHostname)

            // Remote metadata cannot downgrade or upgrade the locally defined filtering claims.
            assertTrue(updated.getValue(DnsProviders.CLEANBROWSING_FAMILY_ID).safeSearchGuaranteed)
            assertTrue(updated.getValue(DnsProviders.ADGUARD_FAMILY_ID).safeSearchGuaranteed)
            assertFalse(updated.getValue(DnsProviders.CLOUDFLARE_FAMILY_ID).safeSearchGuaranteed)
            assertEquals(
                original.keys,
                updated.keys
            )

            val selector = DnsUpstreamSelector()
            selector.updateProviders(updated.values.toList())
            assertEquals(proposed[DnsProviders.CLEANBROWSING_FAMILY_ID],
                selector.providers.first { it.id == DnsProviders.CLEANBROWSING_FAMILY_ID }.dotHostname)
        } finally {
            assertTrue(DnsProviders.installHostnameOverrides(original))
        }
    }
}
