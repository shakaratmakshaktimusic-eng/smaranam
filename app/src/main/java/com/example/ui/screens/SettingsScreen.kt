package com.example.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import android.content.Intent
import android.provider.Settings
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.blocker.PermissionStatusChecker
import com.example.domain.FilterUpdateFrequency
import com.example.protection.dns.DnsEnforcementLayer
import com.example.protection.dns.DnsProviders
import com.example.ui.FreedomUiState
import com.example.ui.theme.DevotionalArtworkBanner
import com.example.ui.theme.FreedomGlass
import com.example.ui.theme.GlassCard
import com.example.ui.theme.GlassDivider
import com.example.ui.theme.GlassSegmentedControl
import com.example.ui.theme.SmaranamIcons

@Composable
fun SettingsScreen(
    uiState: FreedomUiState,
    permissionChecker: PermissionStatusChecker,
    onRunDotDiagnostic: () -> Unit,
    onRefreshDnsStatus: () -> Unit,
    onUpdateFilterListsNow: () -> Unit,
    onSetFilterUpdateFrequency: (FilterUpdateFrequency) -> Unit,
    onAddAllowedWebsite: (String) -> Unit,
    onRemoveAllowedWebsite: (String) -> Unit,
    isDnsVpnActive: Boolean,
    onStartDnsVpn: () -> Unit,
    onStopDnsVpn: () -> Unit,
    modifier: Modifier = Modifier
) {
    val g = FreedomGlass.colors
    val context = LocalContext.current
    val permissions = uiState.permissions
    val dnsStatus = uiState.dnsStatus
    val diagnostic = uiState.lastDotDiagnostic

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        item {
            DevotionalArtworkBanner(
                drawableResId = R.drawable.img_sessions_temple_twilight,
                contentDescription = "Devotional twilight artwork",
                overline = "SMARANAM PROTECTION",
                title = "Settings",
                subtitle = "Website filters and SafeSearch protection.",
                minHeight = 132.dp,
                badgeText = if (permissions?.isCoreBlockingReady == true) "Accessibility enabled" else "Setup needed"
            )
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Network SafeSearch",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = g.textPrimary
                )
                GlassCard(contentPadding = PaddingValues(18.dp)) {
                    val layerLabel = when (dnsStatus?.effectiveLayer) {
                        DnsEnforcementLayer.NETWORK_PRIVATE_DNS_VERIFIED -> "Android Private DNS"
                        DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK -> "Accessibility fallback"
                        DnsEnforcementLayer.LOCAL_DOT_BRIDGE_POC -> "Local DNS bridge test"
                        else -> "Checking network DNS"
                    }
                    val layerColor = when (dnsStatus?.effectiveLayer) {
                        DnsEnforcementLayer.NETWORK_PRIVATE_DNS_VERIFIED -> g.shieldActive
                        DnsEnforcementLayer.EMERGENCY_ACCESSIBILITY_FALLBACK -> g.lockedAmber
                        else -> g.textSecondary
                    }
                    Text(
                        text = layerLabel,
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = layerColor
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = dnsStatus?.statusSummary ?: "Reading Android Private DNS status…",
                        style = MaterialTheme.typography.bodySmall,
                        color = g.textSecondary
                    )
                    Spacer(Modifier.height(10.dp))
                    GlassDivider()
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Recommended filtered DNS",
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
                        color = g.textPrimary
                    )
                    Text(
                        text = DnsProviders.CLEANBROWSING_FAMILY.dotHostname,
                        style = MaterialTheme.typography.bodyMedium,
                        color = g.primaryAccent,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                copyText(context, DnsProviders.CLEANBROWSING_FAMILY.dotHostname)
                            }
                            .padding(vertical = 6.dp)
                    )
                    Text(
                        text = "Alternative: ${DnsProviders.ADGUARD_FAMILY.dotHostname}",
                        style = MaterialTheme.typography.bodySmall,
                        color = g.textSecondary,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                copyText(context, DnsProviders.ADGUARD_FAMILY.dotHostname)
                            }
                            .padding(vertical = 6.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Open Android Private DNS settings",
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                        color = g.primaryAccent,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                onRefreshDnsStatus()
                                runCatching {
                                    context.startActivity(permissionChecker.createPrivateDnsSettingsIntent())
                                }
                            }
                            .padding(vertical = 8.dp)
                    )
                    Text(
                        text = if (uiState.isRunningDotDiagnostic) "Testing filtered DNS providers…" else "Test DNS providers",
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                        color = if (uiState.isRunningDotDiagnostic) g.textSecondary else g.shieldActive,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(enabled = !uiState.isRunningDotDiagnostic) { onRunDotDiagnostic() }
                            .padding(vertical = 8.dp)
                    )
                    if (diagnostic != null) {
                        Spacer(Modifier.height(6.dp))
                        Text(diagnostic.summary, color = g.textPrimary, style = MaterialTheme.typography.bodySmall)
                        diagnostic.providerProbeResults.forEach { probe ->
                            val status = if (probe.succeeded) "Reachable (${probe.rttMs} ms)" else "Unavailable (${probe.errorClass ?: "error"})"
                            Text(
                                text = "${probe.dotHostname}: $status",
                                color = if (probe.succeeded) g.shieldActive else g.lockedAmber,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "A provider connectivity test is not proof that system DNS traffic is passing through Smaranam.",
                        style = MaterialTheme.typography.bodySmall,
                        color = g.textSecondary
                    )
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Device-wide DNS protection",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = g.textPrimary
                )
                GlassCard(contentPadding = PaddingValues(18.dp)) {
                    Text(
                        text = if (isDnsVpnActive) {
                            "Active • DNS protection running"
                        } else {
                            "Off • device DNS is not routed through Smaranam"
                        },
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = if (isDnsVpnActive) g.shieldActive else g.textSecondary
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = if (isDnsVpnActive) {
                            "DNS requests remain routed through Smaranam. Local website rules and SafeSearch rewriting are applied before DNS responses are returned."
                        } else {
                            "Start the DNS tunnel to route Android DNS traffic through Smaranam. Android will ask for VPN consent before activating it."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = g.textSecondary
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = if (isDnsVpnActive) "Stop device-wide DNS protection" else "Enable device-wide DNS protection",
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                        color = if (isDnsVpnActive) g.lockedAmber else g.primaryAccent,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { if (isDnsVpnActive) onStopDnsVpn() else onStartDnsVpn() }
                            .padding(vertical = 8.dp)
                    )
                    Text(
                        text = "Android displays a VPN icon and an ongoing notification while this protection is active. Smaranam does not hide either indicator.",
                        style = MaterialTheme.typography.bodySmall,
                        color = g.textSecondary
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Open Android VPN settings",
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                        color = g.primaryAccent,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                runCatching {
                                    context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                                }
                            }
                            .padding(vertical = 8.dp)
                    )
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Website filter lists",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = g.textPrimary
                )
                GlassCard(contentPadding = PaddingValues(18.dp)) {
                    Text(
                        text = "Update frequency",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                        color = g.textPrimary
                    )
                    Spacer(Modifier.height(10.dp))
                    GlassSegmentedControl(
                        options = FilterUpdateFrequency.entries.map { it.label },
                        selectedIndex = FilterUpdateFrequency.entries.indexOf(uiState.filterUpdateFrequency).coerceAtLeast(0),
                        onSelect = { index -> FilterUpdateFrequency.entries.getOrNull(index)?.let(onSetFilterUpdateFrequency) },
                        testTagPrefix = "filter_update_frequency"
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Daily updates are the default. Android may defer background jobs to save battery; cached lists remain available offline.",
                        style = MaterialTheme.typography.bodySmall,
                        color = g.textSecondary
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Update lists now",
                        style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                        color = g.primaryAccent,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onUpdateFilterListsNow() }
                            .padding(vertical = 8.dp)
                    )
                }
            }
        }

        item {
            var allowedWebsiteInput by remember { mutableStateOf("") }
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Website exceptions",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = g.textPrimary
                )
                GlassCard(contentPadding = PaddingValues(14.dp)) {
                    Text(
                        text = "Add domains or specific URL patterns to allow through ordinary website category/custom-domain filters. SafeSearch rewriting remains active for supported search engines.",
                        style = MaterialTheme.typography.bodySmall,
                        color = g.textSecondary
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = allowedWebsiteInput,
                        onValueChange = { allowedWebsiteInput = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text("Domain or URL") },
                        placeholder = { Text("vedabase.io or example.com/study") }
                    )
                    Spacer(Modifier.height(6.dp))
                    Button(
                        onClick = {
                            val value = allowedWebsiteInput.trim()
                            if (value.isNotEmpty()) {
                                onAddAllowedWebsite(value)
                                allowedWebsiteInput = ""
                            }
                        },
                        enabled = allowedWebsiteInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Add website exception")
                    }
                    if (uiState.allowedWebsites.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        GlassDivider()
                        uiState.allowedWebsites.forEachIndexed { index, item ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = item.pattern,
                                    color = g.textPrimary,
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.weight(1f)
                                )
                                Text(
                                    text = "Remove",
                                    color = g.lockedAmber,
                                    style = MaterialTheme.typography.labelLarge,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable { onRemoveAllowedWebsite(item.pattern) }
                                        .padding(horizontal = 8.dp, vertical = 6.dp)
                                )
                            }
                            if (index < uiState.allowedWebsites.lastIndex) GlassDivider()
                        }
                    } else {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "No website exceptions added.",
                            color = g.textSecondary,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Required access",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = g.textPrimary
                )
                GlassCard(contentPadding = PaddingValues(vertical = 4.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                runCatching {
                                    context.startActivity(permissionChecker.createAccessibilitySettingsIntent())
                                }
                            }
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("♧", color = g.primaryAccent, style = MaterialTheme.typography.titleLarge)
                        Spacer(Modifier.height(0.dp))
                        Column(modifier = Modifier.weight(1f).padding(start = 12.dp)) {
                            Text("Accessibility service", color = g.textPrimary, fontWeight = FontWeight.SemiBold)
                            Text(
                                "Required to enforce browser website rules and protect SafeSearch in the Google app.",
                                color = g.textSecondary,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Text(
                            if (permissions?.accessibilityEnabled == true && permissions.accessibilityServiceConnected) "Enabled" else "Set up",
                            color = if (permissions?.accessibilityEnabled == true && permissions.accessibilityServiceConnected) g.shieldActive else g.lockedAmber,
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold)
                        )
                    }

                    GlassDivider()

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                runCatching {
                                    context.startActivity(permissionChecker.createBatteryOptimizationIntent())
                                }
                            }
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("▰", color = g.primaryAccent, style = MaterialTheme.typography.titleLarge)
                        Column(modifier = Modifier.weight(1f).padding(start = 12.dp)) {
                            Text("Unrestricted background use", color = g.textPrimary, fontWeight = FontWeight.SemiBold)
                            Text(
                                "Allow Smaranam to run without battery optimization so protection is less likely to be stopped in the background. This can increase battery use.",
                                color = g.textSecondary,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Text(
                            if (permissions?.batteryOptimizationIgnored == true) "Allowed" else "Allow",
                            color = if (permissions?.batteryOptimizationIgnored == true) g.shieldActive else g.lockedAmber,
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold)
                        )
                    }
                }
            }
        }
    }
}

private fun copyText(context: android.content.Context, value: String) {
    val clipboard = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE)
        as? android.content.ClipboardManager
    clipboard?.setPrimaryClip(android.content.ClipData.newPlainText("Private DNS hostname", value))
    android.widget.Toast.makeText(context, "Copied DNS hostname", android.widget.Toast.LENGTH_SHORT).show()
}
