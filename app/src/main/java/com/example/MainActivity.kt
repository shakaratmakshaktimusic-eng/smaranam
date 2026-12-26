package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.FreedomViewModel
import com.example.protection.dns.DnsOnlyVpnService
import com.example.ui.screens.BlocklistsScreen
import com.example.ui.screens.SessionsScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.FocusHomeScreen
import com.example.ui.screens.YouTubeStudyManagerView
import com.example.ui.theme.BackdropMood
import com.example.ui.theme.ForestGlassBackdrop
import com.example.ui.theme.FreedomGlass
import com.example.ui.theme.FreedomMotion
import com.example.ui.theme.FreedomTheme
import com.example.ui.theme.SmaranamIcons
import com.example.ui.theme.rememberFreedomHaptics

private enum class FreedomTab(
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val tag: String
) {
    TODAY("Home", Icons.Rounded.Home, Icons.Outlined.Home, "nav_home"),
    SESSIONS("Sessions", SmaranamIcons.Flag, SmaranamIcons.FlagOutlined, "nav_sessions"),
    BLOCKLISTS("Allowlist", SmaranamIcons.Shield, SmaranamIcons.ShieldOutlined, "nav_allowlist"),
    SETTINGS("Settings", Icons.Rounded.Settings, Icons.Outlined.Settings, "nav_settings")
}

private val DockShape = RoundedCornerShape(26.dp)
private val DockCapsuleShape = RoundedCornerShape(20.dp)

class MainActivity : ComponentActivity() {

    private val viewModel: FreedomViewModel by viewModels()
    private lateinit var vpnConsentLauncher: ActivityResultLauncher<Intent>
    private lateinit var notificationPermissionLauncher: ActivityResultLauncher<String>

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        notificationPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { granted ->
            if (granted) launchVpnConsent()
            else android.widget.Toast.makeText(
                this,
                "Allow notifications so Android can show the active DNS protection status.",
                android.widget.Toast.LENGTH_LONG
            ).show()
        }
        vpnConsentLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { result ->
            if (result.resultCode == Activity.RESULT_OK) startDnsVpnService()
        }
        enableEdgeToEdge()
        setContent {
            val themeMode by viewModel.themeMode.collectAsStateWithLifecycle()
            FreedomTheme(themeMode = themeMode) {
                FreedomAppRoot(
                    viewModel = viewModel,
                    onStartDnsVpn = { requestDnsVpnStart() },
                    onStopDnsVpn = { stopDnsVpnService() }
                )
            }
        }
    }

    private fun requestDnsVpnStart() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        launchVpnConsent()
    }

    private fun launchVpnConsent() {
        val consentIntent = VpnService.prepare(this)
        if (consentIntent != null) {
            vpnConsentLauncher.launch(consentIntent)
        } else {
            startDnsVpnService()
        }
    }

    private fun startDnsVpnService() {
        val intent = Intent(this, DnsOnlyVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ContextCompat.startForegroundService(this, intent)
        } else {
            startService(intent)
        }
    }

    private fun stopDnsVpnService() {
        stopService(Intent(this, DnsOnlyVpnService::class.java))
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshPermissions()
    }

}

@Composable
private fun FreedomAppRoot(
    viewModel: FreedomViewModel,
    onStartDnsVpn: () -> Unit,
    onStopDnsVpn: () -> Unit
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val isDnsVpnActive by DnsOnlyVpnService.isRunning.collectAsStateWithLifecycle()
    val isUsingIspFallback by DnsOnlyVpnService.usingIspFallback.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(Unit) {
        viewModel.messages.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    ForestGlassBackdrop(mood = BackdropMood.CALM) {
        Scaffold(
            containerColor = Color.Transparent,
            contentWindowInsets = WindowInsets(0, 0, 0, 0),
            snackbarHost = { SnackbarHost(snackbarHostState) }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .padding(innerPadding)
            ) {
                SettingsScreen(
                    uiState = uiState,
                    permissionChecker = viewModel.permissionChecker,
                    onRunDotDiagnostic = { viewModel.runDotDiagnostic() },
                    onRefreshDnsStatus = { viewModel.refreshDnsStatus() },
                    onUpdateFilterListsNow = { viewModel.updateFilterListsNow() },
                    onSetFilterUpdateFrequency = { viewModel.setFilterUpdateFrequency(it) },
                    onAddAllowedWebsite = { viewModel.addAllowedWebsite(it) },
                    onRemoveAllowedWebsite = { viewModel.removeAllowedWebsite(it) },
                    isDnsVpnActive = isDnsVpnActive,
                    isUsingIspFallback = isUsingIspFallback,
                    onStartDnsVpn = onStartDnsVpn,
                    onStopDnsVpn = onStopDnsVpn
                )
            }
        }
    }
}
/**
 * Floating frosted glass 4-tab bottom dock with GPU-translated sliding active capsule
 * (zero layout invalidations during tab switches).
 */
@Composable
private fun FreedomBottomNavBar(
    currentTab: FreedomTab,
    onSelectTab: (FreedomTab) -> Unit
) {
    val g = FreedomGlass.colors
    val haptics = rememberFreedomHaptics()
    val tabs = FreedomTab.entries
    val selectedIdx = currentTab.ordinal
    val density = LocalDensity.current

    val rimBorder = remember(g.isDark, g.glassBorder) {
        BorderStroke(
            width = 1.dp,
            brush = Brush.verticalGradient(
                colors = listOf(
                    if (g.isDark) Color.White.copy(alpha = 0.16f) else Color.White.copy(alpha = 0.96f),
                    g.glassBorder
                )
            )
        )
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Surface(
            shape = DockShape,
            color = g.navSurface,
            shadowElevation = if (g.isDark) 4.dp else 8.dp,
            modifier = Modifier
                .fillMaxWidth()
                .height(66.dp)
                .clip(DockShape)
                .border(rimBorder, DockShape)
        ) {
            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(4.dp)
            ) {
                val tabWidth = maxWidth / tabs.size
                val tabWidthPx = with(density) { tabWidth.toPx() }
                val animatedIndex by animateFloatAsState(
                    targetValue = selectedIdx.toFloat(),
                    animationSpec = FreedomMotion.CrispFloatSpec,
                    label = "dock_active_capsule"
                )

                // GPU-only sliding Vrindavan golden-twilight capsule under the active tab
                Box(
                    modifier = Modifier
                        .width(tabWidth)
                        .fillMaxHeight()
                        .graphicsLayer {
                            translationX = animatedIndex * tabWidthPx
                        }
                        .clip(DockCapsuleShape)
                        .background(
                            Brush.linearGradient(
                                colors = listOf(
                                    g.devotionalGold.copy(alpha = if (g.isDark) 0.28f else 0.16f),
                                    g.lotusRose.copy(alpha = if (g.isDark) 0.16f else 0.10f)
                                )
                            )
                        )
                        .border(
                            1.dp,
                            g.devotionalGold.copy(alpha = if (g.isDark) 0.36f else 0.26f),
                            DockCapsuleShape
                        )
                )

                Row(
                    modifier = Modifier.fillMaxSize(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    tabs.forEach { tab ->
                        val selected = tab == currentTab
                        val interactionSource = remember { MutableInteractionSource() }
                        val iconScale by animateFloatAsState(
                            targetValue = if (selected) 1.08f else 1f,
                            animationSpec = tween(durationMillis = 180),
                            label = "dock_icon_scale"
                        )
                        val contentColor by animateColorAsState(
                            targetValue = if (selected) g.primaryAccent else g.textSecondary,
                            animationSpec = tween(durationMillis = 150),
                            label = "dock_tint"
                        )

                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clip(DockCapsuleShape)
                                .clickable(
                                    interactionSource = interactionSource,
                                    indication = null
                                ) {
                                    if (!selected) {
                                        haptics.tap()
                                        onSelectTab(tab)
                                    }
                                }
                                .testTag(tab.tag),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.Center
                        ) {
                            Icon(
                                imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                contentDescription = tab.label,
                                tint = contentColor,
                                modifier = Modifier
                                    .size(21.dp)
                                    .graphicsLayer {
                                        scaleX = iconScale
                                        scaleY = iconScale
                                    }
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = tab.label,
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontSize = 10.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium
                                ),
                                color = contentColor,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }
    }
}
