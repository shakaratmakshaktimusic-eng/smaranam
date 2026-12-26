package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.protection.dns.DnsOnlyVpnService
import com.example.ui.FreedomViewModel
import com.example.ui.screens.SettingsScreen
import com.example.ui.theme.BackdropMood
import com.example.ui.theme.ForestGlassBackdrop
import com.example.ui.theme.FreedomTheme

/**
 * Single-screen website-protection entry point.
 * Focus sessions, app allowlists, YouTube Study Mode and their navigation pages
 * are intentionally absent from the active app UI.
 */
class MainActivity : ComponentActivity() {

    private val viewModel: FreedomViewModel by viewModels()
    private lateinit var vpnConsentLauncher: ActivityResultLauncher<Intent>
    private lateinit var notificationPermissionLauncher: ActivityResultLauncher<String>

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        notificationPermissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { granted ->
            if (granted) {
                launchVpnConsent()
            } else {
                android.widget.Toast.makeText(
                    this,
                    "Allow notifications so Android can show active DNS protection status.",
                    android.widget.Toast.LENGTH_LONG
                ).show()
            }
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
                SmaranamSettingsRoot(
                    viewModel = viewModel,
                    onStartDnsVpn = { requestDnsVpnStart() },
                    onStopDnsVpn = { stopDnsVpnService() }
                )
            }
        }
    }

    private fun requestDnsVpnStart() {
        if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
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
private fun SmaranamSettingsRoot(
    viewModel: FreedomViewModel,
    onStartDnsVpn: () -> Unit,
    onStopDnsVpn: () -> Unit
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val isDnsVpnActive by DnsOnlyVpnService.isRunning.collectAsStateWithLifecycle()
    val isUsingIspFallback by DnsOnlyVpnService.usingIspFallback.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(Unit) {
        viewModel.messages.collect { message ->
            snackbarHostState.showSnackbar(message)
        }
    }

    ForestGlassBackdrop(mood = BackdropMood.CALM) {
        Scaffold(
            containerColor = androidx.compose.ui.graphics.Color.Transparent,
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
