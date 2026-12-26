package com.example.blocker

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.FreedomApplication
import com.example.protection.coordinator.FilterListSyncJobService

/**
 * Restores the periodic website-filter update job after boot and app replacement.
 * Focus-session alarms and app-blocking reconciliation are intentionally not used.
 */
class FreedomSystemReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
            ACTION_QUICKBOOT_POWERON,
            ACTION_HTC_QUICKBOOT_POWERON -> {
                val app = context.applicationContext as? FreedomApplication ?: return
                runCatching {
                    FilterListSyncJobService.schedule(
                        app,
                        app.container.fastStore.getFilterUpdateFrequency()
                    )
                }
            }
        }
    }

    companion object {
        // Retained for binary/source compatibility with the unused legacy alarm scheduler.
        const val ACTION_EVALUATE_SESSIONS = "com.example.freedom.ACTION_EVALUATE_SESSIONS"
        private const val ACTION_QUICKBOOT_POWERON = "android.intent.action.QUICKBOOT_POWERON"
        private const val ACTION_HTC_QUICKBOOT_POWERON = "com.htc.intent.action.QUICKBOOT_POWERON"
    }
}
