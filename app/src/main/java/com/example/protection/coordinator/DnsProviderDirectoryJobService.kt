package com.example.protection.coordinator

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.example.FreedomApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Quarterly refresh of the Gemini-discovered DNS provider directory. */
class DnsProviderDirectoryJobService : JobService() {
    private val jobScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        val app = application as? FreedomApplication ?: return false
        jobScope.launch {
            var retry = false
            try {
                // A scheduled quarterly run is an explicit attempt, even if a previous startup
                // attempt was delayed by transient network failure.
                retry = !app.container.dnsProviderDirectorySync.refreshIfDue(force = true)
            } catch (_: Throwable) {
                retry = true
            } finally {
                jobFinished(params, retry)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean = true

    override fun onDestroy() {
        jobScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val JOB_ID = 41_854
        private const val QUARTERLY_INTERVAL_MS = 90L * 24L * 60L * 60L * 1_000L
        private const val FLEX_INTERVAL_MS = 24L * 60L * 60L * 1_000L

        fun schedule(context: Context) {
            runCatching {
                val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                    ?: return
                val component = ComponentName(context, DnsProviderDirectoryJobService::class.java)
                val info = JobInfo.Builder(JOB_ID, component)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setRequiresBatteryNotLow(true)
                    .setPersisted(true)
                    .setPeriodic(QUARTERLY_INTERVAL_MS, FLEX_INTERVAL_MS)
                    .build()
                scheduler.schedule(info)
            }
        }
    }
}
