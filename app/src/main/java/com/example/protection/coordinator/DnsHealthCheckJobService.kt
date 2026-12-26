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

/**
 * Low-wake periodic DoT health check. Android batches this job with other maintenance and
 * postpones it while the battery is low; it is never implemented as a polling loop.
 */
class DnsHealthCheckJobService : JobService() {
    private val jobScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        val app = application as? FreedomApplication ?: return false
        jobScope.launch {
            var retry = false
            try {
                app.container.runDnsHealthProbeIfDue()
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
        const val JOB_ID = 41_855
        private const val CHECK_INTERVAL_MS = 60L * 60L * 1_000L
        private const val FLEX_INTERVAL_MS = 15L * 60L * 1_000L

        fun schedule(context: Context) {
            runCatching {
                val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                    ?: return
                val component = ComponentName(context, DnsHealthCheckJobService::class.java)
                val info = JobInfo.Builder(JOB_ID, component)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setRequiresBatteryNotLow(true)
                    .setPersisted(true)
                    .setPeriodic(CHECK_INTERVAL_MS, FLEX_INTERVAL_MS)
                    .build()
                scheduler.schedule(info)
            }
        }
    }
}
