package com.example.protection.coordinator

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.example.FreedomApplication
import com.example.domain.FilterUpdateFrequency
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Platform JobScheduler periodic worker (API 24+, zero extra dependencies) for offline-resilient
 * website filter-list updates and DoT health refresh.
 */
class FilterListSyncJobService : JobService() {

    private val jobScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        val app = applicationContext as? FreedomApplication ?: return false
        jobScope.launch {
            var shouldReschedule = false
            try {
                val freq = app.container.fastStore.getFilterUpdateFrequency()
                if (freq != FilterUpdateFrequency.MANUAL) {
                    app.container.filterSyncEngine.syncIfDue()
                }
                runCatching { app.container.protectionModeCoordinator.runHealthProbeCycle() }
            } catch (_: Throwable) {
                shouldReschedule = true
            } finally {
                jobFinished(params, shouldReschedule)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        return true
    }

    override fun onDestroy() {
        jobScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val JOB_ID = 41_853
        private const val DAILY_INTERVAL_MS = 24L * 60L * 60L * 1_000L
        private const val WEEKLY_INTERVAL_MS = 7L * DAILY_INTERVAL_MS
        private const val FLEX_INTERVAL_MS = 2L * 60L * 60L * 1_000L

        fun schedule(context: Context, frequency: FilterUpdateFrequency = FilterUpdateFrequency.DAILY) {
            runCatching {
                val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                    ?: return
                if (frequency == FilterUpdateFrequency.MANUAL) {
                    scheduler.cancel(JOB_ID)
                    return
                }
                val intervalMs = when (frequency) {
                    FilterUpdateFrequency.WEEKLY -> WEEKLY_INTERVAL_MS
                    else -> DAILY_INTERVAL_MS
                }
                val component = ComponentName(context, FilterListSyncJobService::class.java)
                val info = JobInfo.Builder(JOB_ID, component)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .setPeriodic(intervalMs, FLEX_INTERVAL_MS)
                    .build()
                scheduler.schedule(info)
            }
        }
    }
}
