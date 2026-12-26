package com.example.protection.web

import com.example.data.sync.FilterListSyncEngine
import com.example.domain.CompactDomainIndex
import com.example.domain.DomainBlockMatcher
import com.example.domain.FilterUpdateFrequency
import com.example.domain.WebsiteCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.DataOutputStream
import java.io.File

class FilterListSyncHardeningTest {

    @Test
    fun parseDomainFromFilterLine_handlesBomHostsBoundariesAndExceptions() {
        assertEquals("example.com", FilterListSyncEngine.parseDomainFromFilterLine("\uFEFF0.0.0.0 example.com"))
        assertEquals("ipv6-blocked.example", FilterListSyncEngine.parseDomainFromFilterLine("::1\tipv6-blocked.example"))
        assertNull(FilterListSyncEngine.parseDomainFromFilterLine("0.0.0.0 localhost.localdomain"))
        assertNull(FilterListSyncEngine.parseDomainFromFilterLine("127.0.0.1 broadcasthost"))
        assertNull(FilterListSyncEngine.parseDomainFromFilterLine("::1 ip6-localhost"))
        assertNull(FilterListSyncEngine.parseDomainFromFilterLine("@@||exception.example^"))
        // Hypothetical domain starting with "0.0.0.0." must not be mis-parsed as hosts prefix (treated as raw domain)
        assertEquals("0.0.0.0.example.com", FilterListSyncEngine.parseDomainFromFilterLine("0.0.0.0.example.com"))
    }

    @Test
    fun parseFeedStream_enforcesByteCapAndHashCap() {
        val sample = "0.0.0.0 one.example\n0.0.0.0 two.example\n0.0.0.0 one.example\n".toByteArray(Charsets.UTF_8)
        val hashes = FilterListSyncEngine.parseFeedStream(ByteArrayInputStream(sample), maxBytes = 1024, maxHashes = 10)
        assertEquals(2, hashes.size)
        assertTrue(hashes.contains(DomainBlockMatcher.fnv1a64("one.example")))
        assertTrue(hashes.contains(DomainBlockMatcher.fnv1a64("two.example")))

        var threwByteCap = false
        try {
            FilterListSyncEngine.parseFeedStream(ByteArrayInputStream(sample), maxBytes = 10, maxHashes = 10)
        } catch (_: FilterListSyncEngine.FeedTooLargeException) {
            threwByteCap = true
        }
        assertTrue("Expected FeedTooLargeException when byte cap exceeded", threwByteCap)

        var threwHashCap = false
        try {
            FilterListSyncEngine.parseFeedStream(ByteArrayInputStream(sample), maxBytes = 1024, maxHashes = 1)
        } catch (_: FilterListSyncEngine.FeedTooLargeException) {
            threwHashCap = true
        }
        assertTrue("Expected FeedTooLargeException when hash cap exceeded", threwHashCap)
    }

    @Test
    fun syncMetadataRoundTrip_backoffSchedule_perFeedDueAndShrinkGuard() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "sync_meta_test_${System.nanoTime()}")
        try {
            val metaFile = File(tempDir, "sync_meta.properties")
            val original = mapOf(
                "feed_a" to FilterListSyncEngine.FeedMeta(
                    lastSuccessMs = 1_000L,
                    lastAttemptMs = 2_000L,
                    lastDomainCount = 76_838,
                    etag = "\"abc123\"",
                    lastModified = "Mon, 18 Dec 2026 03:38:56 GMT",
                    consecutiveFailures = 0,
                    nextRetryAfterMs = 0L,
                    lastError = null
                ),
                "feed_b" to FilterListSyncEngine.FeedMeta(
                    lastSuccessMs = 0L,
                    lastAttemptMs = 2_000L,
                    lastDomainCount = 0,
                    consecutiveFailures = 2,
                    nextRetryAfterMs = 2_000L + 900_000L,
                    lastError = "HTTP 503"
                )
            )
            FilterListSyncEngine.writeSyncMetadata(metaFile, original)
            val loaded = FilterListSyncEngine.readSyncMetadata(metaFile)
            assertEquals(original, loaded)

            // Backoff schedule checks
            assertEquals(5 * 60_000L, FilterListSyncEngine.computeBackoffMs(1))
            assertEquals(15 * 60_000L, FilterListSyncEngine.computeBackoffMs(2))
            assertEquals(45 * 60_000L, FilterListSyncEngine.computeBackoffMs(3))
            assertEquals(2 * 60 * 60_000L, FilterListSyncEngine.computeBackoffMs(4))
            assertEquals(6 * 60 * 60_000L, FilterListSyncEngine.computeBackoffMs(5))
            assertEquals(24 * 60 * 60_000L, FilterListSyncEngine.computeBackoffMs(6))
            assertEquals(24 * 60 * 60_000L, FilterListSyncEngine.computeBackoffMs(9))

            // Feed A succeeded recently -> not due; Feed B failed and backoff elapsed -> due without waiting 24h!
            val nowAfterBackoff = 2_000L + 900_000L + 1L
            assertFalse(FilterListSyncEngine.shouldAttemptFeed(loaded["feed_a"], FilterUpdateFrequency.DAILY, nowAfterBackoff, false))
            assertTrue(FilterListSyncEngine.shouldAttemptFeed(loaded["feed_b"], FilterUpdateFrequency.DAILY, nowAfterBackoff, false))
            // Before backoff elapsed -> skipped
            assertFalse(FilterListSyncEngine.shouldAttemptFeed(loaded["feed_b"], FilterUpdateFrequency.DAILY, 2_000L + 60_000L, false))
            // Force download bypasses backoff
            assertTrue(FilterListSyncEngine.shouldAttemptFeed(loaded["feed_b"], FilterUpdateFrequency.MANUAL, 2_000L + 60_000L, true))

            // Shrink guard
            assertTrue(FilterListSyncEngine.isSuspiciousShrink(newCount = 4, previousCount = 100))
            assertFalse(FilterListSyncEngine.isSuspiciousShrink(newCount = 80, previousCount = 100))
            assertFalse(FilterListSyncEngine.isSuspiciousShrink(newCount = 1, previousCount = 20))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun compactDomainIndex_rejectsCorruptTruncatedHeaderWithoutOverAllocating() {
        val tempDir = File(System.getProperty("java.io.tmpdir"), "corrupt_idx_test_${System.nanoTime()}")
        try {
            tempDir.mkdirs()
            val corruptFile = File(tempDir, CompactDomainIndex.fileNameForCategory(WebsiteCategory.ADULT))
            DataOutputStream(corruptFile.outputStream()).use { out ->
                out.writeInt(0x46524431) // valid magic "FRD1"
                out.writeInt(1_500_000)  // lies about 1.5M entries in a 16-byte file
                out.writeLong(12345L)
            }
            val loaded = CompactDomainIndex.readHashFile(corruptFile)
            assertEquals(0, loaded.size)
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
