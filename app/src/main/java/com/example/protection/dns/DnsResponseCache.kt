package com.example.protection.dns

/**
 * Thread-safe bounded LRU DNS response cache supporting:
 * - Standard TTL expiry
 * - RFC 8767 serve-stale (staleTtlSeconds = 30, maxStaleSeconds = 86400)
 * - RFC 2308 negative caching cap (<= 3600s)
 * - RFC 9520 failure caching cap (<= 300s)
 * - Full invalidation on network change
 */
class DnsResponseCache(
    private val maxEntries: Int = 512,
    private val staleTtlSeconds: Long = DEFAULT_STALE_TTL_SECONDS,
    private val maxStaleSeconds: Long = DEFAULT_MAX_STALE_SECONDS,
    private val maxNegativeTtlSeconds: Long = DEFAULT_MAX_NEGATIVE_TTL_SECONDS,
    private val maxFailureTtlSeconds: Long = DEFAULT_MAX_FAILURE_TTL_SECONDS,
    private val maxPositiveTtlSeconds: Long = DEFAULT_MAX_POSITIVE_TTL_SECONDS,
    private val clockMs: () -> Long = System::currentTimeMillis
) {
    data class CacheKey(
        val qname: String,
        val qtype: Int,
        val qclass: Int = DnsMessageCodec.CLASS_IN,
        val providerId: String = ""
    )

    data class CacheLookup(
        val responseBytes: ByteArray,
        val isStale: Boolean
    )

    private data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long,
        val maxStaleUntilMs: Long,
        val isFailure: Boolean
    )

    private val entries = object : LinkedHashMap<CacheKey, CacheEntry>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, CacheEntry>?): Boolean =
            size > maxEntries.coerceAtLeast(1)
    }

    @Synchronized
    fun put(
        question: DnsQuestion,
        providerId: String,
        responseBytes: ByteArray,
        decoded: DnsMessage
    ) {
        if (!decoded.isResponse) return
        val now = clockMs()
        val key = CacheKey(
            qname = DnsMessageCodec.normalizeQname(question.name),
            qtype = question.type,
            qclass = question.qclass,
            providerId = providerId
        )

        val isFailure = decoded.rcode == DnsMessageCodec.RCODE_SERVFAIL ||
            decoded.rcode == DnsMessageCodec.RCODE_REFUSED
        val isNegative = decoded.rcode == DnsMessageCodec.RCODE_NXDOMAIN ||
            (decoded.rcode == DnsMessageCodec.RCODE_NOERROR && decoded.answers.isEmpty())

        val ttlSeconds = when {
            isFailure -> decoded.minAnswerTtlSeconds(DEFAULT_FAILURE_TTL_SECONDS)
                .coerceIn(1L, maxFailureTtlSeconds)
            isNegative -> decoded.minAnswerTtlSeconds(DEFAULT_NEGATIVE_TTL_SECONDS)
                .coerceIn(1L, maxNegativeTtlSeconds)
            else -> decoded.minAnswerTtlSeconds(60L)
                .coerceIn(1L, maxPositiveTtlSeconds)
        }

        val expiresAtMs = now + ttlSeconds * 1_000L
        val maxStaleUntilMs = if (isFailure) {
            expiresAtMs
        } else {
            expiresAtMs + maxStaleSeconds.coerceAtLeast(0L) * 1_000L
        }

        entries[key] = CacheEntry(
            responseBytes = responseBytes.copyOf(),
            expiresAtMs = expiresAtMs,
            maxStaleUntilMs = maxStaleUntilMs,
            isFailure = isFailure
        )
    }

    @Synchronized
    fun getFresh(question: DnsQuestion, providerId: String, queryId: Int): ByteArray? {
        val key = CacheKey(
            qname = DnsMessageCodec.normalizeQname(question.name),
            qtype = question.type,
            qclass = question.qclass,
            providerId = providerId
        )
        val entry = entries[key] ?: return null
        val now = clockMs()
        if (now < entry.expiresAtMs) {
            return DnsMessageCodec.rewriteId(entry.responseBytes, queryId)
        }
        if (now >= entry.maxStaleUntilMs) {
            entries.remove(key)
        }
        return null
    }

    @Synchronized
    fun getStale(question: DnsQuestion, providerId: String, queryId: Int): CacheLookup? {
        val key = CacheKey(
            qname = DnsMessageCodec.normalizeQname(question.name),
            qtype = question.type,
            qclass = question.qclass,
            providerId = providerId
        )
        val entry = entries[key] ?: return null
        if (entry.isFailure) return null
        val now = clockMs()
        if (now >= entry.maxStaleUntilMs) {
            entries.remove(key)
            return null
        }
        val response = DnsMessageCodec.rewriteId(entry.responseBytes, queryId)
        // RFC 8767: when serving stale, ensure non-zero short TTL (staleTtlSeconds).
        val served = if (now >= entry.expiresAtMs) {
            rewriteTtlsForServeStale(response, staleTtlSeconds)
        } else {
            response
        }
        return CacheLookup(responseBytes = served, isStale = now >= entry.expiresAtMs)
    }

    @Synchronized
    fun clearOnNetworkChange() {
        entries.clear()
    }

    @Synchronized
    fun size(): Int = entries.size

    private fun rewriteTtlsForServeStale(packet: ByteArray, ttlSeconds: Long): ByteArray {
        val decoded = runCatching { DnsMessageCodec.decodeMessage(packet) }.getOrNull() ?: return packet
        val updatedAnswers = decoded.answers.map { it.copy(ttl = ttlSeconds) }
        val updatedAuth = decoded.authorities.map { it.copy(ttl = ttlSeconds) }
        return runCatching {
            DnsMessageCodec.encodeMessage(
                decoded.copy(answers = updatedAnswers, authorities = updatedAuth)
            )
        }.getOrDefault(packet)
    }

    companion object {
        const val DEFAULT_STALE_TTL_SECONDS = 30L
        const val DEFAULT_MAX_STALE_SECONDS = 86_400L
        const val DEFAULT_NEGATIVE_TTL_SECONDS = 300L
        const val DEFAULT_MAX_NEGATIVE_TTL_SECONDS = 3_600L
        const val DEFAULT_FAILURE_TTL_SECONDS = 15L
        const val DEFAULT_MAX_FAILURE_TTL_SECONDS = 300L
        const val DEFAULT_MAX_POSITIVE_TTL_SECONDS = 86_400L
    }
}
