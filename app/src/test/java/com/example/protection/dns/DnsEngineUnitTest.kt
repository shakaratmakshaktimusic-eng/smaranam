package com.example.protection.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket

class DnsEngineUnitTest {

    @Test
    fun codec_roundTripsQueryAndCnameIpv4Ipv6AndType65() {
        val queryBytes = DnsMessageCodec.encodeQuery(0x1A2B, "WWW.Google.COM.", DnsMessageCodec.TYPE_A)
        val decodedQuery = DnsMessageCodec.decodeMessage(queryBytes)
        assertEquals(0x1A2B, decodedQuery.id)
        assertFalse(decodedQuery.isResponse)
        assertEquals("www.google.com", decodedQuery.questions.single().name)
        assertEquals(DnsMessageCodec.TYPE_A, decodedQuery.questions.single().type)

        val synthA = DnsMessageCodec.synthesizeCnameResponse(
            query = decodedQuery,
            cnameTarget = "forcesafesearch.google.com",
            resolvedIpv4 = "216.239.38.120",
            ttlSeconds = 300L
        )
        val decodedA = DnsMessageCodec.decodeMessage(synthA)
        assertTrue(decodedA.isResponse)
        assertEquals(DnsMessageCodec.RCODE_NOERROR, decodedA.rcode)
        assertEquals(2, decodedA.answers.size)
        assertEquals("forcesafesearch.google.com", decodedA.answers[0].cnameTarget)
        assertEquals("216.239.38.120", decodedA.answers[1].asIpv4String())

        val qAaaa = DnsMessageCodec.decodeMessage(
            DnsMessageCodec.encodeQuery(0x2222, "www.google.com", DnsMessageCodec.TYPE_AAAA)
        )
        val synthAaaa = DnsMessageCodec.decodeMessage(
            DnsMessageCodec.synthesizeCnameResponse(
                query = qAaaa,
                cnameTarget = "forcesafesearch.google.com",
                resolvedIpv6 = "2001:4860:4802:32::78"
            )
        )
        assertEquals("2001:4860:4802:32:0:0:0:78", synthAaaa.answers[1].asIpv6String())

        val qHttps = DnsMessageCodec.decodeMessage(
            DnsMessageCodec.encodeQuery(0x3333, "www.google.com", DnsMessageCodec.TYPE_HTTPS)
        )
        val synthHttps = DnsMessageCodec.decodeMessage(
            DnsMessageCodec.synthesizeCnameResponse(
                query = qHttps,
                cnameTarget = "forcesafesearch.google.com",
                stripHttpsRecord = true
            )
        )
        assertEquals(DnsMessageCodec.RCODE_NOERROR, synthHttps.rcode)
        assertTrue(synthHttps.answers.isEmpty())
    }

    @Test
    fun codec_tcpFramingRoundTrip() {
        val payload = DnsMessageCodec.encodeQuery(0x4455, "www.bing.com", DnsMessageCodec.TYPE_A)
        val out = ByteArrayOutputStream()
        DnsMessageCodec.writeFramedMessage(out, payload)
        val bytes = out.toByteArray()
        assertEquals(payload.size + 2, bytes.size)
        val readBack = DnsMessageCodec.readFramedMessage(ByteArrayInputStream(bytes))
        assertTrue(payload.contentEquals(readBack))
    }

    @Test(expected = IllegalArgumentException::class)
    fun codec_rejectsCompressionPointerLoop() {
        val malicious = byteArrayOf(
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0.toByte(), 0x0C, // points directly to itself at offset 12
            0x00, 0x01, 0x00, 0x01
        )
        DnsMessageCodec.decodeMessage(malicious)
    }

    @Test(expected = IllegalArgumentException::class)
    fun codec_rejectsTruncatedPacket() {
        DnsMessageCodec.decodeMessage(byteArrayOf(0x00, 0x01, 0x02))
    }

    @Test
    fun safeSearchRewriter_enforcesAllEnginesAndPreservesExclusions() {
        val rewriter = DnsSafeSearchRewriter(youtubePolicy = YouTubeRestrictedModePolicy.OFF)

        // Google valid ccTLDs + TYPE 65 stripped
        val gCom = rewriter.findRule("www.google.com")
        assertNotNull(gCom)
        assertEquals("forcesafesearch.google.com", gCom!!.cnameTarget)
        assertEquals("216.239.38.120", gCom.ipv4)
        assertEquals("2001:4860:4802:32::78", gCom.ipv6)
        assertTrue(gCom.stripHttpsRecord)
        assertNotNull(rewriter.findRule("www.google.co.in"))

        // Google auth/API/non-www hosts MUST NOT be rewritten
        assertNull(rewriter.findRule("accounts.google.com"))
        assertNull(rewriter.findRule("www.googleapis.com"))
        assertNull(rewriter.findRule("suggestqueries.google.com"))
        assertNull(rewriter.findRule("play.google.com"))
        assertNull(rewriter.findRule("google.com"))
        assertNull(rewriter.findRule("images.google.com"))

        // Bing: CNAME strict.bing.com with NO stale 204.79.197.220
        val bing = rewriter.findRule("www.bing.com")
        assertEquals("strict.bing.com", bing?.cnameTarget)
        assertNull(bing?.ipv4)
        assertEquals("strict.bing.com", rewriter.findRule("edgeservices.bing.com")?.cnameTarget)

        // DuckDuckGo
        assertEquals("safe.duckduckgo.com", rewriter.findRule("duckduckgo.com")?.cnameTarget)
        assertEquals("safe.duckduckgo.com", rewriter.findRule("www.duckduckgo.com")?.cnameTarget)

        // Brave: exact search.brave.com ONLY
        assertEquals("forcesafe.search.brave.com", rewriter.findRule("search.brave.com")?.cnameTarget)
        assertNull(rewriter.findRule("cdn.search.brave.com"))
        assertNull(rewriter.findRule("imgs.search.brave.com"))

        // Ecosia
        assertEquals("strict-safe-search.ecosia.org", rewriter.findRule("www.ecosia.org")?.cnameTarget)

        // YouTube OFF by default
        assertNull(rewriter.findRule("www.youtube.com"))

        // YouTube MODERATE and STRICT
        rewriter.youtubePolicy = YouTubeRestrictedModePolicy.MODERATE
        assertEquals("restrictmoderate.youtube.com", rewriter.findRule("www.youtube.com")?.cnameTarget)
        assertEquals("216.239.38.119", rewriter.findRule("m.youtube.com")?.ipv4)
        assertEquals("restrictmoderate.youtube.com", rewriter.findRule("youtubei.googleapis.com")?.cnameTarget)
        assertNull(rewriter.findRule("youtube.com"))
        assertNull(rewriter.findRule("youtu.be"))
        assertNull(rewriter.findRule("s.ytimg.com"))

        rewriter.youtubePolicy = YouTubeRestrictedModePolicy.STRICT
        assertEquals("restrict.youtube.com", rewriter.findRule("www.youtube-nocookie.com")?.cnameTarget)
        assertEquals("216.239.38.120", rewriter.findRule("youtube.googleapis.com")?.ipv4)
    }

    @Test
    fun responseCache_handlesTtlServeStaleNegativeFailureCapsLruAndNetworkClear() {
        var nowMs = 1_000L
        val cache = DnsResponseCache(
            maxEntries = 2,
            staleTtlSeconds = 30L,
            maxStaleSeconds = 86_400L,
            maxNegativeTtlSeconds = 3_600L,
            maxFailureTtlSeconds = 300L,
            clockMs = { nowMs }
        )

        val q1 = DnsQuestion("example.org", DnsMessageCodec.TYPE_A)
        val resp1Bytes = DnsMessageCodec.encodeMessage(
            DnsMessage(
                id = 10,
                flags = 0x8180,
                questions = listOf(q1),
                answers = listOf(
                    DnsResourceRecord("example.org", DnsMessageCodec.TYPE_A, 1, 60L, byteArrayOf(1, 2, 3, 4))
                )
            )
        )
        cache.put(q1, "cb", resp1Bytes, DnsMessageCodec.decodeMessage(resp1Bytes))
        assertNotNull(cache.getFresh(q1, "cb", 99))
        assertEquals(99, DnsMessageCodec.decodeMessage(cache.getFresh(q1, "cb", 99)!!).id)

        // Expire fresh TTL -> serve stale with staleTtlSeconds = 30
        nowMs += 65_000L
        assertNull(cache.getFresh(q1, "cb", 77))
        val stale = cache.getStale(q1, "cb", 77)
        assertNotNull(stale)
        assertTrue(stale!!.isStale)
        assertEquals(30L, DnsMessageCodec.decodeMessage(stale.responseBytes).answers.single().ttl)

        // Negative caching capped at 3600s
        val qNeg = DnsQuestion("missing.example", DnsMessageCodec.TYPE_A)
        val negBytes = DnsMessageCodec.encodeMessage(
            DnsMessage(
                id = 11,
                flags = 0x8183, // NXDOMAIN
                questions = listOf(qNeg),
                authorities = listOf(
                    DnsResourceRecord("example", DnsMessageCodec.TYPE_SOA, 1, 99_999L, byteArrayOf(0))
                )
            )
        )
        cache.put(qNeg, "cb", negBytes, DnsMessageCodec.decodeMessage(negBytes))
        nowMs += 3_601_000L
        assertNull(cache.getFresh(qNeg, "cb", 12))

        // Failure caching capped at 300s and never served stale
        val qFail = DnsQuestion("fail.example", DnsMessageCodec.TYPE_A)
        val failBytes = DnsMessageCodec.encodeMessage(
            DnsMessage(
                id = 13,
                flags = 0x8182, // SERVFAIL
                questions = listOf(qFail),
                authorities = listOf(
                    DnsResourceRecord("example", DnsMessageCodec.TYPE_SOA, 1, 99_999L, byteArrayOf(0))
                )
            )
        )
        cache.put(qFail, "cb", failBytes, DnsMessageCodec.decodeMessage(failBytes))
        nowMs += 301_000L
        assertNull(cache.getFresh(qFail, "cb", 14))
        assertNull(cache.getStale(qFail, "cb", 14))

        // LRU cap (maxEntries = 2)
        val qA = DnsQuestion("a.test", DnsMessageCodec.TYPE_A)
        val qB = DnsQuestion("b.test", DnsMessageCodec.TYPE_A)
        val qC = DnsQuestion("c.test", DnsMessageCodec.TYPE_A)
        listOf(qA, qB, qC).forEachIndexed { idx, q ->
            val pkt = DnsMessageCodec.encodeMessage(
                DnsMessage(idx, 0x8180, listOf(q), listOf(DnsResourceRecord(q.name, 1, 1, 60L, byteArrayOf(1, 1, 1, 1))))
            )
            cache.put(q, "cb", pkt, DnsMessageCodec.decodeMessage(pkt))
        }
        assertEquals(2, cache.size())
        cache.clearOnNetworkChange()
        assertEquals(0, cache.size())
    }

    @Test
    fun upstreamSelector_hysteresisSlowFailoverBackoffAndRecovery() {
        var nowMs = 0L
        val selector = DnsUpstreamSelector(
            preferredProviderId = DnsProviders.CLEANBROWSING_FAMILY_ID,
            slowThresholdMs = 2_500L,
            failureThreshold = 2,
            recoverySuccessThreshold = 2,
            initialBackoffMs = 30_000L,
            maxBackoffMs = 300_000L,
            clockMs = { nowMs }
        )

        // Single transient failure -> DEGRADED, does NOT flap off CleanBrowsing
        selector.recordFailure(DnsProviders.CLEANBROWSING_FAMILY_ID, "timeout")
        assertEquals(DnsHealthState.DEGRADED, selector.currentHealthSnapshot()[DnsProviders.CLEANBROWSING_FAMILY_ID])
        assertEquals(DnsProviders.CLEANBROWSING_FAMILY_ID, selector.currentActiveProviderId())

        // Second consecutive failure -> UNREACHABLE, fails over to AdGuard, backoff = 30s
        selector.recordFailure(DnsProviders.CLEANBROWSING_FAMILY_ID, "timeout")
        assertEquals(DnsHealthState.UNREACHABLE, selector.currentHealthSnapshot()[DnsProviders.CLEANBROWSING_FAMILY_ID])
        assertEquals(DnsProviders.ADGUARD_FAMILY_ID, selector.currentActiveProviderId())
        assertEquals(30_000L, selector.currentBackoffMs(DnsProviders.CLEANBROWSING_FAMILY_ID))

        // Slow response on AdGuard -> DEGRADED (still usable while Cloudflare healthy)
        selector.recordSuccess(DnsProviders.ADGUARD_FAMILY_ID, 3_000L)
        assertEquals(DnsHealthState.DEGRADED, selector.currentHealthSnapshot()[DnsProviders.ADGUARD_FAMILY_ID])

        // Fail AdGuard & Cloudflare -> emergency ISP DNS
        selector.recordFailure(DnsProviders.ADGUARD_FAMILY_ID, "reset")
        selector.recordFailure(DnsProviders.ADGUARD_FAMILY_ID, "reset")
        assertEquals(DnsProviders.CLOUDFLARE_FAMILY_ID, selector.currentActiveProviderId())
        selector.recordFailure(DnsProviders.CLOUDFLARE_FAMILY_ID, "reset")
        selector.recordFailure(DnsProviders.CLOUDFLARE_FAMILY_ID, "reset")
        assertTrue(selector.allFilteredProvidersUnreachable())
        assertFalse(selector.isEmergencyIspFallbackReady())
        assertEquals(
            "The selector must keep a filtered provider selected during the grace period",
            DnsProviders.CLEANBROWSING_FAMILY_ID,
            selector.selectUpstream(listOf("8.8.8.8")).id
        )
        nowMs += DnsUpstreamSelector.EMERGENCY_ISP_FALLBACK_GRACE_MS - 1L
        assertFalse("ISP DNS must not be used before the full 30-second grace period",
            selector.isEmergencyIspFallbackReady())
        assertEquals(DnsProviders.CLEANBROWSING_FAMILY_ID, selector.selectUpstream().id)
        nowMs += 1L
        assertTrue("ISP DNS becomes eligible at exactly 30 seconds",
            selector.isEmergencyIspFallbackReady())
        assertEquals(DnsProviders.EMERGENCY_ISP_ID, selector.selectUpstream(listOf("8.8.8.8")).id)

        // A single valid filtered answer cancels continuous unavailability immediately.
        nowMs += 35_000L
        assertTrue(selector.providersDueForProbe().any { it.id == DnsProviders.CLEANBROWSING_FAMILY_ID })
        selector.recordSuccess(DnsProviders.CLEANBROWSING_FAMILY_ID, 40L)
        assertEquals(DnsHealthState.DEGRADED, selector.currentHealthSnapshot()[DnsProviders.CLEANBROWSING_FAMILY_ID])
        assertFalse("A valid filtered DNS response cancels the outage timer",
            selector.isEmergencyIspFallbackReady())
        assertEquals(DnsProviders.CLEANBROWSING_FAMILY_ID, selector.currentActiveProviderId())

        // The second healthy answer completes recovery.
        selector.recordSuccess(DnsProviders.CLEANBROWSING_FAMILY_ID, 45L)
        assertEquals(DnsHealthState.HEALTHY, selector.currentHealthSnapshot()[DnsProviders.CLEANBROWSING_FAMILY_ID])
        assertFalse(selector.isEmergencyIspFallbackReady())
        assertEquals(DnsProviders.CLEANBROWSING_FAMILY_ID, selector.currentActiveProviderId())

        // If all providers fail again, the app requires a fresh 30-second grace period.
        selector.recordFailure(DnsProviders.CLEANBROWSING_FAMILY_ID, "timeout")
        selector.recordFailure(DnsProviders.CLEANBROWSING_FAMILY_ID, "timeout")
        assertTrue(selector.allFilteredProvidersUnreachable())
        assertFalse(selector.isEmergencyIspFallbackReady())
        nowMs += DnsUpstreamSelector.EMERGENCY_ISP_FALLBACK_GRACE_MS - 1L
        assertFalse(selector.isEmergencyIspFallbackReady())
        nowMs += 1L
        assertTrue(selector.isEmergencyIspFallbackReady())
    }

    @Test
    fun localDotBridgeServer_rewritesSafeSearchAndFailsOverOnLoopback() {
        val calledProviders = mutableListOf<String>()
        val fakeDotClient = object : DotClient() {
            override fun sendQuery(
                provider: DnsProviderSpec,
                queryPacket: ByteArray,
                overrideHost: String?,
                overridePort: Int
            ): DotExchangeResult {
                calledProviders.add(provider.id)
                if (provider.id == DnsProviders.CLEANBROWSING_FAMILY_ID) {
                    throw IOException("simulated rural outage")
                }
                val q = DnsMessageCodec.decodeMessage(queryPacket)
                val resp = DnsMessageCodec.encodeMessage(
                    DnsMessage(
                        id = q.id,
                        flags = 0x8180,
                        questions = q.questions,
                        answers = listOf(
                            DnsResourceRecord(
                                name = q.questions.single().name,
                                type = DnsMessageCodec.TYPE_A,
                                rclass = DnsMessageCodec.CLASS_IN,
                                ttl = 120L,
                                rdata = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34.toByte())
                            )
                        )
                    )
                )
                return DotExchangeResult(resp, DnsMessageCodec.decodeMessage(resp), 25L, "mock://${provider.id}")
            }
        }

        val selector = DnsUpstreamSelector(failureThreshold = 1)
        val server = LocalDotBridgeServer(
            bindHost = "127.0.0.1",
            bindPort = 0,
            selector = selector,
            dotClient = fakeDotClient,
            cache = DnsResponseCache(),
            rewriter = DnsSafeSearchRewriter()
        )
        server.use { bridge ->
            val port = bridge.start()
            assertTrue(port > 0)

            Socket().use { client ->
                client.connect(InetSocketAddress("127.0.0.1", port), 2_000)
                client.soTimeout = 2_000

                // 1. SafeSearch rewrite works upstream-independently (no DotClient call)
                val ssQuery = DnsMessageCodec.encodeQuery(0x101, "www.google.co.in", DnsMessageCodec.TYPE_A)
                DnsMessageCodec.writeFramedMessage(client.getOutputStream(), ssQuery)
                val ssResp = DnsMessageCodec.decodeMessage(DnsMessageCodec.readFramedMessage(client.getInputStream()))
                assertEquals("forcesafesearch.google.com", ssResp.answers[0].cnameTarget)
                assertEquals("216.239.38.120", ssResp.answers[1].asIpv4String())
                assertTrue(calledProviders.isEmpty())

                // 2. Normal domain fails over CleanBrowsing -> AdGuard
                val normQuery = DnsMessageCodec.encodeQuery(0x102, "example.com", DnsMessageCodec.TYPE_A)
                DnsMessageCodec.writeFramedMessage(client.getOutputStream(), normQuery)
                val normResp = DnsMessageCodec.decodeMessage(DnsMessageCodec.readFramedMessage(client.getInputStream()))
                assertEquals("93.184.216.34", normResp.answers.single().asIpv4String())
                assertEquals(
                    listOf(DnsProviders.CLEANBROWSING_FAMILY_ID, DnsProviders.ADGUARD_FAMILY_ID),
                    calledProviders
                )
            }
        }
    }
    @Test
    fun localDotBridgeServer_rejectsMismatchedUpstreamTransactionIdAndFailsOver() {
        val calledProviders = mutableListOf<String>()
        val fakeDotClient = object : DotClient() {
            override fun sendQuery(
                provider: DnsProviderSpec,
                queryPacket: ByteArray,
                overrideHost: String?,
                overridePort: Int
            ): DotExchangeResult {
                calledProviders.add(provider.id)
                val request = DnsMessageCodec.decodeMessage(queryPacket)
                val responseId = if (provider.id == DnsProviders.CLEANBROWSING_FAMILY_ID) {
                    (request.id + 1) and 0xFFFF
                } else {
                    request.id
                }
                val responseBytes = DnsMessageCodec.encodeMessage(
                    DnsMessage(
                        id = responseId,
                        flags = 0x8180,
                        questions = request.questions,
                        answers = listOf(
                            DnsResourceRecord(
                                name = request.questions.single().name,
                                type = DnsMessageCodec.TYPE_A,
                                rclass = DnsMessageCodec.CLASS_IN,
                                ttl = 60L,
                                rdata = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34.toByte())
                            )
                        )
                    )
                )
                return DotExchangeResult(
                    responseBytes,
                    DnsMessageCodec.decodeMessage(responseBytes),
                    25L,
                    "mock://${provider.id}"
                )
            }
        }
        val selector = DnsUpstreamSelector(failureThreshold = 1)
        val bridge = LocalDotBridgeServer(
            selector = selector,
            dotClient = fakeDotClient,
            cache = DnsResponseCache(),
            rewriter = DnsSafeSearchRewriter()
        )
        val query = DnsMessageCodec.encodeQuery(0x5151, "example.org", DnsMessageCodec.TYPE_A)

        val response = DnsMessageCodec.decodeMessage(bridge.processQuery(query))

        assertEquals(0x5151, response.id)
        assertEquals(DnsMessageCodec.RCODE_NOERROR, response.rcode)
        assertEquals("93.184.216.34", response.answers.single().asIpv4String())
        assertEquals(
            listOf(DnsProviders.CLEANBROWSING_FAMILY_ID, DnsProviders.ADGUARD_FAMILY_ID),
            calledProviders
        )
        assertEquals(
            DnsHealthState.UNREACHABLE,
            selector.currentHealthSnapshot()[DnsProviders.CLEANBROWSING_FAMILY_ID]
        )
    }

    @Test
    fun dotHealthMonitor_rejectsResponseForDifferentQuestionEvenWhenIdAndRcodeAreValid() {
        val fakeDotClient = object : DotClient() {
            override fun sendQuery(
                provider: DnsProviderSpec,
                queryPacket: ByteArray,
                overrideHost: String?,
                overridePort: Int
            ): DotExchangeResult {
                val request = DnsMessageCodec.decodeMessage(queryPacket)
                val responseBytes = DnsMessageCodec.encodeMessage(
                    DnsMessage(
                        id = request.id,
                        flags = 0x8180,
                        questions = listOf(DnsQuestion("attacker.example", DnsMessageCodec.TYPE_A)),
                        answers = listOf(
                            DnsResourceRecord(
                                name = "attacker.example",
                                type = DnsMessageCodec.TYPE_A,
                                rclass = DnsMessageCodec.CLASS_IN,
                                ttl = 60L,
                                rdata = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34.toByte())
                            )
                        )
                    )
                )
                return DotExchangeResult(
                    responseBytes,
                    DnsMessageCodec.decodeMessage(responseBytes),
                    20L,
                    "mock://mismatched-question"
                )
            }
        }
        val monitor = DotHealthMonitor(dotClient = fakeDotClient)
        val result = monitor.probeProvider(DnsProviders.CLEANBROWSING_FAMILY)

        assertFalse("A DNS health probe must match the requested question", result.succeeded)
        assertEquals("InvalidDnsResponse", result.errorClass)
        assertEquals(
            DnsHealthState.UNREACHABLE,
            monitor.healthFlow.value[DnsProviders.CLEANBROWSING_FAMILY_ID]
        )
    }

}
