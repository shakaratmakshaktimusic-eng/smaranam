package com.example.protection.dns

import com.example.domain.CompactDomainIndex
import com.example.domain.DomainBlockMatcher
import com.example.domain.ProhibitedOttAndPiracyPolicy
import com.example.domain.WebsiteCategory
import java.io.Closeable
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Isolated Phase 2 Proof-of-Concept framed DNS bridge server.
 *
 * IMPORTANT:
 * - Defaults to `127.0.0.1:0` (ephemeral unprivileged port) for JVM unit tests and PoC demos.
 * - NEVER auto-started on TCP port 853 inside the Android app: stock unmodified Android blocks
 *   unprivileged apps from binding port 853 (`EACCES`), rejects non-system CAs in `DnsTlsSocket.cpp`,
 *   and fails closed in Private DNS Strict Mode on process kill/Doze.
 * - See `docs/PHASE2_LOCAL_DNS_FEASIBILITY.md` for full evidence.
 */
class LocalDotBridgeServer(
    private val bindHost: String = "127.0.0.1",
    private val bindPort: Int = 0,
    private val selector: DnsUpstreamSelector = DnsUpstreamSelector(),
    private val dotClient: DotClient = DotClient(),
    private val cache: DnsResponseCache = DnsResponseCache(),
    private val rewriter: DnsSafeSearchRewriter = DnsSafeSearchRewriter(),
    private val maxConcurrentClients: Int = 8,
    private val clientSocketTimeoutMs: Int = 3_000,
    private val serverSocketFactory: (host: String, port: Int) -> ServerSocket = { host, port ->
        ServerSocket(port, 16, InetAddress.getByName(host))
    },
    private val upstreamPortOverride: (DnsProviderSpec) -> Int = { DotClient.DEFAULT_DOT_PORT },
    private val domainIndex: CompactDomainIndex? = null,
    private val customBlockedDomainsProvider: () -> Set<String> = { emptySet() },
    private val allowedWebPatternsProvider: () -> Set<String> = { emptySet() },
    private val alwaysOnCategories: Set<WebsiteCategory> = setOf(WebsiteCategory.ADULT)
) : Closeable {

    private val running = AtomicBoolean(false)
    @Volatile
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var acceptThread: Thread? = null
    @Volatile
    private var workerPool: ExecutorService? = null

    val boundPort: Int
        get() = serverSocket?.localPort ?: -1

    fun start(): Int {
        check(running.compareAndSet(false, true)) { "LocalDotBridgeServer is already running" }
        val socket = serverSocketFactory(bindHost, bindPort)
        serverSocket = socket
        val pool = Executors.newFixedThreadPool(maxConcurrentClients.coerceAtLeast(1))
        workerPool = pool

        val thread = Thread({
            while (running.get()) {
                val client = try {
                    socket.accept()
                } catch (_: Throwable) {
                    if (!running.get()) break
                    continue
                }
                try {
                    pool.execute { handleClient(client) }
                } catch (_: Throwable) {
                    runCatching { client.close() }
                }
            }
        }, "LocalDotBridgeAccept").apply {
            isDaemon = true
            start()
        }
        acceptThread = thread
        return socket.localPort
    }

    /**
     * Handles a single framed DNS query message through:
     * 1. Upstream-independent SafeSearch rewriter
     * 2. Fresh cache lookup
     * 3. Failover across [selector] candidate providers via [dotClient]
     * 4. RFC 8767 serve-stale fallback or SERVFAIL
     */
    fun processQuery(queryBytes: ByteArray): ByteArray {
        val query = DnsMessageCodec.decodeMessage(queryBytes)
        val question = query.questions.firstOrNull()
            ?: return DnsMessageCodec.synthesizeErrorResponse(query, DnsMessageCodec.RCODE_FORMERR)

        // Stop the most common browser DoH endpoints from escaping the DNS policy. This is
        // defense-in-depth, not a complete DoH firewall: hard-coded IPs and private endpoints
        // can still bypass a DNS-only tunnel.
        if (question.name in KNOWN_DOH_RESOLVER_HOSTS) {
            return DnsMessageCodec.synthesizeErrorResponse(query, DnsMessageCodec.RCODE_NXDOMAIN)
        }

        // 1. Local category/custom-domain enforcement runs before any upstream request.
        //    The explicit allowlist is honored for domain blocking, but SafeSearch rewrites
        //    still apply to allowlisted search engines.
        val isAllowlisted = DomainBlockMatcher.isAllowedByWebsiteAllowlist(
            candidateHost = question.name,
            candidateFullUrl = question.name,
            allowedPatterns = runCatching { allowedWebPatternsProvider() }.getOrDefault(emptySet())
        )
        if (!isAllowlisted) {
            val categoryMatch = domainIndex?.containsDomain(question.name, alwaysOnCategories)
            val prohibitedOttOrPiracy = ProhibitedOttAndPiracyPolicy.evaluateHostAndPath(
                host = question.name,
                fullUrl = question.name
            ).shouldBlock
            val customMatch = runCatching {
                DomainBlockMatcher.findMatchingBlockedDomain(
                    question.name,
                    customBlockedDomainsProvider()
                )
            }.getOrNull()
            if (categoryMatch != null || prohibitedOttOrPiracy || customMatch != null) {
                return DnsMessageCodec.synthesizeErrorResponse(query, DnsMessageCodec.RCODE_NXDOMAIN)
            }
        }

        // 2. Upstream-independent SafeSearch rewrite
        rewriter.maybeSynthesizeResponse(query)?.let { return it }

        // 3. Fresh cache hit for currently active provider
        val activeId = selector.currentActiveProviderId()
        cache.getFresh(question, activeId, query.id)?.let { return it }

        // 4. Query filtered providers in selector priority order
        val candidates = selector.candidateOrder()
        for (provider in candidates) {
            try {
                val upstreamPort = upstreamPortOverride(provider)
                val exchange = dotClient.sendQuery(
                    provider = provider,
                    queryPacket = queryBytes,
                    overrideHost = if (provider.dotHostname.isNotBlank()) provider.dotHostname else null,
                    overridePort = upstreamPort
                )
                val decoded = exchange.decoded
                val hasMatchingTransaction = decoded.id == query.id
                val hasMatchingQuestion = decoded.questions == query.questions
                val isUsableResponse = decoded.isResponse &&
                    hasMatchingTransaction &&
                    hasMatchingQuestion &&
                    decoded.rcode != DnsMessageCodec.RCODE_SERVFAIL
                if (isUsableResponse) {
                    selector.recordSuccess(provider.id, exchange.rttMs)
                    cache.put(question, provider.id, exchange.responseBytes, decoded)
                    return exchange.responseBytes
                }
                val failureReason = when {
                    !decoded.isResponse -> "not_a_dns_response"
                    !hasMatchingTransaction -> "transaction_id_mismatch"
                    !hasMatchingQuestion -> "question_mismatch"
                    else -> "rcode=${decoded.rcode}"
                }
                selector.recordFailure(provider.id, failureReason)
            } catch (t: Throwable) {
                selector.recordFailure(provider.id, "${t::class.java.simpleName}: ${t.message}")
            }
        }

        // 5. Serve-stale fallback (RFC 8767) from preferred/any filtered provider
        for (provider in selector.providers) {
            cache.getStale(question, provider.id, query.id)?.let { return it.responseBytes }
        }
        return DnsMessageCodec.synthesizeServFail(query)
    }

    private fun handleClient(client: Socket) {
        client.use { sock ->
            runCatching {
                sock.soTimeout = clientSocketTimeoutMs
                val input = sock.getInputStream()
                val output = sock.getOutputStream()
                var handled = 0
                while (running.get() && handled < MAX_QUERIES_PER_CONNECTION) {
                    val queryBytes = try {
                        DnsMessageCodec.readFramedMessage(input)
                    } catch (_: Throwable) {
                        break
                    }
                    val responseBytes = try {
                        processQuery(queryBytes)
                    } catch (_: Throwable) {
                        break
                    }
                    DnsMessageCodec.writeFramedMessage(output, responseBytes)
                    handled++
                }
            }
        }
    }

    override fun close() {
        if (!running.compareAndSet(true, false)) return
        runCatching { serverSocket?.close() }
        serverSocket = null
        workerPool?.shutdownNow()
        runCatching { workerPool?.awaitTermination(2, TimeUnit.SECONDS) }
        workerPool = null
        runCatching { acceptThread?.join(1_000) }
        acceptThread = null
    }

    companion object {
        private const val MAX_QUERIES_PER_CONNECTION = 16

        private val KNOWN_DOH_RESOLVER_HOSTS = setOf(
            "dns.google",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "one.one.one.one",
            "doh.opendns.com",
            "dns.quad9.net",
            "dns.adguard-dns.com",
            "dns-family.adguard.com",
            "doh.cleanbrowsing.org"
        )
    }
}
