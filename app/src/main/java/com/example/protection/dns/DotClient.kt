package com.example.protection.dns

import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * RFC 7858 DNS-over-TLS client (TCP/853 by default) with explicit TLS SNI and hostname verification.
 * Socket factories are injectable for deterministic loopback unit tests without touching external DNS.
 */
open class DotClient(
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
    private val port: Int = DEFAULT_DOT_PORT,
    private val plainSocketFactory: SocketFactory = SocketFactory.getDefault(),
    private val sslSocketFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    private val verifyHostname: Boolean = true,
    private val queryIdSeq: AtomicInteger = AtomicInteger(1)
) {
    data class DotExchangeResult(
        val responseBytes: ByteArray,
        val decoded: DnsMessage,
        val rttMs: Long,
        val endpointTried: String
    )

    open fun sendQuery(
        provider: DnsProviderSpec,
        queryPacket: ByteArray,
        overrideHost: String? = null,
        overridePort: Int = port
    ): DotExchangeResult {
        val targetHost = overrideHost?.takeIf { it.isNotBlank() }
            ?: provider.dotHostname.takeIf { it.isNotBlank() }
            ?: provider.ipv4Addresses.firstOrNull()
            ?: provider.ipv6Addresses.firstOrNull()
            ?: throw IllegalArgumentException("No endpoint configured for provider ${provider.id}")
        val sniHost = provider.dotHostname.takeIf { it.isNotBlank() } ?: targetHost
        val startNs = System.nanoTime()

        val rawSocket: Socket = plainSocketFactory.createSocket()
        var tlsSocket: SSLSocket? = null
        try {
            rawSocket.soTimeout = readTimeoutMs
            rawSocket.connect(InetSocketAddress(targetHost, overridePort), connectTimeoutMs)
            tlsSocket = (sslSocketFactory.createSocket(rawSocket, sniHost, overridePort, true) as SSLSocket).apply {
                soTimeout = readTimeoutMs
                if (verifyHostname) {
                    val params = sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    if (sniHost.isNotBlank() && DnsMessageCodec.parseIpv4(sniHost) == null &&
                        DnsMessageCodec.parseIpv6(sniHost) == null
                    ) {
                        params.serverNames = listOf(SNIHostName(sniHost))
                    }
                    sslParameters = params
                }
                startHandshake()
            }
            DnsMessageCodec.writeFramedMessage(tlsSocket.outputStream, queryPacket)
            val responseBytes = DnsMessageCodec.readFramedMessage(tlsSocket.inputStream)
            val decoded = DnsMessageCodec.decodeMessage(responseBytes)
            val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
            return DotExchangeResult(
                responseBytes = responseBytes,
                decoded = decoded,
                rttMs = rttMs,
                endpointTried = "$targetHost:$overridePort"
            )
        } finally {
            runCatching { tlsSocket?.close() }
            runCatching { rawSocket.close() }
        }
    }

    open fun nextQueryId(): Int = queryIdSeq.getAndIncrement() and 0xFFFF

    companion object {
        const val DEFAULT_DOT_PORT = 853
        const val DEFAULT_CONNECT_TIMEOUT_MS = 2_500
        const val DEFAULT_READ_TIMEOUT_MS = 3_000
    }
}
