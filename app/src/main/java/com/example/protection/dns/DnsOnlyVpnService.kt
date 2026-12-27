package com.example.protection.dns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.example.FreedomApplication
import com.example.MainActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * User-consented DNS-only VPN. It routes the Android resolver and common plain-DNS
 * destinations into a TUN interface; ordinary web traffic keeps using the physical network.
 *
 * This service is deliberately visible to Android and displays the system VPN indicator.
 * Smaranam itself is excluded from the VPN so its upstream DoT/ISP DNS sockets cannot loop
 * back into its own TUN interface.
 */
class DnsOnlyVpnService : VpnService() {

    private data class UdpDnsPacket(
        val ipVersion: Int,
        val ipHeaderLength: Int,
        val udpOffset: Int,
        val payloadOffset: Int,
        val payloadLength: Int,
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int
    )

    private val active = AtomicBoolean(false)
    private val writeLock = Any()
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    @Volatile private var output: FileOutputStream? = null
    @Volatile private var readerThread: Thread? = null
    @Volatile private var dnsBridge: LocalDotBridgeServer? = null
    @Volatile private var upstreamSelector: DnsUpstreamSelector? = null
    private var workers: ThreadPoolExecutor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        return try {
            startForegroundCompat()
            if (!active.get()) {
                establishDnsTunnel()
            }
            START_STICKY
        } catch (t: Throwable) {
            _isRunning.value = false
            stopSelf()
            START_NOT_STICKY
        }
    }

    private fun establishDnsTunnel() {
        val app = application as? FreedomApplication
            ?: throw IllegalStateException("Smaranam application graph is unavailable")
        val container = app.container

        val builder = Builder()
            .setSession("Smaranam website DNS protection")
            .setMtu(TUN_MTU)
            .addAddress(DNS_INTERFACE_IPV4, 32)
            .addDnsServer(DNS_SERVER_IPV4)
            .addRoute(DNS_SERVER_IPV4, 32)
            .addAddress(DNS_INTERFACE_IPV6, 128)
            .addDnsServer(DNS_SERVER_IPV6)
            .addRoute(DNS_SERVER_IPV6, 128)

        // Catch common manually configured plaintext DNS resolvers as well as Android's
        // assigned VPN DNS. Unknown/custom resolver IPs and DoH can still bypass DNS-only mode.
        KNOWN_DNS_IPV4.forEach { builder.addRoute(it, 32) }
        KNOWN_DNS_IPV6.forEach { builder.addRoute(it, 128) }

        runCatching { builder.addDisallowedApplication(packageName) }
        val established = builder.establish()
            ?: throw IllegalStateException("Android did not establish the DNS VPN")
        tunnel = established

        upstreamSelector = container.dnsUpstreamSelector
        dnsBridge = LocalDotBridgeServer(
            selector = container.dnsUpstreamSelector,
            dotClient = DotClient(),
            cache = container.dnsResponseCache,
            rewriter = DnsSafeSearchRewriter(),
            domainIndex = container.domainIndex,
            customBlockedDomainsProvider = {
                container.fastStore.readSnapshot().customBlockedDomains
            },
            allowedWebPatternsProvider = {
                container.fastStore.readSnapshot().allowedWebPatterns
            }
        )
        workers = ThreadPoolExecutor(
            WORKER_COUNT,
            WORKER_COUNT,
            0L,
            TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(MAX_QUEUED_QUERIES),
            ThreadPoolExecutor.DiscardPolicy()
        )
        output = FileOutputStream(established.fileDescriptor)
        active.set(true)
        _isRunning.value = true
        _usingIspFallback.value = false

        val descriptor = established
        readerThread = Thread({
            val input = FileInputStream(descriptor.fileDescriptor)
            val buffer = ByteArray(32 * 1024)
            try {
                while (active.get()) {
                    val length = input.read(buffer)
                    if (length <= 0) continue
                    val packet = buffer.copyOf(length)
                    val meta = parseUdpDnsPacket(packet) ?: continue
                    workers?.execute { handleDnsPacket(packet, meta) }
                }
            } catch (_: Throwable) {
                // Closing the ParcelFileDescriptor during stop/revoke unblocks this read loop.
            } finally {
                runCatching { input.close() }
            }
        }, "SmaranamDnsTunReader").apply {
            isDaemon = true
            start()
        }
    }

    private fun handleDnsPacket(packet: ByteArray, meta: UdpDnsPacket) {
        if (!active.get()) return
        val query = packet.copyOfRange(
            meta.payloadOffset,
            meta.payloadOffset + meta.payloadLength
        )
        val response = runCatching { resolveDnsQuery(query) }.getOrNull() ?: return
        val bounded = boundUdpResponse(query, response)
        val reply = if (meta.ipVersion == 4) {
            buildIpv4UdpReply(meta, bounded)
        } else {
            buildIpv6UdpReply(meta, bounded)
        }
        synchronized(writeLock) {
            if (active.get()) {
                runCatching { output?.write(reply) }
            }
        }
    }

    private fun resolveDnsQuery(queryBytes: ByteArray): ByteArray {
        val bridge = dnsBridge ?: throw IllegalStateException("DNS resolver is not initialized")
        val filteredResponse = bridge.processQuery(queryBytes)
        val decoded = runCatching { DnsMessageCodec.decodeMessage(filteredResponse) }.getOrNull()
        if (decoded?.isResponse == true && decoded.rcode != DnsMessageCodec.RCODE_SERVFAIL) {
            _usingIspFallback.value = false
            return filteredResponse
        }

        // Do not bypass filtering for a transient failure. Physical network DNS is used only
        // after every filtered provider has remained unreachable for the complete grace period.
        if (upstreamSelector?.isEmergencyIspFallbackReady() != true) {
            _usingIspFallback.value = false
            return filteredResponse
        }
        val ispResponse = queryPhysicalDns(queryBytes)
        _usingIspFallback.value = ispResponse != null
        return ispResponse ?: filteredResponse
    }

    private fun queryPhysicalDns(queryBytes: ByteArray): ByteArray? {
        val servers = underlyingDnsServers()
        for (server in servers.take(MAX_ISP_DNS_ATTEMPTS)) {
            val address = runCatching { InetAddress.getByName(server) }.getOrNull() ?: continue
            val socket = runCatching { DatagramSocket() }.getOrNull() ?: continue
            try {
                if (!protect(socket)) continue
                socket.soTimeout = ISP_DNS_TIMEOUT_MS
                socket.connect(InetSocketAddress(address, DNS_PORT))
                socket.send(DatagramPacket(queryBytes, queryBytes.size))
                val responseBuffer = ByteArray(MAX_DNS_UDP_RESPONSE)
                val responsePacket = DatagramPacket(responseBuffer, responseBuffer.size)
                socket.receive(responsePacket)
                val response = responsePacket.data.copyOf(responsePacket.length)
                val decoded = DnsMessageCodec.decodeMessage(response)
                val request = DnsMessageCodec.decodeMessage(queryBytes)
                if (decoded.isResponse &&
                    decoded.id == request.id &&
                    decoded.questions == request.questions &&
                    decoded.rcode != DnsMessageCodec.RCODE_SERVFAIL
                ) {
                    return response
                }
            } catch (_: Throwable) {
                // Try the next physical DNS server before returning SERVFAIL.
            } finally {
                runCatching { socket.close() }
            }
        }
        return null
    }

    private fun underlyingDnsServers(): List<String> {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return emptyList()
        return runCatching {
            cm.allNetworks.asSequence()
                .mapNotNull { network ->
                    val caps = cm.getNetworkCapabilities(network) ?: return@mapNotNull null
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    ) return@mapNotNull null
                    cm.getLinkProperties(network)?.dnsServers
                        ?.mapNotNull { it.hostAddress }
                }
                .flatten()
                .distinct()
                .toList()
        }.getOrDefault(emptyList())
    }

    private fun parseUdpDnsPacket(packet: ByteArray): UdpDnsPacket? {
        if (packet.isEmpty()) return null
        return when ((packet[0].toInt() ushr 4) and 0x0F) {
            4 -> parseIpv4UdpDns(packet)
            6 -> parseIpv6UdpDns(packet)
            else -> null
        }
    }

    private fun parseIpv4UdpDns(packet: ByteArray): UdpDnsPacket? {
        if (packet.size < 28) return null
        val headerLength = (packet[0].toInt() and 0x0F) * 4
        if (headerLength < 20 || packet.size < headerLength + 8) return null
        if ((packet[9].toInt() and 0xFF) != IP_PROTOCOL_UDP) return null
        val totalLength = readU16(packet, 2)
        if (totalLength > packet.size || totalLength < headerLength + 8) return null
        val fragment = readU16(packet, 6)
        if ((fragment and IPV4_FRAGMENT_MASK) != 0) return null
        val udpOffset = headerLength
        val udpLength = readU16(packet, udpOffset + 4)
        if (udpLength < 8 || udpOffset + udpLength > totalLength) return null
        val sourcePort = readU16(packet, udpOffset)
        val destinationPort = readU16(packet, udpOffset + 2)
        if (destinationPort != DNS_PORT) return null
        return UdpDnsPacket(
            ipVersion = 4,
            ipHeaderLength = headerLength,
            udpOffset = udpOffset,
            payloadOffset = udpOffset + 8,
            payloadLength = udpLength - 8,
            sourceAddress = packet.copyOfRange(12, 16),
            destinationAddress = packet.copyOfRange(16, 20),
            sourcePort = sourcePort,
            destinationPort = destinationPort
        )
    }

    private fun parseIpv6UdpDns(packet: ByteArray): UdpDnsPacket? {
        if (packet.size < 48 || (packet[6].toInt() and 0xFF) != IP_PROTOCOL_UDP) return null
        val payloadLength = readU16(packet, 4)
        if (40 + payloadLength > packet.size || payloadLength < 8) return null
        val udpOffset = 40
        val udpLength = readU16(packet, udpOffset + 4)
        if (udpLength < 8 || udpOffset + udpLength > 40 + payloadLength) return null
        val sourcePort = readU16(packet, udpOffset)
        val destinationPort = readU16(packet, udpOffset + 2)
        if (destinationPort != DNS_PORT) return null
        return UdpDnsPacket(
            ipVersion = 6,
            ipHeaderLength = 40,
            udpOffset = udpOffset,
            payloadOffset = udpOffset + 8,
            payloadLength = udpLength - 8,
            sourceAddress = packet.copyOfRange(8, 24),
            destinationAddress = packet.copyOfRange(24, 40),
            sourcePort = sourcePort,
            destinationPort = destinationPort
        )
    }

    private fun buildIpv4UdpReply(meta: UdpDnsPacket, dns: ByteArray): ByteArray {
        val udpLength = 8 + dns.size
        val totalLength = 20 + udpLength
        val packet = ByteArray(totalLength)
        packet[0] = 0x45
        packet[1] = 0
        writeU16(packet, 2, totalLength)
        writeU16(packet, 4, 0)
        writeU16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = IP_PROTOCOL_UDP.toByte()
        meta.destinationAddress.copyInto(packet, 12)
        meta.sourceAddress.copyInto(packet, 16)
        writeU16(packet, 10, ipv4HeaderChecksum(packet, 20))

        writeU16(packet, 20, meta.destinationPort)
        writeU16(packet, 22, meta.sourcePort)
        writeU16(packet, 24, udpLength)
        writeU16(packet, 26, 0) // Optional for IPv4 UDP.
        dns.copyInto(packet, 28)
        return packet
    }

    private fun buildIpv6UdpReply(meta: UdpDnsPacket, dns: ByteArray): ByteArray {
        val udpLength = 8 + dns.size
        val packet = ByteArray(40 + udpLength)
        packet[0] = 0x60
        writeU16(packet, 4, udpLength)
        packet[6] = IP_PROTOCOL_UDP.toByte()
        packet[7] = 64
        meta.destinationAddress.copyInto(packet, 8)
        meta.sourceAddress.copyInto(packet, 24)

        writeU16(packet, 40, meta.destinationPort)
        writeU16(packet, 42, meta.sourcePort)
        writeU16(packet, 44, udpLength)
        writeU16(packet, 46, 0)
        dns.copyInto(packet, 48)
        writeU16(packet, 46, ipv6UdpChecksum(packet))
        return packet
    }

    private fun boundUdpResponse(query: ByteArray, response: ByteArray): ByteArray {
        if (response.size <= MAX_DNS_UDP_PAYLOAD) return response
        return runCatching {
            val request = DnsMessageCodec.decodeMessage(query)
            val decoded = DnsMessageCodec.decodeMessage(response)
            DnsMessageCodec.encodeMessage(
                DnsMessage(
                    id = decoded.id,
                    flags = decoded.flags or DNS_FLAG_TRUNCATED,
                    questions = request.questions
                )
            )
        }.getOrDefault(
            DnsMessageCodec.synthesizeServFail(DnsMessageCodec.decodeMessage(query))
        )
    }

    private fun ipv4HeaderChecksum(packet: ByteArray, length: Int): Int =
        internetChecksum(packet, 0, length)

    private fun ipv6UdpChecksum(packet: ByteArray): Int {
        val udpLength = readU16(packet, 44)
        var sum = 0L
        sum += checksumSum(packet, 8, 32)
        sum += ((udpLength ushr 16) and 0xFFFF).toLong()
        sum += (udpLength and 0xFFFF).toLong()
        sum += IP_PROTOCOL_UDP.toLong()
        sum += checksumSum(packet, 40, udpLength)
        val checksum = foldChecksum(sum).inv() and 0xFFFF
        return if (checksum == 0) 0xFFFF else checksum
    }

    private fun internetChecksum(bytes: ByteArray, offset: Int, length: Int): Int =
        foldChecksum(checksumSum(bytes, offset, length)).inv() and 0xFFFF

    private fun checksumSum(bytes: ByteArray, offset: Int, length: Int): Long {
        var sum = 0L
        var index = offset
        val end = offset + length
        while (index + 1 < end) {
            sum += (((bytes[index].toInt() and 0xFF) shl 8) or
                (bytes[index + 1].toInt() and 0xFF)).toLong()
            index += 2
        }
        if (index < end) sum += ((bytes[index].toInt() and 0xFF) shl 8).toLong()
        return sum
    }

    private fun foldChecksum(value: Long): Int {
        var sum = value
        while ((sum ushr 16) != 0L) sum = (sum and 0xFFFFL) + (sum ushr 16)
        return sum.toInt() and 0xFFFF
    }

    private fun startForegroundCompat() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(
                    NOTIFICATION_CHANNEL_ID,
                    "Website DNS protection",
                    NotificationManager.IMPORTANCE_LOW
                ).apply { description = "Visible status for Smaranam's DNS protection VPN." }
            )
        }
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, DnsOnlyVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("Smaranam DNS protection is active")
                .setContentText("DNS protection is running for this device.")
                .setContentIntent(openIntent)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .addAction(Notification.Action.Builder(
                    android.R.drawable.ic_media_pause,
                    "Stop",
                    stopIntent
                ).build())
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("Smaranam DNS protection is active")
                .setContentText("DNS protection is running for this device.")
                .setContentIntent(openIntent)
                .setOngoing(true)
                .setPriority(Notification.PRIORITY_LOW)
                .build()
        }
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    override fun onRevoke() {
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        active.set(false)
        _isRunning.value = false
        _usingIspFallback.value = false
        runCatching { tunnel?.close() }
        tunnel = null
        synchronized(writeLock) {
            runCatching { output?.close() }
            output = null
        }
        workers?.shutdownNow()
        workers = null
        readerThread = null
        dnsBridge = null
        upstreamSelector = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "com.example.smaranam.STOP_DNS_VPN"
        private const val NOTIFICATION_CHANNEL_ID = "smaranam_dns_vpn"
        private const val NOTIFICATION_ID = 41853
        private const val TUN_MTU = 1500
        private const val DNS_SERVER_IPV4 = "10.111.0.2"
        private const val DNS_INTERFACE_IPV4 = "10.111.0.1"
        private const val DNS_SERVER_IPV6 = "fd42:5353:5353::2"
        private const val DNS_INTERFACE_IPV6 = "fd42:5353:5353::1"
        private const val DNS_PORT = 53
        private const val IP_PROTOCOL_UDP = 17
        private const val IPV4_FRAGMENT_MASK = 0x3FFF
        private const val DNS_FLAG_TRUNCATED = 0x0200
        private const val MAX_DNS_UDP_RESPONSE = 4096
        private const val MAX_DNS_UDP_PAYLOAD = 1400
        private const val ISP_DNS_TIMEOUT_MS = 1_200
        private const val MAX_ISP_DNS_ATTEMPTS = 3
        private const val WORKER_COUNT = 4
        private const val MAX_QUEUED_QUERIES = 256

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

        // Internal signal for Accessibility enforcement only; it is not exposed in app UI.
        private val _usingIspFallback = MutableStateFlow(false)
        internal val usingIspFallback: StateFlow<Boolean> = _usingIspFallback.asStateFlow()

        private val KNOWN_DNS_IPV4 = listOf(
            "8.8.8.8", "8.8.4.4",
            "1.1.1.1", "1.0.0.1",
            "9.9.9.9", "149.112.112.112",
            "94.140.14.14", "94.140.15.15",
            "185.228.168.9", "185.228.169.9"
        )
        private val KNOWN_DNS_IPV6 = listOf(
            "2001:4860:4860::8888", "2001:4860:4860::8844",
            "2606:4700:4700::1111", "2606:4700:4700::1001",
            "2620:fe::fe", "2620:fe::9",
            "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"
        )

        private fun readU16(bytes: ByteArray, offset: Int): Int =
            ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)

        private fun writeU16(bytes: ByteArray, offset: Int, value: Int) {
            bytes[offset] = ((value ushr 8) and 0xFF).toByte()
            bytes[offset + 1] = (value and 0xFF).toByte()
        }
    }
}
