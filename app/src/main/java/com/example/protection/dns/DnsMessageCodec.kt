package com.example.protection.dns

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.util.Locale

data class DnsQuestion(
    val name: String,
    val type: Int,
    val qclass: Int = DnsMessageCodec.CLASS_IN
)

data class DnsResourceRecord(
    val name: String,
    val type: Int,
    val rclass: Int,
    val ttl: Long,
    val rdata: ByteArray,
    val cnameTarget: String? = null
) {
    fun asIpv4String(): String? {
        if (type != DnsMessageCodec.TYPE_A || rdata.size != 4) return null
        return "${rdata[0].toInt() and 0xFF}.${rdata[1].toInt() and 0xFF}." +
            "${rdata[2].toInt() and 0xFF}.${rdata[3].toInt() and 0xFF}"
    }

    fun asIpv6String(): String? {
        if (type != DnsMessageCodec.TYPE_AAAA || rdata.size != 16) return null
        val groups = Array(8) { i ->
            val hi = rdata[i * 2].toInt() and 0xFF
            val lo = rdata[i * 2 + 1].toInt() and 0xFF
            ((hi shl 8) or lo).toString(16)
        }
        return groups.joinToString(":")
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DnsResourceRecord) return false
        return name == other.name &&
            type == other.type &&
            rclass == other.rclass &&
            ttl == other.ttl &&
            cnameTarget == other.cnameTarget &&
            rdata.contentEquals(other.rdata)
    }

    override fun hashCode(): Int {
        var result = name.hashCode()
        result = 31 * result + type
        result = 31 * result + rclass
        result = 31 * result + ttl.hashCode()
        result = 31 * result + (cnameTarget?.hashCode() ?: 0)
        result = 31 * result + rdata.contentHashCode()
        return result
    }
}

data class DnsMessage(
    val id: Int,
    val flags: Int,
    val questions: List<DnsQuestion>,
    val answers: List<DnsResourceRecord> = emptyList(),
    val authorities: List<DnsResourceRecord> = emptyList(),
    val additionals: List<DnsResourceRecord> = emptyList()
) {
    val isResponse: Boolean get() = (flags and 0x8000) != 0
    val rcode: Int get() = flags and 0x000F
    val recursionDesired: Boolean get() = (flags and 0x0100) != 0
    val recursionAvailable: Boolean get() = (flags and 0x0080) != 0

    fun minAnswerTtlSeconds(defaultSeconds: Long = 60L): Long {
        val candidates = if (answers.isNotEmpty()) answers else authorities
        if (candidates.isEmpty()) return defaultSeconds
        return candidates.minOf { it.ttl }.coerceAtLeast(0L)
    }
}

/**
 * Pure-Kotlin RFC 1035 / RFC 7858 DNS wire codec with bounds and compression-pointer loop guards.
 */
object DnsMessageCodec {
    const val TYPE_A = 1
    const val TYPE_CNAME = 5
    const val TYPE_SOA = 6
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65
    const val CLASS_IN = 1

    const val RCODE_NOERROR = 0
    const val RCODE_FORMERR = 1
    const val RCODE_SERVFAIL = 2
    const val RCODE_NXDOMAIN = 3
    const val RCODE_REFUSED = 5

    const val MAX_TCP_MESSAGE_BYTES = 65535
    private const val HEADER_BYTES = 12
    private const val MAX_COMPRESSION_JUMPS = 16
    private const val MAX_LABEL_LEN = 63
    private const val MAX_NAME_LEN = 255

    fun normalizeQname(raw: String): String =
        raw.trim().trimEnd('.').lowercase(Locale.ROOT)

    fun encodeQuery(
        id: Int,
        qname: String,
        qtype: Int,
        qclass: Int = CLASS_IN,
        recursionDesired: Boolean = true
    ): ByteArray {
        val flags = if (recursionDesired) 0x0100 else 0x0000
        return encodeMessage(
            DnsMessage(
                id = id and 0xFFFF,
                flags = flags,
                questions = listOf(DnsQuestion(normalizeQname(qname), qtype, qclass))
            )
        )
    }

    fun encodeMessage(message: DnsMessage): ByteArray {
        val out = ByteArrayOutputStream(128)
        writeU16(out, message.id)
        writeU16(out, message.flags)
        writeU16(out, message.questions.size)
        writeU16(out, message.answers.size)
        writeU16(out, message.authorities.size)
        writeU16(out, message.additionals.size)

        for (q in message.questions) {
            out.write(encodeDomainName(q.name))
            writeU16(out, q.type)
            writeU16(out, q.qclass)
        }
        for (rr in message.answers) writeResourceRecord(out, rr)
        for (rr in message.authorities) writeResourceRecord(out, rr)
        for (rr in message.additionals) writeResourceRecord(out, rr)
        return out.toByteArray()
    }

    fun decodeMessage(packet: ByteArray): DnsMessage {
        if (packet.size < HEADER_BYTES) {
            throw IllegalArgumentException("DNS packet too short: ${packet.size} bytes")
        }
        if (packet.size > MAX_TCP_MESSAGE_BYTES) {
            throw IllegalArgumentException("DNS packet exceeds max length: ${packet.size}")
        }
        val id = readU16(packet, 0)
        val flags = readU16(packet, 2)
        val qdCount = readU16(packet, 4)
        val anCount = readU16(packet, 6)
        val nsCount = readU16(packet, 8)
        val arCount = readU16(packet, 10)

        val cursor = IntArray(1) { HEADER_BYTES }
        val questions = ArrayList<DnsQuestion>(qdCount.coerceAtMost(64))
        repeat(qdCount) {
            val name = readDomainName(packet, cursor)
            requireRemaining(packet, cursor[0], 4, "question")
            val qtype = readU16(packet, cursor[0])
            val qclass = readU16(packet, cursor[0] + 2)
            cursor[0] += 4
            questions.add(DnsQuestion(name = name, type = qtype, qclass = qclass))
        }

        val answers = readRecords(packet, cursor, anCount, "answer")
        val authorities = readRecords(packet, cursor, nsCount, "authority")
        val additionals = readRecords(packet, cursor, arCount, "additional")

        return DnsMessage(
            id = id,
            flags = flags,
            questions = questions,
            answers = answers,
            authorities = authorities,
            additionals = additionals
        )
    }

    fun rewriteId(packet: ByteArray, newId: Int): ByteArray {
        require(packet.size >= HEADER_BYTES) { "DNS packet too short to rewrite ID" }
        val copy = packet.copyOf()
        copy[0] = ((newId ushr 8) and 0xFF).toByte()
        copy[1] = (newId and 0xFF).toByte()
        return copy
    }

    /**
     * Synthesizes a SafeSearch CNAME (+ optional A/AAAA) response, or an empty NOERROR
     * response for HTTPS (TYPE 65) queries so browsers do not bypass SafeSearch via
     * ipv4hint / ipv6hint / ech SVCB parameters.
     */
    fun synthesizeCnameResponse(
        query: DnsMessage,
        cnameTarget: String,
        resolvedIpv4: String? = null,
        resolvedIpv6: String? = null,
        stripHttpsRecord: Boolean = false,
        ttlSeconds: Long = 300L
    ): ByteArray {
        val question = query.questions.firstOrNull()
            ?: return synthesizeErrorResponse(query, RCODE_FORMERR)
        val normalizedTarget = normalizeQname(cnameTarget)
        val flags = 0x8000 or (query.flags and 0x0100) or 0x0080 // QR=1, copy RD, RA=1, NOERROR
        val answers = ArrayList<DnsResourceRecord>(2)

        when (question.type) {
            TYPE_HTTPS -> {
                if (!stripHttpsRecord) {
                    answers.add(cnameRecord(question.name, normalizedTarget, ttlSeconds))
                }
                // If stripHttpsRecord is true, leave answers empty (NOERROR NODATA).
            }
            TYPE_CNAME -> {
                answers.add(cnameRecord(question.name, normalizedTarget, ttlSeconds))
            }
            TYPE_A -> {
                answers.add(cnameRecord(question.name, normalizedTarget, ttlSeconds))
                if (resolvedIpv4 != null) {
                    val bytes = parseIpv4(resolvedIpv4)
                    if (bytes != null) {
                        answers.add(
                            DnsResourceRecord(
                                name = normalizedTarget,
                                type = TYPE_A,
                                rclass = CLASS_IN,
                                ttl = ttlSeconds,
                                rdata = bytes
                            )
                        )
                    }
                }
            }
            TYPE_AAAA -> {
                answers.add(cnameRecord(question.name, normalizedTarget, ttlSeconds))
                if (resolvedIpv6 != null) {
                    val bytes = parseIpv6(resolvedIpv6)
                    if (bytes != null) {
                        answers.add(
                            DnsResourceRecord(
                                name = normalizedTarget,
                                type = TYPE_AAAA,
                                rclass = CLASS_IN,
                                ttl = ttlSeconds,
                                rdata = bytes
                            )
                        )
                    }
                }
            }
            else -> {
                answers.add(cnameRecord(question.name, normalizedTarget, ttlSeconds))
            }
        }

        return encodeMessage(
            DnsMessage(
                id = query.id,
                flags = flags,
                questions = listOf(question),
                answers = answers
            )
        )
    }

    fun synthesizeErrorResponse(query: DnsMessage, rcode: Int): ByteArray {
        val flags = 0x8000 or (query.flags and 0x0100) or 0x0080 or (rcode and 0x0F)
        return encodeMessage(
            DnsMessage(
                id = query.id,
                flags = flags,
                questions = query.questions.take(1)
            )
        )
    }

    fun synthesizeServFail(query: DnsMessage): ByteArray =
        synthesizeErrorResponse(query, RCODE_SERVFAIL)

    fun readFramedMessage(input: InputStream, maxLength: Int = MAX_TCP_MESSAGE_BYTES): ByteArray {
        val dataIn = DataInputStream(input)
        val hi = input.read()
        if (hi < 0) throw EOFException("Stream closed before DNS TCP length prefix")
        val lo = input.read()
        if (lo < 0) throw EOFException("Truncated DNS TCP length prefix")
        val length = (hi shl 8) or lo
        if (length <= 0 || length > maxLength) {
            throw IllegalArgumentException("Invalid DNS TCP frame length: $length")
        }
        val buf = ByteArray(length)
        dataIn.readFully(buf)
        return buf
    }

    fun writeFramedMessage(output: OutputStream, payload: ByteArray) {
        require(payload.isNotEmpty() && payload.size <= MAX_TCP_MESSAGE_BYTES) {
            "DNS TCP payload out of bounds: ${payload.size}"
        }
        output.write((payload.size ushr 8) and 0xFF)
        output.write(payload.size and 0xFF)
        output.write(payload)
        output.flush()
    }

    fun encodeDomainName(rawName: String): ByteArray {
        val clean = normalizeQname(rawName)
        if (clean.isEmpty()) return byteArrayOf(0)
        val labels = clean.split('.')
        val out = ByteArrayOutputStream(clean.length + 2)
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            require(bytes.isNotEmpty() && bytes.size <= MAX_LABEL_LEN) {
                "Invalid DNS label length in '$rawName'"
            }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        val encoded = out.toByteArray()
        require(encoded.size <= MAX_NAME_LEN) { "DNS name exceeds 255 bytes: '$rawName'" }
        return encoded
    }

    fun parseIpv4(literal: String): ByteArray? {
        val parts = literal.trim().split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val value = parts[i].toIntOrNull() ?: return null
            if (value !in 0..255) return null
            out[i] = value.toByte()
        }
        return out
    }

    fun parseIpv6(literal: String): ByteArray? {
        val trimmed = literal.trim()
        if (trimmed.isEmpty() || !trimmed.contains(':')) return null
        val halves = trimmed.split("::", limit = 3)
        if (halves.size > 2) return null

        fun parseGroups(segment: String): List<Int>? {
            if (segment.isEmpty()) return emptyList()
            val tokens = segment.split(':')
            val groups = ArrayList<Int>(tokens.size)
            for (token in tokens) {
                val value = token.toIntOrNull(16) ?: return null
                if (value !in 0..0xFFFF) return null
                groups.add(value)
            }
            return groups
        }

        val left = parseGroups(halves[0]) ?: return null
        val fullGroups = if (halves.size == 2) {
            val right = parseGroups(halves[1]) ?: return null
            val missing = 8 - left.size - right.size
            if (missing < 1) return null
            left + List(missing) { 0 } + right
        } else {
            if (left.size != 8) return null
            left
        }
        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = ((fullGroups[i] ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (fullGroups[i] and 0xFF).toByte()
        }
        return out
    }

    private fun cnameRecord(owner: String, target: String, ttlSeconds: Long): DnsResourceRecord =
        DnsResourceRecord(
            name = normalizeQname(owner),
            type = TYPE_CNAME,
            rclass = CLASS_IN,
            ttl = ttlSeconds,
            rdata = encodeDomainName(target),
            cnameTarget = target
        )

    private fun writeResourceRecord(out: ByteArrayOutputStream, rr: DnsResourceRecord) {
        out.write(encodeDomainName(rr.name))
        writeU16(out, rr.type)
        writeU16(out, rr.rclass)
        writeU32(out, rr.ttl)
        val payload = if (rr.type == TYPE_CNAME && !rr.cnameTarget.isNullOrBlank()) {
            encodeDomainName(rr.cnameTarget)
        } else {
            rr.rdata
        }
        writeU16(out, payload.size)
        out.write(payload)
    }

    private fun readRecords(
        packet: ByteArray,
        cursor: IntArray,
        count: Int,
        section: String
    ): List<DnsResourceRecord> {
        val list = ArrayList<DnsResourceRecord>(count.coerceAtMost(64))
        repeat(count) {
            val name = readDomainName(packet, cursor)
            requireRemaining(packet, cursor[0], 10, section)
            val type = readU16(packet, cursor[0])
            val rclass = readU16(packet, cursor[0] + 2)
            val ttl = readU32(packet, cursor[0] + 4)
            val rdLength = readU16(packet, cursor[0] + 8)
            cursor[0] += 10
            requireRemaining(packet, cursor[0], rdLength, "$section rdata")
            val rdataStart = cursor[0]
            val rdata = packet.copyOfRange(rdataStart, rdataStart + rdLength)
            val cnameTarget = if (type == TYPE_CNAME && rdLength > 0) {
                val targetCursor = IntArray(1) { rdataStart }
                val target = readDomainName(packet, targetCursor)
                target
            } else {
                null
            }
            cursor[0] += rdLength
            list.add(
                DnsResourceRecord(
                    name = name,
                    type = type,
                    rclass = rclass,
                    ttl = ttl,
                    rdata = rdata,
                    cnameTarget = cnameTarget
                )
            )
        }
        return list
    }

    private fun readDomainName(packet: ByteArray, cursor: IntArray): String {
        val labels = ArrayList<String>(4)
        var offset = cursor[0]
        var jumped = false
        var nextOffset = offset
        var jumps = 0
        var totalLength = 0
        val visited = HashSet<Int>(4)

        while (true) {
            if (offset < 0 || offset >= packet.size) {
                throw IllegalArgumentException("DNS name offset out of bounds: $offset")
            }
            val length = packet[offset].toInt() and 0xFF
            if (length == 0) {
                if (!jumped) nextOffset = offset + 1
                break
            }
            val tag = length and 0xC0
            if (tag == 0xC0) {
                requireRemaining(packet, offset, 2, "compression pointer")
                val pointer = ((length and 0x3F) shl 8) or (packet[offset + 1].toInt() and 0xFF)
                if (pointer >= packet.size || !visited.add(pointer) || ++jumps > MAX_COMPRESSION_JUMPS) {
                    throw IllegalArgumentException("Invalid or cyclic DNS compression pointer: $pointer")
                }
                if (!jumped) {
                    nextOffset = offset + 2
                    jumped = true
                }
                offset = pointer
            } else if (tag == 0x00) {
                if (length > MAX_LABEL_LEN) {
                    throw IllegalArgumentException("DNS label exceeds 63 bytes: $length")
                }
                offset += 1
                requireRemaining(packet, offset, length, "label")
                totalLength += length + 1
                if (totalLength > MAX_NAME_LEN) {
                    throw IllegalArgumentException("DNS name exceeds 255 bytes")
                }
                labels.add(String(packet, offset, length, Charsets.US_ASCII).lowercase(Locale.ROOT))
                offset += length
                if (!jumped) nextOffset = offset
            } else {
                throw IllegalArgumentException("Unsupported DNS label tag: 0x${tag.toString(16)}")
            }
        }
        cursor[0] = nextOffset
        return labels.joinToString(".")
    }

    private fun requireRemaining(packet: ByteArray, offset: Int, needed: Int, context: String) {
        if (offset < 0 || needed < 0 || offset > packet.size - needed) {
            throw IllegalArgumentException("Truncated DNS $context at offset $offset (need $needed, size ${packet.size})")
        }
    }

    private fun readU16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)

    private fun readU32(bytes: ByteArray, offset: Int): Long =
        ((bytes[offset].toLong() and 0xFF) shl 24) or
            ((bytes[offset + 1].toLong() and 0xFF) shl 16) or
            ((bytes[offset + 2].toLong() and 0xFF) shl 8) or
            (bytes[offset + 3].toLong() and 0xFF)

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFF).toInt())
        out.write(((value ushr 16) and 0xFF).toInt())
        out.write(((value ushr 8) and 0xFF).toInt())
        out.write((value and 0xFF).toInt())
    }
}
