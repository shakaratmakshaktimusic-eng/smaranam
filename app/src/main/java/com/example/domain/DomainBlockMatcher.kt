package com.example.domain

import com.example.protection.web.WebUrlHelpers
import java.net.IDN
import java.util.Locale

/**
 * Pure Kotlin URL / hostname normalizer, 64-bit FNV-1a domain hasher,
 * and highest-precedence Website Allowlist matcher (supporting domain
 * exceptions and path-prefix URL exceptions like
 * "youtube.com/playlist?list=study").
 */
object DomainBlockMatcher {

    private val BANNED_REFERENCE_DOMAINS = setOf(
        "wikipedia.org",
        "wikimedia.org",
        "wiktionary.org",
        "wikibooks.org",
        "wikiquote.org",
        "wikisource.org",
        "wikivoyage.org",
        "wikidata.org",
        "mediawiki.org"
    )

    private val DOMAIN_REGEX =
        Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

    private val COMMON_HOST_PREFIXES = listOf("www.", "m.", "mobile.")

    data class ExtractedUrl(
        val host: String,
        val fullNormalizedUrl: String // e.g. "youtube.com/watch?v=abc"
    )

    /**
     * Normalizes a domain or URL to a canonical lowercase host (stripping scheme,
     * userinfo, port, path, trailing dots before/after IDN conversion, and repeated
     * www./m./mobile. prefixes). Rejects IPv4, IPv6, all-numeric TLDs, and >253-char FQDNs.
     */
    fun normalizeDomain(raw: String): String? {
        var cleaned = raw.trim().lowercase(Locale.ROOT)
        if (cleaned.isEmpty() || cleaned.any { it.isWhitespace() || it.code < 0x20 }) return null

        val schemeIdx = cleaned.indexOf("://")
        if (schemeIdx != -1) {
            cleaned = cleaned.substring(schemeIdx + 3)
        } else if (cleaned.startsWith("//")) {
            return null
        }
        val endIdx = cleaned.indexOfAny(charArrayOf('/', '\\', '?', '#'))
        if (endIdx != -1) {
            cleaned = cleaned.substring(0, endIdx)
        }
        val atIdx = cleaned.lastIndexOf('@')
        if (atIdx != -1) {
            cleaned = cleaned.substring(atIdx + 1)
        }
        if (cleaned.startsWith('[')) {
            // Reject bracketed IPv6 literals
            return null
        }
        val colonIdx = cleaned.indexOf(':')
        if (colonIdx != -1) {
            // Multiple colons indicate an unbracketed IPv6 literal
            if (cleaned.indexOf(':', colonIdx + 1) != -1) return null
            cleaned = cleaned.substring(0, colonIdx)
        }
        cleaned = cleaned.trimEnd('.')
        if (cleaned.isEmpty()) return null
        // Canonicalize internationalized domain names to ASCII/Punycode before matching.
        cleaned = runCatching {
            IDN.toASCII(cleaned, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
        }.getOrNull() ?: return null
        // Re-trim trailing ASCII dot in case IDN converted a fullwidth/ideographic dot (e.g. "。").
        cleaned = cleaned.trimEnd('.')
        if (cleaned.isEmpty() || cleaned.length > 253) return null
        cleaned = stripCommonPrefixes(cleaned)
        if (cleaned.length > 253 || !DOMAIN_REGEX.matches(cleaned)) return null
        if (WebUrlHelpers.isIpv4Literal(cleaned)) return null
        val tld = cleaned.substringAfterLast('.')
        if (tld.all { it.isDigit() }) return null
        return cleaned
    }

    /** Returns true for Wikipedia/Wikimedia family hosts that are excluded by focus policy. */
    fun isBannedReferenceHost(rawHostOrUrl: String?): Boolean {
        val host = rawHostOrUrl?.let(::normalizeDomain) ?: return false
        return BANNED_REFERENCE_DOMAINS.any { suffix ->
            host == suffix || host.endsWith(".$suffix")
        }
    }

    /**
     * Normalizes a user-entered Website Allowlist rule (either a pure domain like
     * "vedabase.io" or a domain+path/query like "youtube.com/@3blue1brown" or
     * "youtube.com?list=study" -> "youtube.com/?list=study").
     * Returns null if invalid.
     */
    fun normalizeAllowRule(raw: String): Pair<String, Boolean>? {
        var cleaned = raw.trim().lowercase(Locale.ROOT)
        if (cleaned.isEmpty() || cleaned.any { it.isWhitespace() || it.code < 0x20 }) return null

        val schemeIdx = cleaned.indexOf("://")
        if (schemeIdx != -1) {
            cleaned = cleaned.substring(schemeIdx + 3)
        }
        val delimIdx = cleaned.indexOfAny(charArrayOf('/', '\\', '?', '#'))
        val hostPartRaw = if (delimIdx != -1) cleaned.substring(0, delimIdx) else cleaned
        val host = normalizeDomain(hostPartRaw) ?: return null

        if (delimIdx == -1) return host to false
        val restWithoutFrag = cleaned.substring(delimIdx).substringBefore('#')
        if (restWithoutFrag.isEmpty() || restWithoutFrag == "/" || restWithoutFrag == "\\") {
            return host to false
        }
        val pathRaw: String
        val queryRaw: String
        if (restWithoutFrag.startsWith("?")) {
            pathRaw = "/"
            queryRaw = restWithoutFrag.substring(1)
        } else {
            val qIdx = restWithoutFrag.indexOf('?')
            pathRaw = if (qIdx >= 0) restWithoutFrag.substring(0, qIdx) else restWithoutFrag
            queryRaw = if (qIdx >= 0) restWithoutFrag.substring(qIdx + 1) else ""
        }
        val normPath = WebUrlHelpers.normalizeUrlPath(pathRaw, lowercase = true)
        val trimmedPath = normPath.trimEnd('/').ifEmpty { "/" }
        return if (queryRaw.isNotEmpty()) {
            "$host$trimmedPath?$queryRaw" to true
        } else if (trimmedPath != "/") {
            "$host$trimmedPath" to true
        } else {
            host to false
        }
    }

    /**
     * Extracts both normalized host and normalized host+path/query from arbitrary browser URL bar
     * or WebView header text. Skips schemeless non-domain file/code tokens (e.g. `node.js`, `v1.0`)
     * and prefers explicit `http(s)://` URLs.
     */
    fun extractUrlFromUiText(rawText: String?): ExtractedUrl? {
        if (rawText.isNullOrBlank()) return null
        val trimmed = rawText.trim()
        var firstFallback: ExtractedUrl? = null

        for (match in WebUrlHelpers.RAW_URL_REGEX.findAll(trimmed)) {
            val candidate = WebUrlHelpers.trimTrailingUrlPunctuation(match.value)
            if (candidate.isEmpty()) continue
            val hasScheme = candidate.startsWith("http://", ignoreCase = true) ||
                candidate.startsWith("https://", ignoreCase = true)
            val afterScheme = if (hasScheme) candidate.substringAfter("://") else candidate
            val delimIdx = afterScheme.indexOfAny(charArrayOf('/', '\\', '?', '#'))
            val authority = if (delimIdx >= 0) afterScheme.substring(0, delimIdx) else afterScheme
            val host = normalizeDomain(if (hasScheme) candidate else authority) ?: continue
            val hasPathOrQuery = delimIdx >= 0
            if (WebUrlHelpers.isLikelyNonDomainFileToken(
                    rawHost = authority.substringAfterLast('@').substringBefore(':'),
                    hasExplicitScheme = hasScheme,
                    hasPathOrQuery = hasPathOrQuery
                )
            ) {
                continue
            }

            val rawRest = if (delimIdx >= 0) afterScheme.substring(delimIdx) else ""
            val normalizedRest = if (rawRest.isEmpty() || rawRest == "/" || rawRest == "\\") {
                ""
            } else {
                val slashed = rawRest.replace('\\', '/')
                if (slashed.startsWith("?")) {
                    slashed.lowercase(Locale.ROOT)
                } else {
                    val qIdx = slashed.indexOf('?')
                    val fIdx = slashed.indexOf('#')
                    val endPathIdx = listOf(qIdx, fIdx).filter { it >= 0 }.minOrNull() ?: slashed.length
                    val p = slashed.substring(0, endPathIdx).trimEnd('/')
                    val tail = slashed.substring(endPathIdx)
                    if (p.isEmpty() || p == "/") {
                        tail.lowercase(Locale.ROOT)
                    } else {
                        "${p.lowercase(Locale.ROOT)}${tail.lowercase(Locale.ROOT)}"
                    }
                }
            }
            val extracted = ExtractedUrl(
                host = host,
                fullNormalizedUrl = "$host$normalizedRest"
            )
            if (hasScheme) return extracted
            if (firstFallback == null) firstFallback = extracted
        }
        return firstFallback
    }

    fun extractHostFromUiText(rawText: String?): String? = extractUrlFromUiText(rawText)?.host

    /**
     * Highest-precedence check: returns true if [candidateHost] / [candidateFullUrl]
     * is explicitly permitted by any entry in [allowedPatterns].
     *
     * Supports:
     *  - Domain rules for permitted domains and their subdomains (banned reference hosts excluded
     *    by default unless [enforceBannedReferenceExclusion] is false)
     *  - Path-prefix rules (e.g. "youtube.com/@veritasium" allows "youtube.com/@veritasium/videos")
     *  - Query rules (e.g. "youtube.com/playlist?list=study" matches "&index=2", not "study2" or "study/evil")
     */
    fun isAllowedByWebsiteAllowlist(
        candidateHost: String?,
        candidateFullUrl: String?,
        allowedPatterns: Set<String>,
        enforceBannedReferenceExclusion: Boolean = true
    ): Boolean {
        if (allowedPatterns.isEmpty()) return false
        val host = candidateHost?.let { normalizeDomain(it) } ?: return false
        if (enforceBannedReferenceExclusion && isBannedReferenceHost(host)) return false

        val candidatePathWithQuery: String = if (!candidateFullUrl.isNullOrBlank()) {
            val raw = candidateFullUrl.trim().let { s ->
                val schemeIdx = s.indexOf("://")
                if (schemeIdx != -1) s.substring(schemeIdx + 3) else s.removePrefix("//")
            }
            val delimIdx = raw.indexOfAny(charArrayOf('/', '\\', '?', '#'))
            val fullHost = normalizeDomain(if (delimIdx >= 0) raw.substring(0, delimIdx) else raw)
            if (fullHost != null && fullHost != host) {
                ""
            } else if (delimIdx >= 0) {
                val rest = raw.substring(delimIdx).substringBefore('#').replace('\\', '/')
                val pathPart: String
                val queryPart: String
                if (rest.startsWith("?")) {
                    pathPart = "/"
                    queryPart = rest.substring(1).lowercase(Locale.ROOT)
                } else {
                    val qIdx = rest.indexOf('?')
                    pathPart = if (qIdx >= 0) rest.substring(0, qIdx) else rest
                    queryPart = if (qIdx >= 0) rest.substring(qIdx + 1).lowercase(Locale.ROOT) else ""
                }
                val normPath = WebUrlHelpers.normalizeUrlPath(pathPart, lowercase = true)
                    .trimEnd('/').ifEmpty { "/" }
                if (queryPart.isNotEmpty()) "$normPath?$queryPart" else normPath
            } else {
                "/"
            }
        } else {
            "/"
        }

        for (rule in allowedPatterns) {
            val (normalizedRule, isPathRule) = normalizeAllowRule(rule) ?: continue
            if (isPathRule) {
                val ruleSlash = normalizedRule.indexOf('/')
                val ruleHost = if (ruleSlash != -1) normalizedRule.substring(0, ruleSlash) else normalizedRule
                val rulePath = if (ruleSlash != -1) normalizedRule.substring(ruleSlash) else "/"
                if (hostMatchesParent(host, ruleHost) && candidatePathWithQuery.isNotEmpty()) {
                    val matches = if (rulePath.contains('?')) {
                        candidatePathWithQuery == rulePath ||
                            candidatePathWithQuery.startsWith("$rulePath&")
                    } else {
                        candidatePathWithQuery == rulePath ||
                            candidatePathWithQuery.startsWith("$rulePath/") ||
                            candidatePathWithQuery.startsWith("$rulePath?")
                    }
                    if (matches) return true
                }
            } else {
                if (hostMatchesParent(host, normalizedRule)) {
                    return true
                }
            }
        }
        return false
    }

    /**
     * Matches [candidateHost] against a set of custom blocked domains (exact or subdomain).
     * Normalizes candidate and handles mixed-case / prefix-bearing entries cleanly.
     */
    fun findMatchingBlockedDomain(
        candidateHost: String?,
        blockedDomains: Set<String>
    ): String? {
        if (candidateHost.isNullOrBlank() || blockedDomains.isEmpty()) return null
        val normalized = normalizeDomain(candidateHost) ?: return null

        var matched: String? = null
        forEachParentDomain(normalized) { candidate ->
            if (matched == null && candidate in blockedDomains) {
                matched = candidate
            }
        }
        if (matched != null) return matched

        // Fallback if caller supplied unnormalized custom block entries (e.g. "WWW.Example.com")
        val normalizedSet = blockedDomains.mapNotNull(::normalizeDomain).toHashSet()
        forEachParentDomain(normalized) { candidate ->
            if (matched == null && candidate in normalizedSet) {
                matched = candidate
            }
        }
        return matched
    }

    /**
     * Iterates over [normalizedDomain] and every parent suffix down to eTLD+1
     * (e.g. "a.b.example.com" -> "a.b.example.com", "b.example.com", "example.com").
     */
    inline fun forEachParentDomain(normalizedDomain: String, action: (String) -> Unit) {
        var current = normalizedDomain
        while (true) {
            action(current)
            val dotIdx = current.indexOf('.')
            if (dotIdx == -1) break
            val next = current.substring(dotIdx + 1)
            if (!next.contains('.')) break
            current = next
        }
    }

    /**
     * Fast, deterministic 64-bit FNV-1a hash used by CompactDomainIndex so 200,000+
     * domains fit in ~1.6 MB of sorted LongArrays with <0.01 ms binary-search lookup.
     * DO NOT MODIFY — existing on-disk `cat_<id>.bin` (`FRD1`) and Room hashes depend on this.
     */
    fun fnv1a64(domain: String): Long {
        var hash = -0x340d631b7bdddcdbL // 0xcbf29ce484222325UL
        for (i in 0 until domain.length) {
            hash = hash xor (domain[i].code.toLong() and 0xFFL)
            hash *= 0x100000001b3L
        }
        return hash
    }

    private fun hostMatchesParent(host: String, parent: String): Boolean {
        return host == parent || host.endsWith(".$parent")
    }

    private fun stripCommonPrefixes(host: String): String {
        var result = host
        var changed: Boolean
        do {
            changed = false
            for (prefix in COMMON_HOST_PREFIXES) {
                if (result.startsWith(prefix) && result.count { it == '.' } >= 2) {
                    result = result.removePrefix(prefix)
                    changed = true
                }
            }
        } while (changed)
        return result
    }
}
