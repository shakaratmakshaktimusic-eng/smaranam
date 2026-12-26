package com.example.protection.web

import com.example.domain.CompactDomainIndex
import com.example.domain.ContentProtectionConfig
import com.example.domain.DomainBlockMatcher
import com.example.domain.ProhibitedOttAndPiracyPolicy
import com.example.domain.SafeSearchEngine
import com.example.domain.WebsiteCategory
import java.util.Locale

data class WebPolicyRequest(
    val rawUrlOrText: String,
    val sourcePackage: String = "",
    val isCustomTabOrWebView: Boolean = false,
    val isSessionActive: Boolean = false,
    val isStrictMode: Boolean = false,
    val emergencyImageSearchBlock: Boolean = false,
    val allowedWebPatterns: Set<String> = emptySet(),
    val customBlockedDomains: Set<String> = emptySet(),
    val blockedCategories: Set<WebsiteCategory> = emptySet(),
    val alwaysOnCategories: Set<WebsiteCategory> = setOf(WebsiteCategory.ADULT),
    val fullInternetBlock: Boolean = false,
    val redirectDepth: Int = 0
)

sealed interface WebPolicyDecision {
    data object Allow : WebPolicyDecision
    data class BlockDomain(val host: String, val reason: String, val category: WebsiteCategory? = null) : WebPolicyDecision
    data class BlockProhibitedMedia(val host: String, val reason: String) : WebPolicyDecision
    /**
     * [provider] carries `SafeSearchEngine.Decision.EnforceRedirect.providerName` (e.g. "Google SafeSearch").
     */
    data class SafeSearchRedirect(val enforcedUrl: String, val provider: String) : WebPolicyDecision
    data class BlockImageSearch(val host: String, val reason: String) : WebPolicyDecision
    data class BlockSettingsTamper(val host: String, val reason: String) : WebPolicyDecision
    data class BlockUnverifiedSearchEngine(val host: String) : WebPolicyDecision
}

/**
 * Pure-Kotlin, side-effect-free unified website protection engine.
 *
 * Guarantees:
 *  - Zero `android.*` imports, zero mutable instance state, zero logging/retention of URLs or queries.
 *  - Zero writes to `CompactDomainIndex` / `WebsiteCategory.TV_VIDEO` / Room / disk.
 *  - Enforces exact reconciled precedence:
 *      1. Parse & cycle/depth guards
 *      2. Focus-session-only Wikimedia ban
 *      3. Allowlist (still inspects redirect targets first, then SafeSearch!)
 *      4. Custom blocked domains (always-on)
 *      5. Always-on categories (default `ADULT`)
 *      6. Prohibited OTT / Piracy (non-recursive host + decoded path check)
 *      7. Session categories (when `isSessionActive`) + `fullInternetBlock`
 *      8. Redirect targets inspected BEFORE outer SafeSearch (closes `?q=evil&safe=off` bypass)
 *      9. SafeSearch / settings tamper / emergency image search / strict unverified search engine
 */
class WebPolicyEngine(
    private val domainIndex: CompactDomainIndex
) {
    fun evaluate(request: WebPolicyRequest): WebPolicyDecision =
        evaluateInternal(request, visitedKeys = HashSet(4))

    private fun evaluateInternal(
        request: WebPolicyRequest,
        visitedKeys: MutableSet<String>
    ): WebPolicyDecision {
        if (request.rawUrlOrText.isBlank() || request.redirectDepth > MAX_REDIRECT_DEPTH) {
            return WebPolicyDecision.Allow
        }

        val parsed = parseInputUrl(request.rawUrlOrText) ?: return WebPolicyDecision.Allow
        val (host, canonicalUrl, normalizedPath, rawQuery) = parsed

        val visitKey = "$host$normalizedPath?$rawQuery"
        if (!visitedKeys.add(visitKey)) {
            return WebPolicyDecision.Allow
        }

        // 2. Focus-session-only Wikimedia exclusion (overrides allowlist)
        if (request.isSessionActive && DomainBlockMatcher.isBannedReferenceHost(host)) {
            return WebPolicyDecision.BlockDomain(
                host = host,
                reason = "Restricted Reference Source",
                category = null
            )
        }

        // 3. Allowlist check: allowlisted redirectors (e.g. google.com) must STILL inspect
        //    redirect targets first and enforce SafeSearch / tamper / emergency image blocking.
        val isAllowlisted = DomainBlockMatcher.isAllowedByWebsiteAllowlist(
            candidateHost = host,
            candidateFullUrl = canonicalUrl,
            allowedPatterns = request.allowedWebPatterns,
            enforceBannedReferenceExclusion = request.isSessionActive
        )
        if (isAllowlisted) {
            val (redirectBlock, redirectSafeSearch) = inspectRedirectTargets(host, canonicalUrl, request, visitedKeys)
            if (redirectBlock != null) return redirectBlock
            val safeSearchDecision = evaluateSafeSearch(host, canonicalUrl, request)
            if (safeSearchDecision != null) return safeSearchDecision
            return redirectSafeSearch ?: WebPolicyDecision.Allow
        }

        // 4. Custom blocked domains (always-on)
        val customMatch = DomainBlockMatcher.findMatchingBlockedDomain(host, request.customBlockedDomains)
        if (customMatch != null) {
            return WebPolicyDecision.BlockDomain(
                host = host,
                reason = "Custom Filter",
                category = null
            )
        }

        // 5. Always-on categories (default: WebsiteCategory.ADULT)
        if (request.alwaysOnCategories.isNotEmpty()) {
            val alwaysOnCat = domainIndex.containsDomain(host, request.alwaysOnCategories)
            if (alwaysOnCat != null) {
                return WebPolicyDecision.BlockDomain(
                    host = host,
                    reason = alwaysOnCat.title,
                    category = alwaysOnCat
                )
            }
        }

        // 6. Prohibited OTT / Piracy (non-recursive host + decoded path check; zero TV_VIDEO writes)
        val ottPiracy = ProhibitedOttAndPiracyPolicy.evaluateHostAndPath(
            host = host,
            fullUrl = canonicalUrl,
            isRedirectTarget = request.redirectDepth > 0
        )
        if (ottPiracy.shouldBlock) {
            return WebPolicyDecision.BlockProhibitedMedia(
                host = host,
                reason = ottPiracy.reason
            )
        }

        // 7. Session categories (when isSessionActive) + fullInternetBlock
        if (request.isSessionActive && request.blockedCategories.isNotEmpty()) {
            val sessionCat = domainIndex.containsDomain(host, request.blockedCategories)
            if (sessionCat != null) {
                return WebPolicyDecision.BlockDomain(
                    host = host,
                    reason = sessionCat.title,
                    category = sessionCat
                )
            }
        }
        if (request.fullInternetBlock) {
            return WebPolicyDecision.BlockDomain(
                host = host,
                reason = "Full internet browsing block active",
                category = null
            )
        }

        // 8. Redirect target inspection BEFORE outer SafeSearch so `google.com/url?q=netflix&safe=off`
        //    returns BlockProhibitedMedia instead of SafeSearchRedirect.
        val (redirectBlock, redirectSafeSearch) = inspectRedirectTargets(host, canonicalUrl, request, visitedKeys)
        if (redirectBlock != null) return redirectBlock

        // 9. SafeSearch enforcement (settings tamper, emergency image search, redirects, unverified engines)
        val safeSearchDecision = evaluateSafeSearch(host, canonicalUrl, request)
        if (safeSearchDecision != null) return safeSearchDecision

        return redirectSafeSearch ?: WebPolicyDecision.Allow
    }

    private fun inspectRedirectTargets(
        host: String,
        canonicalUrl: String,
        request: WebPolicyRequest,
        visitedKeys: MutableSet<String>
    ): Pair<WebPolicyDecision?, WebPolicyDecision.SafeSearchRedirect?> {
        if (request.redirectDepth >= MAX_REDIRECT_DEPTH) {
            return null to null
        }
        val targets = ProhibitedOttAndPiracyPolicy.extractAllRedirectTargets(host, canonicalUrl)
            .take(MAX_REDIRECT_TARGETS_PER_URL)
        var firstSafeSearchRedirect: WebPolicyDecision.SafeSearchRedirect? = null
        for (target in targets) {
            val sub = evaluateInternal(
                request = request.copy(
                    rawUrlOrText = target,
                    redirectDepth = request.redirectDepth + 1
                ),
                visitedKeys = visitedKeys
            )
            when (sub) {
                WebPolicyDecision.Allow -> Unit
                is WebPolicyDecision.SafeSearchRedirect -> {
                    if (firstSafeSearchRedirect == null) firstSafeSearchRedirect = sub
                }
                else -> return sub to firstSafeSearchRedirect
            }
        }
        return null to firstSafeSearchRedirect
    }

    private fun evaluateSafeSearch(
        host: String,
        canonicalUrl: String,
        request: WebPolicyRequest
    ): WebPolicyDecision? {
        val config = ContentProtectionConfig(
            safeSearchEnabled = true,
            blockImageSearchInStrictMode = request.emergencyImageSearchBlock,
            // Emergency DNS fallback must NOT break everyday site `/search?q=` endpoints.
            blockUnverifiedSearchEnginesInStrictMode = request.isStrictMode
        )
        return when (
            val d = SafeSearchEngine.evaluateUrl(
                rawUrl = canonicalUrl,
                config = config,
                strictMode = true,
                emergencyImageSearchBlock = request.emergencyImageSearchBlock
            )
        ) {
            is SafeSearchEngine.Decision.EnforceRedirect -> WebPolicyDecision.SafeSearchRedirect(
                enforcedUrl = d.enforcedUrl,
                provider = d.providerName
            )
            is SafeSearchEngine.Decision.BlockSettingsTamper -> WebPolicyDecision.BlockSettingsTamper(
                host = host,
                reason = d.reason
            )
            is SafeSearchEngine.Decision.BlockImageSearch -> WebPolicyDecision.BlockImageSearch(
                host = host,
                reason = if (request.emergencyImageSearchBlock) {
                    "Image search blocked while SafeSearch emergency fallback is active (${d.providerName})"
                } else {
                    "Image search blocked (${d.providerName})"
                }
            )
            is SafeSearchEngine.Decision.BlockUnverifiedSearchEngine ->
                WebPolicyDecision.BlockUnverifiedSearchEngine(host = d.host)
            SafeSearchEngine.Decision.NotASearchUrl,
            is SafeSearchEngine.Decision.Compliant -> null
        }
    }

    private data class ParsedUrl(
        val host: String,
        val canonicalUrl: String,
        val normalizedPath: String,
        val rawQuery: String
    )

    private fun parseInputUrl(rawInput: String): ParsedUrl? {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return null

        val hasExplicitScheme = trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true) ||
            trimmed.startsWith("//")
        val candidateRaw = if (hasExplicitScheme) {
            trimmed.substringBefore('\n').substringBefore('\r').trim()
        } else {
            WebUrlHelpers.extractRawUrlWithQuery(trimmed) ?: return null
        }

        val withScheme = when {
            candidateRaw.startsWith("http://", ignoreCase = true) ||
                candidateRaw.startsWith("https://", ignoreCase = true) -> candidateRaw
            candidateRaw.startsWith("//") -> "https:$candidateRaw"
            else -> "https://$candidateRaw"
        }

        val afterScheme = withScheme.substringAfter("://")
        val delimIdx = afterScheme.indexOfAny(charArrayOf('/', '\\', '?', '#'))
        val authority = if (delimIdx >= 0) afterScheme.substring(0, delimIdx) else afterScheme
        val host = DomainBlockMatcher.normalizeDomain(authority) ?: return null
        val normalizedPath = WebUrlHelpers.normalizeUrlPath(
            rawUrlOrPath = withScheme,
            maxDecodePasses = MAX_DECODE_PASSES,
            lowercase = true
        )
        val rawQuery = WebUrlHelpers.extractRawQueryPart(withScheme)
        val lowerHost = host.lowercase(Locale.ROOT)
        return ParsedUrl(
            host = lowerHost,
            canonicalUrl = withScheme,
            normalizedPath = normalizedPath,
            rawQuery = rawQuery
        )
    }

    companion object {
        const val MAX_REDIRECT_DEPTH = 3
        const val MAX_DECODE_PASSES = 5
        const val MAX_REDIRECT_TARGETS_PER_URL = 16
    }
}
