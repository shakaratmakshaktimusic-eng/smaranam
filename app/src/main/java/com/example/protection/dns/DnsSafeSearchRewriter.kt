package com.example.protection.dns

import com.example.protection.web.WebUrlHelpers

/**
 * Upstream-independent DNS SafeSearch & optional YouTube Restricted Mode rewrite rules.
 *
 * Rules follow verified official provider specs (live-probed 2026-12-26):
 * - Google (`www.google.<valid_ccTLD>`): `CNAME forcesafesearch.google.com` + official VIP
 *   `216.239.38.120` / `2001:4860:4802:32::78` + strip `TYPE 65` (`HTTPS`) to prevent
 *   `ipv4hint`/`ech` bypass. Non-`www` API/auth hosts (`accounts.google.com`,
 *   `www.googleapis.com`, `suggestqueries.google.com`, `play.google.com`, apex `google.com`,
 *   `images.google.*`, `lens.google.com`) are NEVER remapped here.
 * - Bing (`www.bing.com`, `edgeservices.bing.com`): `CNAME strict.bing.com` with NO hardcoded IP
 *   (Microsoft's old `204.79.197.220` doc example is stale; live target is `150.171.27.16/28.16`).
 * - DuckDuckGo (`duckduckgo.com`, `www.duckduckgo.com`): `CNAME safe.duckduckgo.com`.
 * - Brave (`search.brave.com` exact ONLY — never `cdn.search.brave.com`/`imgs.search.brave.com`!):
 *   `CNAME forcesafe.search.brave.com`.
 * - Ecosia (`www.ecosia.org`): `CNAME strict-safe-search.ecosia.org`.
 * - YouTube (gated by [youtubePolicy], default `OFF` to honor `ContentProtectionModels.kt:9`):
 *   only the 5 official hosts (`www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com`,
 *   `youtube.googleapis.com`, `www.youtube-nocookie.com`). Never remaps `youtube.com` apex,
 *   `youtu.be`, or `s.ytimg.com`.
 */
class DnsSafeSearchRewriter(
    @Volatile var youtubePolicy: YouTubeRestrictedModePolicy = YouTubeRestrictedModePolicy.OFF
) {
    data class RewriteRule(
        val host: String,
        val cnameTarget: String,
        val ipv4: String? = null,
        val ipv6: String? = null,
        val stripHttpsRecord: Boolean = false,
        val provider: String
    )

    fun findRule(rawQname: String): RewriteRule? {
        val host = DnsMessageCodec.normalizeQname(rawQname)
        if (host.isEmpty()) return null

        // Google: strictly `www.google.<valid_ccTLD>` (excludes accounts/googleapis/suggestqueries/play/images/lens/apex)
        if (host.startsWith("www.google.") &&
            host !in GOOGLE_EXCLUDED_HOSTS &&
            WebUrlHelpers.isValidGoogleSearchHost(host)
        ) {
            return RewriteRule(
                host = host,
                cnameTarget = GOOGLE_SAFESEARCH_CNAME,
                ipv4 = GOOGLE_SAFESEARCH_IPV4,
                ipv6 = GOOGLE_SAFESEARCH_IPV6,
                stripHttpsRecord = true,
                provider = "Google SafeSearch"
            )
        }

        EXACT_SEARCH_RULES[host]?.let { return it }

        val ytPolicy = youtubePolicy
        if (ytPolicy != YouTubeRestrictedModePolicy.OFF && host in YOUTUBE_RESTRICTED_HOSTS) {
            return when (ytPolicy) {
                YouTubeRestrictedModePolicy.MODERATE -> RewriteRule(
                    host = host,
                    cnameTarget = YOUTUBE_MODERATE_CNAME,
                    ipv4 = YOUTUBE_MODERATE_IPV4,
                    ipv6 = YOUTUBE_MODERATE_IPV6,
                    stripHttpsRecord = true,
                    provider = "YouTube Restricted Mode (Moderate)"
                )
                YouTubeRestrictedModePolicy.STRICT -> RewriteRule(
                    host = host,
                    cnameTarget = YOUTUBE_STRICT_CNAME,
                    ipv4 = YOUTUBE_STRICT_IPV4,
                    ipv6 = YOUTUBE_STRICT_IPV6,
                    stripHttpsRecord = true,
                    provider = "YouTube Restricted Mode (Strict)"
                )
                YouTubeRestrictedModePolicy.OFF -> null
            }
        }
        return null
    }

    fun maybeSynthesizeResponse(query: DnsMessage, ttlSeconds: Long = DEFAULT_TTL_SECONDS): ByteArray? {
        val question = query.questions.firstOrNull() ?: return null
        val rule = findRule(question.name) ?: return null
        return DnsMessageCodec.synthesizeCnameResponse(
            query = query,
            cnameTarget = rule.cnameTarget,
            resolvedIpv4 = rule.ipv4,
            resolvedIpv6 = rule.ipv6,
            stripHttpsRecord = rule.stripHttpsRecord,
            ttlSeconds = ttlSeconds
        )
    }

    companion object {
        const val DEFAULT_TTL_SECONDS = 300L

        const val GOOGLE_SAFESEARCH_CNAME = "forcesafesearch.google.com"
        const val GOOGLE_SAFESEARCH_IPV4 = "216.239.38.120"
        const val GOOGLE_SAFESEARCH_IPV6 = "2001:4860:4802:32::78"

        const val BING_SAFESEARCH_CNAME = "strict.bing.com"
        const val DDG_SAFESEARCH_CNAME = "safe.duckduckgo.com"
        const val BRAVE_SAFESEARCH_CNAME = "forcesafe.search.brave.com"
        const val ECOSIA_SAFESEARCH_CNAME = "strict-safe-search.ecosia.org"

        const val YOUTUBE_MODERATE_CNAME = "restrictmoderate.youtube.com"
        const val YOUTUBE_MODERATE_IPV4 = "216.239.38.119"
        const val YOUTUBE_MODERATE_IPV6 = "2001:4860:4802:32::77"

        const val YOUTUBE_STRICT_CNAME = "restrict.youtube.com"
        const val YOUTUBE_STRICT_IPV4 = "216.239.38.120"
        const val YOUTUBE_STRICT_IPV6 = "2001:4860:4802:32::78"

        private val GOOGLE_EXCLUDED_HOSTS: Set<String> = setOf(
            "accounts.google.com",
            "www.googleapis.com",
            "suggestqueries.google.com",
            "play.google.com"
        )

        private val EXACT_SEARCH_RULES: Map<String, RewriteRule> = mapOf(
            "www.bing.com" to RewriteRule(
                host = "www.bing.com",
                cnameTarget = BING_SAFESEARCH_CNAME,
                provider = "Bing SafeSearch"
            ),
            "edgeservices.bing.com" to RewriteRule(
                host = "edgeservices.bing.com",
                cnameTarget = BING_SAFESEARCH_CNAME,
                provider = "Bing SafeSearch"
            ),
            "duckduckgo.com" to RewriteRule(
                host = "duckduckgo.com",
                cnameTarget = DDG_SAFESEARCH_CNAME,
                provider = "DuckDuckGo SafeSearch"
            ),
            "www.duckduckgo.com" to RewriteRule(
                host = "www.duckduckgo.com",
                cnameTarget = DDG_SAFESEARCH_CNAME,
                provider = "DuckDuckGo SafeSearch"
            ),
            // Exact match ONLY — never override cdn.search.brave.com or imgs.search.brave.com.
            "search.brave.com" to RewriteRule(
                host = "search.brave.com",
                cnameTarget = BRAVE_SAFESEARCH_CNAME,
                provider = "Brave SafeSearch"
            ),
            "www.ecosia.org" to RewriteRule(
                host = "www.ecosia.org",
                cnameTarget = ECOSIA_SAFESEARCH_CNAME,
                provider = "Ecosia SafeSearch"
            )
        )

        // Official YouTube Restricted Mode host list (NEVER includes youtube.com apex, youtu.be, or s.ytimg.com).
        val YOUTUBE_RESTRICTED_HOSTS: Set<String> = setOf(
            "www.youtube.com",
            "m.youtube.com",
            "youtubei.googleapis.com",
            "youtube.googleapis.com",
            "www.youtube-nocookie.com"
        )
    }
}
