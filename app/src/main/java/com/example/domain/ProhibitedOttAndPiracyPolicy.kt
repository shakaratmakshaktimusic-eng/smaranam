package com.example.domain

import com.example.protection.web.WebUrlHelpers
import java.util.Locale

/**
 * Deterministic, 100% offline Always-On enforcement policy for prohibited DRM/OTT movie
 * streaming platforms and piracy/free-streaming destinations (including FMHY & rotating mirrors).
 *
 * Design guarantees:
 *  - Covers native OTT/piracy apps (whose Widevine/FLAG_SECURE surfaces render solid black to
 *    visual classifiers), browser URLs, alternate subdomains/paths (e.g. `amazon.in/gp/video`,
 *    `github.com/fmhy`, `reddit.com/r/FREEMEDIAHECKYEAH`), redirect targets, and embedded WebViews.
 *  - Strictly PRESERVES YouTube (`youtube.com`, `youtu.be`, Official YouTube, Morphe, ReVanced,
 *    NewPipe, LibreTube) for legitimate educational, study, and Srimad Bhagavatam content under
 *    YouTube Study Mode (while still inspecting outbound `youtube.com/redirect?q=...` links).
 *  - Strictly PRESERVES ordinary Amazon shopping (`amazon.in`, `amazon.com`) unless navigating
 *    into Prime Video / miniTV paths.
 */
object ProhibitedOttAndPiracyPolicy {

    const val MAX_REDIRECT_DEPTH = 3
    const val MAX_DECODE_PASSES = 5
    const val MAX_REDIRECT_TARGETS_PER_URL = 16

    enum class BlockType {
        NONE,
        PROHIBITED_OTT_APP,
        PROHIBITED_OTT_WEB,
        PROHIBITED_PIRACY_APP,
        PROHIBITED_PIRACY_WEB,
        PROHIBITED_OTT_OR_PIRACY_WEBVIEW
    }

    data class OttPiracyDecision(
        val shouldBlock: Boolean,
        val blockType: BlockType = BlockType.NONE,
        val navigateHome: Boolean = false,
        val reason: String = "",
        val notificationText: String = ""
    )

    // Prohibited native DRM/OTT movie/series apps (FLAG_SECURE Widevine players)
    // Note: com.mxtech.videoplayer.{ad,pro} intentionally retained in M1 pending M3/user confirmation.
    val PROHIBITED_OTT_APP_PACKAGES: Set<String> = setOf(
        "com.netflix.mediaclient",
        "com.netflix.ninja",
        "com.amazon.avod.thirdpartyclient",
        "com.amazon.firebat",
        "in.startv.hotstar",
        "com.disney.disneyplus",
        "com.disney.starplus",
        "com.jio.media.ondemand",
        "com.jio.jioplay.tv",
        "com.wbd.stream",
        "com.hbo.hbonow",
        "com.hbo.hbomax",
        "com.hulu.plus",
        "com.peacocktv.peacockandroid",
        "com.cbs.app",
        "com.apple.atve.androidtv.appletv",
        "com.sonyliv",
        "com.graymatrix.did", // ZEE5
        "com.mxtech.videoplayer.ad",
        "com.mxtech.videoplayer.pro",
        "com.ullu.app",
        "com.balaji.alt",
        "com.altt.app",
        "com.kooku.app",
        "com.primeplay.app",
        "com.hotshots.app",
        "com.hoichoi.app",
        "com.aha.app",
        "com.voot.app",
        "com.viacom18.tv.voot",
        "com.erosnow",
        "com.shemaroo.shemaroome"
    )

    // Prohibited native piracy / free-movie aggregator apps
    val PROHIBITED_PIRACY_APP_PACKAGES: Set<String> = setOf(
        "com.stremio.one",
        "com.lagradost.cloudstream3",
        "com.lagradost.cloudstream3.prerelease",
        "com.netmirror.app",
        "com.castle.app",
        "com.pikashow.app",
        "com.onstream.app",
        "com.hdo.box",
        "com.cinema.hd"
    )

    // Prohibited DRM/OTT web domains (explicitly excludes youtube.com / youtu.be)
    private val PROHIBITED_OTT_DOMAINS: HashSet<String> = hashSetOf(
        "netflix.com",
        "nflxext.com",
        "nflxvideo.net",
        "primevideo.com",
        "hotstar.com",
        "jiohotstar.com",
        "disneyplus.com",
        "starplus.com",
        "jiocinema.com",
        "max.com",
        "hbomax.com",
        "hulu.com",
        "peacocktv.com",
        "paramountplus.com",
        "sonyliv.com",
        "zee5.com",
        "ullu.app",
        "altt.co.in",
        "altbalaji.com",
        "mxplayer.in",
        "hoichoi.tv",
        "voot.com",
        "tv.apple.com"
    )

    // Direct piracy directory / FMHY & mirror domains
    private val PROHIBITED_PIRACY_DOMAINS: HashSet<String> = hashSetOf(
        "fmhy.net",
        "fmhy.pages.dev",
        "fmhy.xyz",
        "fmhy.vercel.app",
        "fmhy.github.io",
        "champagne.pages.dev",
        "wotaku.wiki",
        "everythingmoe.com",
        "netmirror.app",
        "movies4u.vet",
        "movies4u.bid",
        "vegamovies.nl",
        "vegamovies.rs",
        "hdhub4u.tv",
        "atlantic.bz",
        "fprime.to",
        "cinezo.net",
        "cinezo.to",
        "movy.to",
        "123movies.to",
        "fmovies.to",
        "fmoviesz.to",
        "hdtoday.tv",
        "flixhq.to",
        "sflix.to",
        "braflix.ru",
        "braflix.gd",
        "vidsrc.to",
        "vidsrc.xyz",
        "soap2day.to",
        "hurawatch.cc",
        "lookmovie2.to",
        "myflixer.to",
        "myflixerz.to",
        "1337x.to",
        "thepiratebay.org",
        "yts.mx"
    )

    private val AMAZON_VIDEO_PATH_REGEXES: List<Regex> = listOf(
        Regex("^/(?:[a-z]{2}(?:-[a-z]{2})?/)?(?:gp/(?:aw/)?video|amazon-video|prime-video|minitv)(?:/|$)"),
        Regex("^/salp/(?:video|prime)(?:/|$)")
    )

    private val REDDIT_PIRACY_PATH_REGEXES: List<Regex> = listOf(
        Regex("^/r/(?:freemediaheckyeah|fmhy|piracy|piratedmovies|megathread)(?:/|$)")
    )

    private val RENTRY_PIRACY_PATH_REGEXES: List<Regex> = listOf(
        Regex("^/(?:megathread|fmhy|piracy)(?:/|$)")
    )

    // Segment-anchored regex rules keyed by base domain (matched via forEachParentDomain;
    // removes shadowed old.reddit.com entry since reddit.com covers all subdomains).
    private val GENERAL_HOST_BLOCKED_PATHS: Map<String, List<Regex>> = mapOf(
        "amazon.com" to AMAZON_VIDEO_PATH_REGEXES,
        "amazon.in" to AMAZON_VIDEO_PATH_REGEXES,
        "amazon.co.uk" to listOf(
            Regex("^/(?:[a-z]{2}(?:-[a-z]{2})?/)?(?:gp/(?:aw/)?video|amazon-video|prime-video)(?:/|$)")
        ),
        "github.com" to listOf(
            Regex("^/fmhy(?:/|$)"),
            Regex("^/freemediaheckyeah(?:/|$)"),
            Regex("^/(?:fmhy|freemediaheckyeah|piracy)/megathread(?:/|$)"),
            Regex("^/(?:recloudstream|lagradost)/cloudstream3?(?:/|$)"),
            Regex("^/cloudstream(?:/|$)")
        ),
        "gitlab.com" to listOf(
            Regex("^/(?:fmhy|freemediaheckyeah)(?:/|$)")
        ),
        "reddit.com" to REDDIT_PIRACY_PATH_REGEXES,
        "rentry.co" to RENTRY_PIRACY_PATH_REGEXES,
        "rentry.org" to RENTRY_PIRACY_PATH_REGEXES
    )

    private val BASE_REDIRECT_KEYS: Set<String> = setOf(
        "url", "u", "target", "redirect", "redirect_url", "dest", "destination", "to", "continue"
    )

    /**
     * Evaluates a native Android package name.
     * Strictly preserves all YouTube clients (Official, Morphe, ReVanced, NewPipe, LibreTube).
     */
    fun evaluateNativePackage(packageName: String, appLabel: String? = null): OttPiracyDecision {
        val pkg = packageName.lowercase(Locale.ROOT).trim()
        if (pkg.isEmpty()) return OttPiracyDecision(false)
        if (YouTubeClientRegistry.identifyClient(pkg, appLabel) != null) {
            return OttPiracyDecision(false)
        }
        if (pkg in PROHIBITED_OTT_APP_PACKAGES) {
            return OttPiracyDecision(
                shouldBlock = true,
                blockType = BlockType.PROHIBITED_OTT_APP,
                navigateHome = true,
                reason = "Prohibited DRM/OTT movie platform blocked ($pkg)",
                notificationText = "OTT streaming platform blocked by Smaranam."
            )
        }
        if (pkg in PROHIBITED_PIRACY_APP_PACKAGES) {
            return OttPiracyDecision(
                shouldBlock = true,
                blockType = BlockType.PROHIBITED_PIRACY_APP,
                navigateHome = true,
                reason = "Prohibited piracy streaming app blocked ($pkg)",
                notificationText = "Piracy streaming app blocked by Smaranam."
            )
        }
        return OttPiracyDecision(false)
    }

    /**
     * Non-recursive host + decoded/normalized path + MatureMediaCatalog check.
     * Used by `WebPolicyEngine` so redirect recursion lives in one unified place without duplication.
     */
    fun evaluateHostAndPath(
        host: String?,
        fullUrl: String?,
        isRedirectTarget: Boolean = false
    ): OttPiracyDecision {
        val normHost = host?.let { DomainBlockMatcher.normalizeDomain(it) }.orEmpty()
        if (normHost.isBlank() || isPreservedYouTubeHost(normHost)) return OttPiracyDecision(false)

        if (matchesDomainSet(normHost, PROHIBITED_OTT_DOMAINS)) {
            return OttPiracyDecision(
                shouldBlock = true,
                blockType = BlockType.PROHIBITED_OTT_WEB,
                navigateHome = false,
                reason = if (isRedirectTarget) {
                    "Redirect to prohibited OTT/DRM destination blocked ($normHost)"
                } else {
                    "Prohibited OTT/DRM streaming domain blocked ($normHost)"
                },
                notificationText = "OTT streaming site blocked by Smaranam."
            )
        }

        if (matchesDomainSet(normHost, PROHIBITED_PIRACY_DOMAINS)) {
            return OttPiracyDecision(
                shouldBlock = true,
                blockType = BlockType.PROHIBITED_PIRACY_WEB,
                navigateHome = false,
                reason = if (isRedirectTarget) {
                    "Redirect to prohibited piracy destination blocked ($normHost)"
                } else {
                    "Prohibited piracy or FMHY destination blocked ($normHost)"
                },
                notificationText = "Piracy or streaming aggregator site blocked by Smaranam."
            )
        }

        val normalizedPath = WebUrlHelpers.normalizeUrlPath(
            rawUrlOrPath = fullUrl.orEmpty().ifBlank { "/" },
            maxDecodePasses = MAX_DECODE_PASSES,
            lowercase = true
        )

        var matchedBaseHost: String? = null
        DomainBlockMatcher.forEachParentDomain(normHost) { candidate ->
            if (matchedBaseHost == null) {
                val regexes = GENERAL_HOST_BLOCKED_PATHS[candidate]
                if (regexes != null && regexes.any { it.containsMatchIn(normalizedPath) }) {
                    matchedBaseHost = candidate
                }
            }
        }
        val baseHost = matchedBaseHost
        if (baseHost != null) {
            val isAmazonVideo = baseHost.startsWith("amazon.")
            return OttPiracyDecision(
                shouldBlock = true,
                blockType = if (isAmazonVideo) BlockType.PROHIBITED_OTT_WEB else BlockType.PROHIBITED_PIRACY_WEB,
                navigateHome = false,
                reason = when {
                    isRedirectTarget -> "Redirect to prohibited destination path blocked ($normHost)"
                    isAmazonVideo -> "Amazon Prime Video / miniTV path blocked ($normHost)"
                    else -> "FMHY or piracy directory path blocked ($normHost)"
                },
                notificationText = if (isAmazonVideo) {
                    "OTT streaming platform blocked by Smaranam."
                } else {
                    "Piracy directory blocked by Smaranam."
                }
            )
        }

        val piracyScore = MatureMediaCatalog.scorePiracyOrUnmoderatedMediaSite(
            host = normHost,
            fullUrl = normalizedPath,
            visibleTextSnippets = emptyList()
        )
        if (piracyScore >= 6) {
            return OttPiracyDecision(
                shouldBlock = true,
                blockType = BlockType.PROHIBITED_PIRACY_WEB,
                navigateHome = false,
                reason = if (isRedirectTarget) {
                    "Redirect to prohibited piracy website blocked ($normHost)"
                } else {
                    "Prohibited piracy website blocked ($normHost)"
                },
                notificationText = "Piracy website blocked by Smaranam."
            )
        }
        return OttPiracyDecision(false)
    }

    /**
     * Website-only policy with bounded depth-3 recursive redirect inspection and cycle guard.
     * Search queries, visible text, titles, cards and page contents are never inspected
     * (except `q=` strictly on validated Google ccTLD `/url` and YouTube `/redirect`).
     */
    fun evaluateWebOrWebView(
        host: String?,
        fullUrl: String?,
        @Suppress("UNUSED_PARAMETER") visibleSnippets: List<String> = emptyList(),
        @Suppress("UNUSED_PARAMETER") isCustomTabOrWebView: Boolean = false
    ): OttPiracyDecision = evaluateWebRecursive(
        host = host,
        fullUrl = fullUrl,
        depth = 0,
        visited = HashSet(4)
    )

    private fun evaluateWebRecursive(
        host: String?,
        fullUrl: String?,
        depth: Int,
        visited: MutableSet<String>
    ): OttPiracyDecision {
        if (depth > MAX_REDIRECT_DEPTH) return OttPiracyDecision(false)
        val normHost = host?.let { DomainBlockMatcher.normalizeDomain(it) }
            ?: fullUrl?.let { DomainBlockMatcher.normalizeDomain(it) }
            ?: return OttPiracyDecision(false)
        val normPath = WebUrlHelpers.normalizeUrlPath(
            rawUrlOrPath = fullUrl.orEmpty().ifBlank { "/" },
            maxDecodePasses = MAX_DECODE_PASSES,
            lowercase = true
        )
        val rawQuery = fullUrl?.let { WebUrlHelpers.extractRawQueryPart(it) }.orEmpty()
        val visitKey = "$normHost$normPath?$rawQuery"
        if (!visited.add(visitKey)) return OttPiracyDecision(false)

        val directDecision = evaluateHostAndPath(
            host = normHost,
            fullUrl = fullUrl,
            isRedirectTarget = depth > 0
        )
        if (directDecision.shouldBlock) return directDecision

        if (depth < MAX_REDIRECT_DEPTH) {
            val targets = extractAllRedirectTargets(normHost, fullUrl)
            for (target in targets) {
                val targetHost = DomainBlockMatcher.normalizeDomain(target) ?: continue
                val nested = evaluateWebRecursive(
                    host = targetHost,
                    fullUrl = target,
                    depth = depth + 1,
                    visited = visited
                )
                if (nested.shouldBlock) return nested
            }
        }
        return OttPiracyDecision(false)
    }

    /**
     * Extracts ALL explicit URL-valued redirect targets (multiple params + repeated same param,
     * capped at [MAX_REDIRECT_TARGETS_PER_URL]).
     *
     * Handles:
     *  - Bounded 5-pass percent-decoding on BOTH keys and values (early exit, preserves literal `+`)
     *  - Schemeless URLs (`www.google.co.in/url?q=...`)
     *  - Validated Google ccTLD `/url?q=...` (never `startsWith("google.")`, never `/search?q=...`)
     *  - `youtube.com/redirect?q=...`
     *  - Protocol-relative `//host/path` and validated bare-host redirect values
     */
    fun extractAllRedirectTargets(normalizedHost: String, fullUrl: String?): List<String> {
        if (fullUrl.isNullOrBlank()) return emptyList()
        val query = WebUrlHelpers.extractRawQueryPart(fullUrl)
        if (query.isBlank()) return emptyList()

        val normHost = DomainBlockMatcher.normalizeDomain(normalizedHost) ?: normalizedHost.lowercase(Locale.ROOT)
        val requestPath = WebUrlHelpers.normalizeUrlPath(fullUrl, maxDecodePasses = MAX_DECODE_PASSES, lowercase = true)
            .trimEnd('/').ifEmpty { "/" }

        val isGoogleUrlRedirect = WebUrlHelpers.isValidGoogleSearchHost(normHost) && requestPath == "/url"
        val isYouTubeRedirect = isPreservedYouTubeHost(normHost) && requestPath == "/redirect"
        val allowQParam = isGoogleUrlRedirect || isYouTubeRedirect

        val out = ArrayList<String>(2)
        for (pair in query.split('&')) {
            if (out.size >= MAX_REDIRECT_TARGETS_PER_URL) break
            val eqIdx = pair.indexOf('=')
            if (eqIdx <= 0) continue
            val rawKey = pair.substring(0, eqIdx)
            val key = WebUrlHelpers.decodePercentBounded(rawKey, MAX_DECODE_PASSES)
                .trim()
                .lowercase(Locale.ROOT)
            if (key !in BASE_REDIRECT_KEYS && !(allowQParam && key == "q")) continue

            val rawVal = pair.substring(eqIdx + 1)
            val decoded = WebUrlHelpers.decodePercentBounded(rawVal, MAX_DECODE_PASSES).trim()
            if (decoded.isEmpty()) continue

            val normalizedTarget = normalizeRedirectCandidate(decoded)
            if (normalizedTarget != null) {
                out.add(normalizedTarget)
            }
        }
        return out
    }

    private fun normalizeRedirectCandidate(decoded: String): String? {
        val trimmed = decoded.trim()
        if (trimmed.isEmpty() || trimmed.any { it == '\n' || it == '\r' || it.code < 0x20 }) return null
        return when {
            trimmed.startsWith("https://", ignoreCase = true) ||
                trimmed.startsWith("http://", ignoreCase = true) -> {
                if (DomainBlockMatcher.normalizeDomain(trimmed) != null) trimmed else null
            }
            trimmed.startsWith("//") -> {
                val withScheme = "https:$trimmed"
                if (DomainBlockMatcher.normalizeDomain(withScheme) != null) withScheme else null
            }
            else -> {
                // Allow bare-host values on explicit redirect keys (e.g. ?url=netflix.com/watch/123),
                // while rejecting plain words like ?to=home via normalizeDomain.
                val firstPart = trimmed.substringBefore('/').substringBefore('\\').substringBefore('?').substringBefore('#')
                if (firstPart.contains('.') && DomainBlockMatcher.normalizeDomain(firstPart) != null) {
                    "https://$trimmed"
                } else {
                    null
                }
            }
        }
    }

    fun extractRedirectTarget(normalizedHost: String, fullUrl: String?): String? =
        extractAllRedirectTargets(normalizedHost, fullUrl).firstOrNull()

    fun isPreservedYouTubeHost(normalizedHost: String): Boolean {
        return normalizedHost == "youtube.com" ||
            normalizedHost.endsWith(".youtube.com") ||
            normalizedHost == "youtu.be" ||
            normalizedHost == "youtube-nocookie.com" ||
            normalizedHost.endsWith(".youtube-nocookie.com")
    }

    private fun matchesDomainSet(normalizedHost: String, domains: Set<String>): Boolean {
        var matched = false
        DomainBlockMatcher.forEachParentDomain(normalizedHost) { candidate ->
            if (!matched && candidate in domains) {
                matched = true
            }
        }
        return matched
    }
}
