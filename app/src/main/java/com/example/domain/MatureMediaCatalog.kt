package com.example.domain

import com.example.protection.web.WebUrlHelpers
import java.util.Locale

/**
 * Hostname/path-only catalog for explicitly prohibited piracy and streaming websites.
 * It never examines search terms, page text, titles, cards, or media content.
 */
object MatureMediaCatalog {

    // Tier 1: Exact multi-label piracy/index domains (prevents myatlantic.bz / kenyaa.si collisions)
    private val EXACT_PIRACY_DOMAINS: Set<String> = setOf(
        "atlantic.bz",
        "nyaa.si"
    )

    // Tier 2a: Exact SLD / whole-label match (prevents playts.com, myts.com, removy.com)
    private val EXACT_SLD_TOKENS: Set<String> = setOf("yts")
    private val EXACT_LABEL_TOKENS: Set<String> = setOf("movy")

    // Tier 2b: Short distinctive tokens (len <= 6) matched on strict label/hyphen boundaries
    // (prevents cbflix.com, subflix.io, sflixy.com, cinebox.com, cinebook.com, fprimed.com, fmhy-blocker.org)
    private val SHORT_BOUNDARY_TOKENS: List<String> = listOf(
        "123mkv", "ibomma", "bappam", "flixhq", "vidsrc", "fmhy",
        "cineb", "cinezo", "bflix", "sflix", "fprime", "kisskh",
        "mlsbd", "1337x", "rarbg"
    )

    // Tier 3: Longer distinctive brand tokens matched at start-of-label/hyphen boundary
    // (allows rotating mirror suffixes like katmoviehd.to, aniwatchtv.to, fmovies24.to, hurawatchz.to
    //  while preventing ofmovies.com, staffmovies.com, baywatchseries.com)
    private val BRAND_BOUNDARY_TOKENS: List<String> = listOf(
        "movies4u", "vegamovies", "hdhub4u", "bollyflix", "filmyzilla", "filmywap",
        "katmovie", "moviesmod", "mkvcine", "pagalmovies", "mp4moviez", "skymovies",
        "worldfree4u", "9xmovies", "extramovies", "khatrimaza", "tamilrockers",
        "tamilyogi", "movierulz", "isaimini", "kuttymovies",
        "123movies", "fmovies", "braflix", "hdtoday", "soap2day",
        "hurawatch", "lookmovie", "moviesjoy", "myflixer",
        "solarmovie", "putlocker", "watchseries", "gomovies", "himovies", "netmirror",
        "shuttletv", "flystream",
        "hianime", "aniwatch", "gogoanime", "dramacool", "freemovies",
        "watchmovies", "hdmovies", "allmovieshub", "desiremovies", "cinevood",
        "downloadhub", "jalshamoviez", "prmovies", "uwatchfree", "yesmovies",
        "thepiratebay", "torrentgalaxy"
    )

    private val SHORT_TOKEN_REGEXES: List<Regex> = SHORT_BOUNDARY_TOKENS.map { tok ->
        Regex("(?:^|[.-])${Regex.escape(tok)}(?:hd|tv|z|x|\\d{1,3})?(?:[.-]|$)")
    }

    private val BRAND_TOKEN_REGEXES: List<Regex> = BRAND_BOUNDARY_TOKENS.map { tok ->
        Regex("(?:^|[.-])${Regex.escape(tok)}(?:hd|tv|pro|hub|z|x|\\d{0,3})?(?:[.-]|$)")
    }

    private val ANTI_PIRACY_LABEL_MARKERS: Set<String> = setOf("blocker", "blocklist", "anti", "filter")

    // Whole-label generic hints (ultra-ambiguous stems cine, stream, holly, drama, mkv, tolly removed)
    private val GENERIC_MOVIE_HOST_LABELS: Set<String> = setOf(
        "movie", "movies", "flix", "filmy", "tvshow", "webseries", "torrent", "hdhub", "bolly", "anime"
    )

    // High-specificity streaming/piracy path prefixes ONLY (excludes /download/, /series/, /stream/, /episode/)
    private val HIGH_SPECIFICITY_PIRACY_PATHS: List<String> = listOf(
        "/title/movie/", "/title/tv/", "/watch/movie/", "/watch/tv/",
        "/watch-movie/", "/watch-tv/", "/web-series/", "/webseries/"
    )

    private val LABEL_SPLIT_REGEX = Regex("[.-]+")

    /**
     * Host and URL-path only score. visibleTextSnippets is deliberately ignored.
     * A generic hostname label is only blocked when combined with a high-specificity prohibited path.
     */
    fun scorePiracyOrUnmoderatedMediaSite(
        host: String,
        fullUrl: String,
        @Suppress("UNUSED_PARAMETER") visibleTextSnippets: List<String>
    ): Int {
        val normalizedHost = DomainBlockMatcher.normalizeDomain(host) ?: return 0
        if (isSafeDomain(normalizedHost)) return 0
        val lowerHost = normalizedHost.lowercase(Locale.ROOT)
        val normPathRaw = WebUrlHelpers.normalizeUrlPath(fullUrl, lowercase = true)
        val pathWithTrailingSlash = if (normPathRaw.endsWith("/")) normPathRaw else "$normPathRaw/"

        var score = 0
        if (matchesStrongPiracyHost(lowerHost)) {
            score += 6
        } else if (matchesGenericMovieHint(lowerHost)) {
            score += 3
        }
        if (HIGH_SPECIFICITY_PIRACY_PATHS.any { pathWithTrailingSlash.contains(it) }) {
            score += 3
        }
        return score
    }

    private fun matchesStrongPiracyHost(lowerHost: String): Boolean {
        // Tier 1: exact domain / subdomain match
        var exactHit = false
        DomainBlockMatcher.forEachParentDomain(lowerHost) { parent ->
            if (parent in EXACT_PIRACY_DOMAINS) exactHit = true
        }
        if (exactHit) return true

        val dotLabels = lowerHost.split('.')
        val allLabels = lowerHost.split(LABEL_SPLIT_REGEX).filter { it.isNotEmpty() }

        // Guard anti-piracy / blocklist utility hosts (e.g. fmhy-blocker.org)
        val looksLikeAntiPiracyUtil = allLabels.any { it in ANTI_PIRACY_LABEL_MARKERS }

        // Tier 2a: exact SLD / exact label match (yts.*, movy.*)
        if (dotLabels.size >= 2) {
            val sld = dotLabels[dotLabels.size - 2]
            if (sld in EXACT_SLD_TOKENS) return true
        }
        if (dotLabels.any { it in EXACT_LABEL_TOKENS }) return true

        // Tier 2b: short boundary tokens (strictly reject anti-piracy utility names)
        if (!looksLikeAntiPiracyUtil && SHORT_TOKEN_REGEXES.any { it.containsMatchIn(lowerHost) }) {
            return true
        }

        // Tier 3: distinctive piracy brand tokens
        if (!looksLikeAntiPiracyUtil && BRAND_TOKEN_REGEXES.any { it.containsMatchIn(lowerHost) }) {
            return true
        }

        return false
    }

    private fun matchesGenericMovieHint(lowerHost: String): Boolean {
        val labels = lowerHost.split(LABEL_SPLIT_REGEX)
        return labels.any { it in GENERIC_MOVIE_HOST_LABELS }
    }

    private fun isSafeDomain(normalizedHost: String): Boolean {
        if (WebsiteCatalog.CLASSIFIER_SAFE_TLDS.any { normalizedHost.endsWith(it) }) return true
        var safe = false
        DomainBlockMatcher.forEachParentDomain(normalizedHost) { parent ->
            if (parent in WebsiteCatalog.CLASSIFIER_SAFE_DOMAINS) safe = true
        }
        return safe
    }
}
