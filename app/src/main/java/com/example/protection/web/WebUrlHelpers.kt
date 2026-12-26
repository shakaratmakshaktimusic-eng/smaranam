package com.example.protection.web

import java.io.ByteArrayOutputStream
import java.util.Locale

/**
 * Pure-Kotlin URL, host, percent-decoding, Unicode extraction, and Accessibility-adapter
 * helper utilities shared by [WebPolicyEngine], `DomainBlockMatcher`, `SafeSearchEngine`,
 * `ProhibitedOttAndPiracyPolicy`, `MatureMediaCatalog`, and `BrowserUrlExtractor`.
 *
 * Strictly zero `android.*` imports so every rule is fast-testable on the plain JVM.
 */
object WebUrlHelpers {

    const val DEFAULT_MAX_DECODE_PASSES = 5

    private const val GOOGLE_CCTLDS =
        "com|ad|ae|al|am|as|at|az|ba|be|bf|bg|bi|bj|bs|bt|by|ca|cat|cd|cf|cg|ch|ci|cl|cm|cn|co|" +
            "cv|cz|de|dj|dk|dm|dz|ee|es|fi|fm|fr|ga|ge|gg|gl|gm|gp|gr|gy|hn|hr|ht|hu|ie|im|iq|" +
            "is|it|je|jo|kg|ki|kz|la|li|lk|lt|lu|lv|md|me|mg|mk|ml|mn|ms|mu|mv|mw|ne|nl|no|nr|" +
            "nu|pl|pn|ps|pt|ro|rs|ru|rw|sc|se|sh|si|sk|sm|sn|so|sr|st|td|tg|tk|tl|tm|tn|to|tt|" +
            "vg|vu|ws|" +
            "co\\.ao|co\\.bw|co\\.ck|co\\.cr|co\\.id|co\\.il|co\\.in|co\\.jp|co\\.ke|co\\.kr|" +
            "co\\.ls|co\\.ma|co\\.mz|co\\.nz|co\\.th|co\\.tz|co\\.ug|co\\.uk|co\\.uz|co\\.ve|" +
            "co\\.vi|co\\.za|co\\.zm|co\\.zw|" +
            "com\\.af|com\\.ag|com\\.ai|com\\.ar|com\\.au|com\\.bd|com\\.bh|com\\.bn|com\\.bo|" +
            "com\\.br|com\\.bz|com\\.co|com\\.cu|com\\.cy|com\\.do|com\\.ec|com\\.eg|com\\.et|" +
            "com\\.fj|com\\.gh|com\\.gi|com\\.gt|com\\.hk|com\\.jm|com\\.kh|com\\.kw|com\\.lb|" +
            "com\\.ly|com\\.mm|com\\.mt|com\\.mx|com\\.my|com\\.na|com\\.nf|com\\.ng|com\\.ni|" +
            "com\\.np|com\\.om|com\\.pa|com\\.pe|com\\.pg|com\\.ph|com\\.pk|com\\.pl|com\\.pr|" +
            "com\\.py|com\\.qa|com\\.sa|com\\.sb|com\\.sg|com\\.sl|com\\.sv|com\\.tj|com\\.tr|" +
            "com\\.tw|com\\.ua|com\\.uy|com\\.vc|com\\.vn"

    private val GOOGLE_SEARCH_HOST_REGEX = Regex(
        "^(?:(?:images|video|videos|encrypted)\\.)?google\\.(?:$GOOGLE_CCTLDS)$"
    )

    private val GOOGLE_LENS_HOST_REGEX = Regex(
        "^lens\\.google\\.(?:$GOOGLE_CCTLDS)$"
    )

    private const val HOST_LABEL =
        "[\\p{L}\\p{M}\\p{N}](?:[\\p{L}\\p{M}\\p{N}-]{0,61}[\\p{L}\\p{M}\\p{N}])?"

    /**
     * Unicode/IDN-aware URL extraction regex supporting:
     *  - Indic/combining marks (`\p{M}`) in IDN hosts
     *  - Optional userinfo (`https://good.com@evil.com/path`) without truncating host
     *  - Bracketed IPv6 literals (`http://[::1]:8080/path`)
     *  - Optional trailing dot after host (`https://BÜCHER.DE./shop`)
     *  - `?query`, `#fragment`, and `\` path delimiters even when no `/` follows the host
     *  - Negative lookbehind preventing bare email (`user@example.com`) matches
     */
    val RAW_URL_REGEX = Regex(
        pattern = "(?:" +
            "https?://(?:[^\\s/?#\\\\]+@)?(?:\\[[0-9a-fA-F:]+\\]|$HOST_LABEL(?:\\.$HOST_LABEL)+\\.?)" +
            "|" +
            "(?<![\\p{L}\\p{M}\\p{N}.@_-])$HOST_LABEL(?:\\.$HOST_LABEL)+\\.?" +
            ")" +
            "(?::\\d{1,5})?" +
            "(?:[/?#\\\\][^\\s]*)?",
        option = RegexOption.IGNORE_CASE
    )

    private val IPV4_REGEX = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")

    /**
     * Common source/document/media extensions skipped ONLY when a token in UI text has no
     * explicit `http(s)://` scheme and no path/query delimiter.
     * Deliberately excludes real ccTLDs (`.io`, `.ai`, `.co`, `.me`, `.tv`, `.md`, `.sh`,
     * `.py`, `.so`, `.rs`, `.to`, `.fm`, `.cc`, `.in`, `.is`, `.id`, `.it`).
     */
    private val NON_DOMAIN_FILE_EXTENSIONS: Set<String> = setOf(
        "js", "ts", "jsx", "tsx", "mjs", "cjs", "kt", "kts", "java", "cpp", "hpp", "cxx",
        "css", "scss", "less", "html", "htm", "xml", "json", "yaml", "yml", "toml", "gradle",
        "txt", "log", "csv", "tsv", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico",
        "mp3", "mp4", "mkv", "avi", "wav", "flac", "ogg", "webm",
        "apk", "aab", "dex", "class", "jar", "war", "tar", "gz", "7z", "rar",
        "bak", "tmp", "env", "ini", "cfg", "conf", "lock", "map", "min"
    )

    private val IMAGE_FILE_EXTENSIONS: Set<String> = setOf(
        ".png", ".jpg", ".jpeg", ".webp", ".gif"
    )

    private val SUPPORT_HELP_PATHS: List<String> = listOf(
        "/websearch/answer",
        "/safesearch-help",
        "/safesearch-faq"
    )

    private val KNOWN_NON_WEB_SYSTEM_PACKAGES: Set<String> = setOf(
        "com.android.systemui",
        "android",
        "com.google.android.deskclock",
        "com.android.deskclock",
        "com.google.android.calculator",
        "com.android.calculator2",
        "com.sec.android.app.popupcalculator",
        "com.sec.android.app.clockpackage",
        "com.android.camera",
        "com.android.camera2",
        "com.google.android.GoogleCamera",
        "com.sec.android.app.camera"
    )

    private val WEB_CONTAINER_CLASS_MARKERS: List<String> = listOf(
        "customtab",
        "webview",
        "inappbrowser",
        "browseractivity",
        "linkpreview",
        "trustedwebactivity",
        "webkit"
    )

    private val GOOGLE_CHROME_QUERY_STOPWORDS: Set<String> = setOf(
        "search", "search google", "search or type url", "ask google", "type to search",
        "google", "google search", "ai mode", "lens", "voice search", "search by voice",
        "search with camera", "search with lens", "discover", "notifications", "more options",
        "clear", "clear query", "back", "navigate up", "all", "images", "videos", "news",
        "shopping", "short videos", "web", "maps", "books", "flights", "finance", "tools",
        "filters", "settings", "safesearch", "safesearch is off", "safesearch: on",
        "manage your google account", "say \"ok google\"", "say \"hey google\""
    )

    private val ABOUT_RESULTS_REGEX = Regex("^about [\\d.,]+ results$")

    private val BROWSER_CHROME_VIEW_ID_MARKERS: List<String> = listOf(
        "ntp_content",
        "new_tab_page",
        "incognito_ntp",
        "tab_switcher",
        "home_page",
        "history_page",
        "history_list",
        "bookmarks_page",
        "bookmarks_list",
        "downloads_page",
        "downloads_list",
        "recent_tabs"
    )

    private val BROWSER_CHROME_EXACT_TEXT_MARKERS: Set<String> = setOf(
        "new tab", "history", "bookmarks", "downloads"
    )

    private val YANDEX_CCTLDS: Set<String> = setOf(
        "yandex.com", "yandex.ru", "ya.ru", "yandex.by", "yandex.kz", "yandex.com.tr", "yandex.uz"
    )

    private val TRAILING_PROSE_PUNCTUATION: Set<Char> = setOf(
        '.', ',', ';', ':', '!', '?', '"', '\'', '>'
    )

    private val NON_SEARCH_GOOGLE_HINT = Regex(
        "^(?:accounts|myaccount|mail|docs|drive|play|maps|translate|support|calendar|scholar|" +
            "classroom|policies|apis|photos|keep|meet|chat|cloud|console\\.cloud|developers|" +
            "firebase|pay|store|news|books|contacts|voice|gemini)\\.google\\."
    )

    fun isValidGoogleSearchHost(normalizedHost: String): Boolean {
        val h = canonicalHostForLookup(normalizedHost)
        if (h.isEmpty() || NON_SEARCH_GOOGLE_HINT.containsMatchIn(h)) return false
        return GOOGLE_SEARCH_HOST_REGEX.matches(h)
    }

    fun isGoogleLensHost(normalizedHost: String): Boolean {
        val h = canonicalHostForLookup(normalizedHost)
        if (h.isEmpty()) return false
        return GOOGLE_LENS_HOST_REGEX.matches(h)
    }

    fun isAnyValidatedGoogleHost(normalizedHost: String): Boolean =
        isValidGoogleSearchHost(normalizedHost) || isGoogleLensHost(normalizedHost)

    fun isYandexSearchHost(normalizedHost: String): Boolean {
        val h = canonicalHostForLookup(normalizedHost)
        return h in YANDEX_CCTLDS
    }

    fun isSupportHelpPath(normalizedPath: String): Boolean {
        val p = normalizedPath.lowercase(Locale.ROOT).trimEnd('/').ifEmpty { "/" }
        return SUPPORT_HELP_PATHS.any { sp -> p == sp || p.startsWith("$sp/") }
    }

    fun isSupportOrHelpHost(normalizedHost: String): Boolean {
        val h = canonicalHostForLookup(normalizedHost)
        return h.startsWith("support.") || h.startsWith("help.")
    }

    fun isIpv4Literal(host: String): Boolean = IPV4_REGEX.matches(host)

    fun isLikelyNonDomainFileToken(
        rawHost: String,
        hasExplicitScheme: Boolean,
        hasPathOrQuery: Boolean
    ): Boolean {
        if (hasExplicitScheme || hasPathOrQuery) return false
        val cleaned = rawHost.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (cleaned.isEmpty()) return true
        if (isIpv4Literal(cleaned)) return true
        val tld = cleaned.substringAfterLast('.', "")
        if (tld.isEmpty() || tld.all { it.isDigit() }) return true
        return tld in NON_DOMAIN_FILE_EXTENSIONS
    }

    /**
     * Strips trailing prose punctuation and unmatched closing brackets while preserving
     * balanced parentheses (e.g. `https://en.wikipedia.org/wiki/Foo_(bar)`).
     */
    fun trimTrailingUrlPunctuation(candidate: String): String {
        var end = candidate.length
        while (end > 0) {
            val ch = candidate[end - 1]
            if (ch in TRAILING_PROSE_PUNCTUATION) {
                end--
                continue
            }
            if (ch == ')' || ch == ']' || ch == '}') {
                val opener = when (ch) {
                    ')' -> '('
                    ']' -> '['
                    else -> '{'
                }
                val slice = candidate.substring(0, end)
                val openCount = slice.count { it == opener }
                val closeCount = slice.count { it == ch }
                if (closeCount > openCount) {
                    end--
                    continue
                }
            }
            break
        }
        return candidate.substring(0, end)
    }

    /**
     * Returns the first valid raw URL candidate from [rawText] preserving original query
     * and fragment casing (for RAM-only SafeSearch and redirect inspection).
     * Prefers an explicit `http(s)://` URL if earlier text contains a schemeless token like `node.js`.
     */
    fun extractRawUrlWithQuery(rawText: String?): String? {
        if (rawText.isNullOrBlank()) return null
        val trimmed = rawText.trim()
        var firstFallback: String? = null
        for (match in RAW_URL_REGEX.findAll(trimmed)) {
            val cleaned = trimTrailingUrlPunctuation(match.value)
            if (cleaned.isEmpty()) continue
            val hasScheme = cleaned.startsWith("http://", ignoreCase = true) ||
                cleaned.startsWith("https://", ignoreCase = true)
            val sanitized = stripInvalidTrailingPort(cleaned, hasScheme)
            if (sanitized.isEmpty()) continue
            if (hasScheme) return sanitized
            val delimIdx = sanitized.indexOfAny(charArrayOf('/', '\\', '?', '#'))
            val hostPart = if (delimIdx >= 0) sanitized.substring(0, delimIdx) else sanitized
            val hostNoPort = hostPart.substringBefore(':')
            val hasPathOrQuery = delimIdx >= 0
            if (isLikelyNonDomainFileToken(hostNoPort, hasExplicitScheme = false, hasPathOrQuery = hasPathOrQuery)) {
                continue
            }
            if (firstFallback == null) {
                firstFallback = sanitized
            }
        }
        return firstFallback
    }

    private fun stripInvalidTrailingPort(url: String, hasScheme: Boolean): String {
        val afterSchemeIdx = if (hasScheme) url.indexOf("://") + 3 else 0
        val afterScheme = url.substring(afterSchemeIdx)
        val delimIdx = afterScheme.indexOfAny(charArrayOf('/', '\\', '?', '#'))
        val authority = if (delimIdx >= 0) afterScheme.substring(0, delimIdx) else afterScheme
        val rest = if (delimIdx >= 0) afterScheme.substring(delimIdx) else ""
        if (authority.startsWith("[")) {
            val closeIdx = authority.indexOf(']')
            if (closeIdx > 0 && closeIdx + 1 < authority.length && authority[closeIdx + 1] == ':') {
                val portStr = authority.substring(closeIdx + 2)
                val port = portStr.toIntOrNull()
                if (port == null || port !in 1..65535) {
                    return url.substring(0, afterSchemeIdx) + authority.substring(0, closeIdx + 1) + rest
                }
            }
            return url
        }
        val atIdx = authority.lastIndexOf('@')
        val userPrefix = if (atIdx >= 0) authority.substring(0, atIdx + 1) else ""
        val hostAndPort = if (atIdx >= 0) authority.substring(atIdx + 1) else authority
        val colonIdx = hostAndPort.indexOf(':')
        if (colonIdx > 0 && colonIdx == hostAndPort.lastIndexOf(':')) {
            val portStr = hostAndPort.substring(colonIdx + 1)
            if (portStr.all { it.isDigit() }) {
                val port = portStr.toIntOrNull()
                if (port == null || port !in 1..65535) {
                    return url.substring(0, afterSchemeIdx) + userPrefix + hostAndPort.substring(0, colonIdx) + rest
                }
            }
        }
        return url
    }

    /**
     * Bounded UTF-8 percent decoder (up to [maxPasses] passes with early exit when unchanged).
     * Strictly preserves literal `+` and leaves invalid `%ZZ` or truncated `%2` sequences intact.
     */
    fun decodePercentBounded(input: String, maxPasses: Int = DEFAULT_MAX_DECODE_PASSES): String {
        if (input.isEmpty() || !input.contains('%') || maxPasses <= 0) return input
        var current = input
        repeat(maxPasses) {
            val next = decodePercentOnce(current)
            if (next == current) return current
            current = next
        }
        return current
    }

    private fun decodePercentOnce(input: String): String {
        val len = input.length
        if (!input.contains('%')) return input
        val sb = StringBuilder(len)
        val byteBuf = ByteArrayOutputStream(8)
        var i = 0
        var changed = false
        while (i < len) {
            val ch = input[i]
            if (ch == '%' && i + 2 < len) {
                val hi = hexDigitValue(input[i + 1])
                val lo = hexDigitValue(input[i + 2])
                if (hi >= 0 && lo >= 0) {
                    byteBuf.reset()
                    while (i + 2 < len && input[i] == '%') {
                        val h = hexDigitValue(input[i + 1])
                        val l = hexDigitValue(input[i + 2])
                        if (h >= 0 && l >= 0) {
                            byteBuf.write((h shl 4) or l)
                            i += 3
                            changed = true
                        } else {
                            break
                        }
                    }
                    sb.append(String(byteBuf.toByteArray(), Charsets.UTF_8))
                    continue
                }
            }
            sb.append(ch)
            i++
        }
        return if (changed) sb.toString() else input
    }

    private fun hexDigitValue(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }

    /**
     * Extracts raw path substring before `?` and `#`, stripping scheme and authority when present.
     * Supports `https://host/path`, `//host/path`, schemeless `host/path`, `host?q=1`, and `/path`.
     */
    fun extractRawPathPart(rawUrlOrPath: String): String {
        val trimmed = rawUrlOrPath.trim()
        if (trimmed.isEmpty()) return "/"
        val withoutScheme = when {
            trimmed.contains("://") -> trimmed.substringAfter("://")
            trimmed.startsWith("//") -> trimmed.removePrefix("//")
            trimmed.startsWith("/") -> return trimmed.substringBefore('?').substringBefore('#').ifEmpty { "/" }
            else -> trimmed
        }
        val delimIdx = withoutScheme.indexOfAny(charArrayOf('/', '\\', '?', '#'))
        if (delimIdx == -1) return "/"
        val ch = withoutScheme[delimIdx]
        if (ch == '?' || ch == '#') return "/"
        return withoutScheme.substring(delimIdx).substringBefore('?').substringBefore('#').ifEmpty { "/" }
    }

    fun extractRawQueryPart(rawUrl: String): String {
        val withoutFrag = rawUrl.substringBefore('#')
        val qIdx = withoutFrag.indexOf('?')
        return if (qIdx >= 0) withoutFrag.substring(qIdx + 1) else ""
    }

    fun extractRawFragmentPart(rawUrl: String): String {
        val fIdx = rawUrl.indexOf('#')
        return if (fIdx >= 0) rawUrl.substring(fIdx + 1) else ""
    }

    /**
     * Canonicalizes a URL or path:
     *  - strips scheme+host, `?query`, and `#fragment`
     *  - runs bounded percent-decoding (default 5 passes)
     *  - converts `\` to `/`, collapses `//`, resolves `.` and `..` segments
     *  - lowercases using [Locale.ROOT]
     */
    fun normalizeUrlPath(
        rawUrlOrPath: String,
        maxDecodePasses: Int = DEFAULT_MAX_DECODE_PASSES,
        lowercase: Boolean = true
    ): String {
        val rawPath = extractRawPathPart(rawUrlOrPath)
        val decoded = decodePercentBounded(rawPath, maxDecodePasses)
        val slashed = decoded.replace('\\', '/')
        val segments = ArrayList<String>(8)
        for (seg in slashed.split('/')) {
            when {
                seg.isEmpty() || seg == "." -> continue
                seg == ".." -> if (segments.isNotEmpty()) segments.removeAt(segments.lastIndex)
                else -> segments.add(seg)
            }
        }
        val normalized = if (segments.isEmpty()) "/" else "/" + segments.joinToString("/")
        return if (lowercase) normalized.lowercase(Locale.ROOT) else normalized
    }

    /**
     * Parses a query or fragment parameter string into a multi-map preserving duplicate keys
     * and insertion order.
     */
    fun parseQueryMultiMap(
        rawQuery: String,
        lowercaseKeys: Boolean = true,
        maxDecodePasses: Int = 1,
        plusAsSpace: Boolean = true
    ): LinkedHashMap<String, MutableList<String>> {
        val map = LinkedHashMap<String, MutableList<String>>()
        if (rawQuery.isBlank()) return map
        for (pair in rawQuery.split('&')) {
            if (pair.isBlank()) continue
            val eq = pair.indexOf('=')
            val rawKey = if (eq >= 0) pair.substring(0, eq) else pair
            val rawVal = if (eq >= 0) pair.substring(eq + 1) else ""
            val keyPrepared = if (plusAsSpace) rawKey.replace('+', ' ') else rawKey
            val valPrepared = if (plusAsSpace) rawVal.replace('+', ' ') else rawVal
            val decodedKey = decodePercentBounded(keyPrepared, maxDecodePasses)
                .let { if (lowercaseKeys) it.lowercase(Locale.ROOT) else it }
            val decodedVal = decodePercentBounded(valPrepared, maxDecodePasses)
            if (decodedKey.isNotBlank()) {
                map.getOrPut(decodedKey) { ArrayList(1) }.add(decodedVal)
            }
        }
        return map
    }

    /**
     * Pure-Kotlin helper identifying web/Custom-Tab/WebView Activity class names.
     */
    fun looksLikeWebContainerClass(windowClassName: String?): Boolean {
        if (windowClassName.isNullOrBlank()) return false
        val lower = windowClassName.lowercase(Locale.ROOT)
        return WEB_CONTAINER_CLASS_MARKERS.any { lower.contains(it) }
    }

    /**
     * Fast O(1) early-skip predicate for non-browser, non-WebView windows so Accessibility
     * events on OS utilities, launchers, or ordinary apps avoid wasted IPC traversals.
     */
    fun shouldSkipWindowInspection(
        packageName: String,
        windowClassName: String?,
        knownBrowserPackages: Set<String> = emptySet(),
        dynamicBrowserPackages: Set<String> = emptySet(),
        googleAppPackage: String = "com.google.android.googlequicksearchbox",
        exemptPackages: Set<String> = emptySet(),
        isWebViewLikelyActive: Boolean = false
    ): Boolean {
        if (packageName.isBlank()) return true
        if (packageName in knownBrowserPackages ||
            packageName in dynamicBrowserPackages ||
            packageName == googleAppPackage ||
            looksLikeWebContainerClass(windowClassName) ||
            isWebViewLikelyActive
        ) {
            return false
        }
        if (packageName in exemptPackages || packageName in KNOWN_NON_WEB_SYSTEM_PACKAGES) {
            return true
        }
        return false
    }

    /**
     * Sanitizes a candidate search query extracted from native Google App search-plate nodes.
     */
    fun sanitizeGoogleAppQueryCandidate(rawText: String?): String? {
        if (rawText.isNullOrBlank()) return null
        val trimmed = rawText.trim()
        if (trimmed.length !in 2..140) return null
        if (trimmed.contains('\n') || trimmed.contains('\r')) return null
        val lower = trimmed.lowercase(Locale.ROOT)
        if (lower in GOOGLE_CHROME_QUERY_STOPWORDS) return null
        if (lower.startsWith("ask anything")) return null
        if (ABOUT_RESULTS_REGEX.matches(lower)) return null
        return trimmed
    }

    /**
     * Pure-Kotlin browser chrome page detector (New Tab, History, Bookmarks, Downloads).
     * Never fires text-based markers inside WebView subtrees or deep page DOM nodes so
     * a webpage containing the word "Downloads" or "History" cannot clear cached browser state.
     */
    fun isBrowserChromePageMarker(
        viewId: String?,
        text: String?,
        desc: String?,
        inWebView: Boolean,
        depth: Int
    ): Boolean {
        val lowerId = viewId?.lowercase(Locale.ROOT).orEmpty()
        if (lowerId.isNotEmpty() && BROWSER_CHROME_VIEW_ID_MARKERS.any { lowerId.contains(it) }) {
            return true
        }
        if (inWebView || depth > 6) return false
        val lowerText = text?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val lowerDesc = desc?.trim()?.lowercase(Locale.ROOT).orEmpty()
        return lowerText in BROWSER_CHROME_EXACT_TEXT_MARKERS || lowerDesc == "new tab"
    }

    /**
     * Shared structural image-search & direct-image URL classifier used by both
     * `SafeSearchEngine` and `BrowserUrlExtractor.isGoogleImagesOrMediaPreview`.
     * Uses validated host checks, normalized path boundaries, and decoded query/fragment params.
     */
    fun isImageSearchUrl(
        rawUrl: String?,
        includeDirectImageExtensions: Boolean = false
    ): Boolean {
        if (rawUrl.isNullOrBlank()) return false
        val trimmed = rawUrl.trim()
        val withScheme = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
            trimmed
        } else if (trimmed.startsWith("//")) {
            "https:$trimmed"
        } else {
            "https://$trimmed"
        }
        val afterScheme = withScheme.substringAfter("://")
        val delimIdx = afterScheme.indexOfAny(charArrayOf('/', '\\', '?', '#'))
        val rawAuthority = if (delimIdx >= 0) afterScheme.substring(0, delimIdx) else afterScheme
        val hostNoUser = rawAuthority.substringAfterLast('@')
        val hostNoPort = if (hostNoUser.startsWith("[")) "" else hostNoUser.substringBefore(':')
        val host = canonicalHostForLookup(hostNoPort)
        if (host.isEmpty()) return false

        val normPath = normalizeUrlPath(withScheme)
        if (includeDirectImageExtensions && IMAGE_FILE_EXTENSIONS.any { normPath.endsWith(it) }) {
            return true
        }

        val queryParams = parseQueryMultiMap(
            rawQuery = extractRawQueryPart(withScheme),
            lowercaseKeys = true,
            maxDecodePasses = DEFAULT_MAX_DECODE_PASSES
        )
        val fragParams = parseQueryMultiMap(
            rawQuery = extractRawFragmentPart(withScheme),
            lowercaseKeys = true,
            maxDecodePasses = DEFAULT_MAX_DECODE_PASSES
        )

        fun hasParam(key: String, vararg values: String): Boolean {
            val qVals = queryParams[key]
            val fVals = fragParams[key]
            return (qVals != null && qVals.any { v -> v.lowercase(Locale.ROOT) in values }) ||
                (fVals != null && fVals.any { v -> v.lowercase(Locale.ROOT) in values })
        }

        if (isGoogleLensHost(host)) return true

        if (isValidGoogleSearchHost(host)) {
            if (host.startsWith("images.google.")) return true
            if (pathMatchesSegment(normPath, "/imghp") || pathMatchesSegment(normPath, "/imgres")) return true
            if (hasParam("tbm", "isch") || hasParam("udm", "2", "48")) return true
        }
        if (host == "bing.com") {
            if (pathMatchesSegment(normPath, "/images") ||
                pathMatchesSegment(normPath, "/images/search") ||
                pathMatchesSegment(normPath, "/visualsearch")
            ) return true
            if (hasParam("view", "detailv2")) return true
        }
        if (host == "duckduckgo.com" || host == "html.duckduckgo.com" || host == "lite.duckduckgo.com") {
            if (hasParam("iax", "images") || hasParam("ia", "images") || hasParam("iar", "images")) return true
        }
        if (host == "images.search.yahoo.com" ||
            (host.startsWith("images.") && host.endsWith(".search.yahoo.com"))
        ) {
            return true
        }
        if (host == "search.yahoo.com" || host.endsWith(".search.yahoo.com")) {
            if (pathMatchesSegment(normPath, "/search/images")) return true
        }
        if (host == "search.brave.com" || host == "ecosia.org") {
            if (pathMatchesSegment(normPath, "/images")) return true
        }
        if (host == "startpage.com") {
            if (hasParam("cat", "pics", "images")) return true
        }
        if (host == "qwant.com" || host.endsWith(".qwant.com")) {
            if (hasParam("t", "images")) return true
        }
        if (isYandexSearchHost(host)) {
            if (pathMatchesSegment(normPath, "/images") || pathMatchesSegment(normPath, "/images/search")) return true
        }
        return false
    }

    fun pathMatchesSegment(normalizedPath: String, prefix: String): Boolean {
        val p = normalizedPath.trimEnd('/').ifEmpty { "/" }
        val target = prefix.lowercase(Locale.ROOT).trimEnd('/').ifEmpty { "/" }
        return p == target || p.startsWith("$target/")
    }

    private fun canonicalHostForLookup(rawHost: String): String {
        var h = rawHost.trim().lowercase(Locale.ROOT).trimEnd('.')
        var changed: Boolean
        do {
            changed = false
            for (prefix in COMMON_PREFIXES) {
                if (h.startsWith(prefix) && h.count { it == '.' } >= 2) {
                    h = h.removePrefix(prefix)
                    changed = true
                }
            }
        } while (changed)
        return h
    }

    private val COMMON_PREFIXES = listOf("www.", "m.", "mobile.")
}
