package com.example.blocker

import android.view.accessibility.AccessibilityNodeInfo
import com.example.domain.DomainBlockMatcher
import com.example.protection.web.WebUrlHelpers
import java.util.Locale

/**
 * Zero-VPN browser, Chrome Custom Tab, and embedded in-app WebView extractor.
 *
 * Capabilities:
 *  - Recognizes 20+ Android browsers and Chrome Custom Tab / WebView activities.
 *  - Extracts both normalized hostname and normalized host+path URL (for Website Allowlist path rules).
 *  - Detects embedded android.webkit.WebView surfaces so Full Internet Browsing Block
 *    catches links clicked inside other apps without requiring a VPN.
 * */
object BrowserUrlExtractor {

    data class WebInspectionResult(
        val extractedHost: String? = null,
        val extractedFullUrl: String? = null,
        val rawUrlWithQuery: String? = null, // Kept strictly in RAM only (never persisted or logged)
        val isKnownBrowser: Boolean = false,
        val isCustomTabOrWebView: Boolean = false,
        val isIncognitoOrPrivateMode: Boolean = false,
        val isBrowserHomeOrHistoryScreen: Boolean = false,
        val isUrlBarFocused: Boolean = false,
        val googleAppSearchQuery: String? = null
    )

    data class VisibleCardCandidate(
        val bounds: android.graphics.Rect,
        val snippets: List<String>
    )

    private val BROWSER_URL_BAR_IDS: Map<String, List<String>> = mapOf(
        "com.android.chrome" to listOf("com.android.chrome:id/url_bar"),
        "com.chrome.beta" to listOf("com.chrome.beta:id/url_bar"),
        "com.chrome.dev" to listOf("com.chrome.dev:id/url_bar"),
        "com.chrome.canary" to listOf("com.chrome.canary:id/url_bar"),
        "com.brave.browser" to listOf("com.brave.browser:id/url_bar"),
        "com.microsoft.emmx" to listOf("com.microsoft.emmx:id/url_bar"),
        "com.sec.android.app.sbrowser" to listOf("com.sec.android.app.sbrowser:id/location_bar_edit_text"),
        "org.mozilla.firefox" to listOf(
            "org.mozilla.firefox:id/mozac_browser_toolbar_url_view",
            "org.mozilla.firefox:id/url_bar_title"
        ),
        "org.mozilla.firefox_beta" to listOf("org.mozilla.firefox_beta:id/mozac_browser_toolbar_url_view"),
        "org.mozilla.fenix" to listOf("org.mozilla.fenix:id/mozac_browser_toolbar_url_view"),
        "org.mozilla.focus" to listOf("org.mozilla.focus:id/display_url"),
        "com.opera.browser" to listOf("com.opera.browser:id/url_field"),
        "com.opera.mini.native" to listOf("com.opera.mini.native:id/url_field"),
        "com.opera.gx" to listOf("com.opera.gx:id/url_field"),
        "com.duckduckgo.mobile.android" to listOf("com.duckduckgo.mobile.android:id/omnibarTextInput"),
        "com.vivaldi.browser" to listOf("com.vivaldi.browser:id/url_bar"),
        "com.kiwibrowser.browser" to listOf("com.kiwibrowser.browser:id/url_bar"),
        "com.ecosia.android" to listOf("com.ecosia.android:id/url_bar"),
        "com.yandex.browser" to listOf("com.yandex.browser:id/bro_omnibar_address_title_text"),
        "com.UCMobile.intl" to listOf("com.UCMobile.intl:id/url_text"),
        "com.mi.globalbrowser" to listOf("com.mi.globalbrowser:id/url_tv", "com.mi.globalbrowser:id/search_hint"),
        "com.android.browser" to listOf("com.android.browser:id/url"),
        "mark.via.gp" to listOf("mark.via.gp:id/url_bar"),
        "org.torproject.torbrowser" to listOf("org.torproject.torbrowser:id/mozac_browser_toolbar_url_view"),
        "com.vivo.browser" to listOf("com.vivo.browser:id/url_bar", "com.vivo.browser:id/url_text", "com.vivo.browser:id/search_input"),
        "com.heytap.browser" to listOf("com.heytap.browser:id/url_bar", "com.heytap.browser:id/url_input"),
        "com.coloros.browser" to listOf("com.coloros.browser:id/url_bar", "com.coloros.browser:id/url_input"),
        "org.cromite.cromite" to listOf("org.cromite.cromite:id/url_bar"),
        "com.alohamobile.browser" to listOf("com.alohamobile.browser:id/url_bar", "com.alohamobile.browser:id/address_bar"),
        "com.mycompany.app.soulbrowser" to listOf("com.mycompany.app.soulbrowser:id/url_bar", "com.mycompany.app.soulbrowser:id/address"),
        "com.transsion.phoenix" to listOf("com.transsion.phoenix:id/url_bar", "com.transsion.phoenix:id/search_box")
    )

    val KNOWN_BROWSER_PACKAGES: Set<String> = BROWSER_URL_BAR_IDS.keys

    private val GENERIC_URL_VIEW_ID_SUFFIXES = listOf(
        "url_bar", "url_field", "location_bar", "address_bar", "omnibar",
        "url_view", "display_url", "toolbar_url", "webview_url", "title_url"
    )

    const val GOOGLE_APP_PACKAGE = "com.google.android.googlequicksearchbox"

    private val GOOGLE_APP_SEARCH_BOX_IDS = listOf(
        "com.google.android.googlequicksearchbox:id/googleapp_search_box",
        "com.google.android.googlequicksearchbox:id/googleapp_search_edit_text",
        "com.google.android.googlequicksearchbox:id/googleapp_search_box_text",
        "com.google.android.googlequicksearchbox:id/search_src_text",
        "com.google.android.googlequicksearchbox:id/omnibox_text_field",
        "com.google.android.googlequicksearchbox:id/search_box",
        "com.google.android.googlequicksearchbox:id/search_plate",
        "com.google.android.googlequicksearchbox:id/query_header",
        "com.google.android.googlequicksearchbox:id/search_bar_text"
    )

    fun isBrowserPackage(
        packageName: String,
        dynamicBrowserPackages: Set<String> = emptySet()
    ): Boolean = packageName in KNOWN_BROWSER_PACKAGES || packageName in dynamicBrowserPackages

    fun isGoogleAppPackage(packageName: String): Boolean = packageName == GOOGLE_APP_PACKAGE

    fun looksLikeWebContainerClass(windowClassName: String?): Boolean =
        WebUrlHelpers.looksLikeWebContainerClass(windowClassName)

    fun shouldSkipWindowInspection(
        packageName: String,
        windowClassName: String?,
        dynamicBrowserPackages: Set<String> = emptySet(),
        exemptPackages: Set<String> = emptySet(),
        isWebViewLikelyActive: Boolean = false
    ): Boolean = WebUrlHelpers.shouldSkipWindowInspection(
        packageName = packageName,
        windowClassName = windowClassName,
        knownBrowserPackages = KNOWN_BROWSER_PACKAGES,
        dynamicBrowserPackages = dynamicBrowserPackages,
        googleAppPackage = GOOGLE_APP_PACKAGE,
        exemptPackages = exemptPackages,
        isWebViewLikelyActive = isWebViewLikelyActive
    )

    fun inspectWindow(
        root: AccessibilityNodeInfo?,
        packageName: String,
        windowClassName: String?,
        dynamicBrowserPackages: Set<String> = emptySet(),
        maxNodes: Int = 140,
        maxDepth: Int = 12,
        maxChildren: Int = 18
    ): WebInspectionResult {
        val isKnownBrowser = isBrowserPackage(packageName, dynamicBrowserPackages)
        val classLooksLikeWebContainer = looksLikeWebContainerClass(windowClassName)

        if (root == null) {
            return WebInspectionResult(
                isKnownBrowser = isKnownBrowser,
                isCustomTabOrWebView = classLooksLikeWebContainer
            )
        }

        var anyUrlBarFocused = false

        // 1. Fast path: known browser URL bar IDs
        val knownIds = BROWSER_URL_BAR_IDS[packageName]
        if (knownIds != null) {
            for (viewId in knownIds) {
                val nodes = runCatching { root.findAccessibilityNodeInfosByViewId(viewId) }.getOrNull()
                if (!nodes.isNullOrEmpty()) {
                    var matchedResult: WebInspectionResult? = null
                    for (node in nodes) {
                        if (node == null) continue
                        if (matchedResult == null) {
                            if (node.isFocused) {
                                anyUrlBarFocused = true
                            }
                            val rawCandidate = node.text?.toString() ?: node.contentDescription?.toString()
                            val extracted = DomainBlockMatcher.extractUrlFromUiText(rawCandidate)
                            if (extracted != null) {
                                matchedResult = WebInspectionResult(
                                    extractedHost = extracted.host,
                                    extractedFullUrl = extracted.fullNormalizedUrl,
                                    rawUrlWithQuery = extractRawUrlWithQuery(rawCandidate),
                                    isKnownBrowser = true,
                                    isCustomTabOrWebView = classLooksLikeWebContainer,
                                    isIncognitoOrPrivateMode = false,
                                    isUrlBarFocused = node.isFocused
                                )
                            }
                        }
                        if (node !== root) safeRecycle(node)
                    }
                    if (matchedResult != null) return matchedResult
                }
            }
        }

        // 2. Bounded scan for Chrome Custom Tabs, generic browsers, & embedded WebViews
        var hasWebViewNode = classLooksLikeWebContainer
        var foundUrl: DomainBlockMatcher.ExtractedUrl? = null
        var foundRawUrl: String? = null
        var foundUrlFromBar = false
        var hasBrowserChromePageMarker = false

        val isBrowserOrWebSuspected = isKnownBrowser || classLooksLikeWebContainer
        val effectiveMaxNodes = if (isBrowserOrWebSuspected) maxNodes else maxNodes.coerceAtMost(48)
        val effectiveMaxDepth = if (isBrowserOrWebSuspected) maxDepth else maxDepth.coerceAtMost(8)
        val effectiveMaxChildren = if (isBrowserOrWebSuspected) maxChildren else maxChildren.coerceAtMost(10)
        val editTextMaxDepth = if (isBrowserOrWebSuspected) 10 else 5

        val queue = ArrayDeque<Triple<AccessibilityNodeInfo, Int, Boolean>>()
        queue.add(Triple(root, 0, classLooksLikeWebContainer))
        var visited = 0

        try {
            while (queue.isNotEmpty() && visited < effectiveMaxNodes) {
                val (node, depth, parentInWebView) = queue.removeFirst()
                visited++
                try {
                    val cls = node.className?.toString().orEmpty()
                    val viewId = node.viewIdResourceName?.lowercase(Locale.ROOT).orEmpty()
                    val isWebViewNode = cls.contains("WebView", ignoreCase = true) ||
                        viewId.contains("webview") ||
                        viewId.contains("compositor_view_holder")
                    val inWebView = parentInWebView || isWebViewNode
                    if (isWebViewNode) {
                        hasWebViewNode = true
                    }

                    val txt = node.text?.toString()
                    val desc = node.contentDescription?.toString()

                    if (isKnownBrowser && !hasBrowserChromePageMarker &&
                        WebUrlHelpers.isBrowserChromePageMarker(
                            viewId = viewId,
                            text = txt,
                            desc = desc,
                            inWebView = inWebView,
                            depth = depth
                        )
                    ) {
                        hasBrowserChromePageMarker = true
                    }

                    val isUrlBarCandidate = GENERIC_URL_VIEW_ID_SUFFIXES.any { viewId.contains(it) } ||
                        (isKnownBrowser && cls.contains("EditText", ignoreCase = true) && depth <= editTextMaxDepth)
                    if (isUrlBarCandidate && node.isFocused) {
                        anyUrlBarFocused = true
                    }

                    if (!foundUrlFromBar && (isUrlBarCandidate || foundUrl == null)) {
                        if (isUrlBarCandidate || hasWebViewNode || isKnownBrowser) {
                            val extracted = DomainBlockMatcher.extractUrlFromUiText(txt)
                                ?: DomainBlockMatcher.extractUrlFromUiText(desc)
                            if (extracted != null) {
                                foundUrl = extracted
                                foundRawUrl = extractRawUrlWithQuery(txt) ?: extractRawUrlWithQuery(desc)
                                if (isUrlBarCandidate) {
                                    foundUrlFromBar = true
                                    if (node.isFocused) {
                                        anyUrlBarFocused = true
                                    }
                                }
                            }
                        }
                    }

                    // Only break early on a confirmed URL bar candidate so webpage text cannot shadow the real bar.
                    if (foundUrlFromBar && (hasWebViewNode || isKnownBrowser)) {
                        break
                    }

                    if (depth < effectiveMaxDepth && visited + queue.size < effectiveMaxNodes) {
                        val remaining = (effectiveMaxNodes - visited - queue.size).coerceAtLeast(0)
                        val childCount = node.childCount.coerceAtMost(effectiveMaxChildren).coerceAtMost(remaining)
                        for (i in 0 until childCount) {
                            node.getChild(i)?.let { queue.add(Triple(it, depth + 1, inWebView)) }
                        }
                    }
                } finally {
                    if (node !== root) safeRecycle(node)
                }
            }
        } finally {
            while (queue.isNotEmpty()) {
                val (leftover, _, _) = queue.removeFirst()
                if (leftover !== root) safeRecycle(leftover)
            }
        }

        val isBrowserHomeOrHistory = isKnownBrowser &&
            foundUrl == null &&
            hasBrowserChromePageMarker

        val googleQuery = if (isGoogleAppPackage(packageName)) {
            extractGoogleAppSearchQuery(root, allowFocused = false)
        } else {
            null
        }

        return WebInspectionResult(
            extractedHost = foundUrl?.host,
            extractedFullUrl = foundUrl?.fullNormalizedUrl,
            rawUrlWithQuery = foundRawUrl,
            isKnownBrowser = isKnownBrowser,
            isCustomTabOrWebView = hasWebViewNode,
            isIncognitoOrPrivateMode = false,
            isBrowserHomeOrHistoryScreen = isBrowserHomeOrHistory,
            isUrlBarFocused = anyUrlBarFocused,
            googleAppSearchQuery = googleQuery
        )
    }

    /**
     * Extracts the active search query inside the native Google App (Search / Google Images / Lens)
     * when no standard browser URL bar is present. Inspects matched search-plate containers up to
     * 2 child levels deep because container layouts often keep text in child TextView/EditText nodes.
     */
    fun extractGoogleAppSearchQuery(
        root: AccessibilityNodeInfo?,
        allowFocused: Boolean = false
    ): String? {
        if (root == null) return null
        for (viewId in GOOGLE_APP_SEARCH_BOX_IDS) {
            val nodes = runCatching { root.findAccessibilityNodeInfosByViewId(viewId) }.getOrNull()
            if (nodes.isNullOrEmpty()) continue
            var found: String? = null
            for (n in nodes) {
                if (n == null) continue
                try {
                    if (found == null) {
                        found = findSanitizedQueryInSubtree(n, root, maxDepth = 2, allowFocused = allowFocused)
                    }
                } finally {
                    if (n !== root) safeRecycle(n)
                }
            }
            if (found != null) return found
        }
        return null
    }

    private fun findSanitizedQueryInSubtree(
        startNode: AccessibilityNodeInfo,
        root: AccessibilityNodeInfo,
        maxDepth: Int,
        allowFocused: Boolean
    ): String? {
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(startNode to 0)
        var scanned = 0
        try {
            while (queue.isNotEmpty() && scanned < 12) {
                val (curr, depth) = queue.removeFirst()
                scanned++
                try {
                    if (!allowFocused && curr.isFocused) {
                        // Skip focused input to avoid mid-keystroke truncation, still inspect unfocused siblings.
                    } else {
                        val candidate = WebUrlHelpers.sanitizeGoogleAppQueryCandidate(curr.text?.toString())
                            ?: WebUrlHelpers.sanitizeGoogleAppQueryCandidate(curr.contentDescription?.toString())
                        if (candidate != null) return candidate
                    }
                    if (depth < maxDepth && scanned + queue.size < 12) {
                        val count = curr.childCount.coerceAtMost(6)
                        for (i in 0 until count) {
                            curr.getChild(i)?.let { queue.add(it to depth + 1) }
                        }
                    }
                } finally {
                    if (curr !== startNode && curr !== root) safeRecycle(curr)
                }
            }
        } finally {
            while (queue.isNotEmpty()) {
                val (leftover, _) = queue.removeFirst()
                if (leftover !== startNode && leftover !== root) safeRecycle(leftover)
            }
        }
        return null
    }

    /**
     * Extracts raw URL preserving query parameters in memory (e.g. `safe=active`, `tbm=isch`, `v=...`).
     */
    fun extractRawUrlWithQuery(rawText: String?): String? =
        WebUrlHelpers.extractRawUrlWithQuery(rawText)

    private val SHORT_IMPORTANT_TOKENS = setOf("r", "a", "x", "18", "18+", "nc-17", "tv-ma")

    private val WHITESPACE_COLLAPSE_REGEX = Regex("\\s+")

    data class CombinedContentEvidence(
        val pageSnippets: List<String>,
        val visibleCardSnippets: List<String>,
        val mergedEvidence: List<String>,
        val visibleCardCount: Int
    )

    /**
     * Pure-Kotlin evidence combiner & case-insensitive deduplicator.
     * Preserves page-text priority first, appends distinct visible-card/thumbnail labels,
     * and enforces a strict upper bound so downstream classifiers remain <2 ms.
     */
    fun mergeAndDeduplicateEvidence(
        pageSnippets: List<String>,
        cardSnippets: List<String>,
        maxTotal: Int = 64
    ): List<String> {
        if (maxTotal <= 0) return emptyList()
        val seen = HashSet<String>(maxTotal * 2)
        val out = ArrayList<String>(maxTotal.coerceAtMost(pageSnippets.size + cardSnippets.size))

        fun addCandidate(raw: String) {
            if (out.size >= maxTotal) return
            val cleaned = raw.trim().take(240)
            if (cleaned.isEmpty()) return
            val lower = cleaned.lowercase()
            if (cleaned.length < 2 && lower !in SHORT_IMPORTANT_TOKENS) return
            val dedupKey = WHITESPACE_COLLAPSE_REGEX.replace(lower, " ")
            if (seen.add(dedupKey)) {
                out.add(cleaned)
            }
        }

        for (s in pageSnippets) {
            addCandidate(s)
            if (out.size >= maxTotal) return out
        }
        for (s in cardSnippets) {
            addCandidate(s)
            if (out.size >= maxTotal) return out
        }
        return out
    }

    /**
     * Single-pass, strictly bounded Universal Content Detection collector.
     *
     * Combines page text/descriptions with visible visual cards, thumbnails, and recommendation
     * labels in ONE bounded BFS traversal (avoiding redundant subtree rescans) using the
     * **actual Android display dimensions** (never inferred from AccessibilityNodeInfo root bounds).
     */
    fun collectCombinedContentEvidence(
        root: AccessibilityNodeInfo?,
        displayWidth: Int,
        displayHeight: Int,
        maxPageSnippets: Int = 44,
        maxCards: Int = 18,
        maxTotalEvidence: Int = 64
    ): CombinedContentEvidence {
        if (root == null) {
            return CombinedContentEvidence(emptyList(), emptyList(), emptyList(), 0)
        }
        val hasValidDisplay = displayWidth > 0 && displayHeight > 0
        val pageSnippets = ArrayList<String>(maxPageSnippets)
        val cardSnippets = ArrayList<String>(maxCards * 3)
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)
        var visited = 0
        var cardCount = 0

        val rect = android.graphics.Rect()
        val minW = if (hasValidDisplay) (displayWidth * 0.18f).toInt() else Int.MAX_VALUE
        val minH = if (hasValidDisplay) (displayHeight * 0.05f).toInt() else Int.MAX_VALUE
        val maxH = if (hasValidDisplay) (displayHeight * 0.65f).toInt() else 0
        val minTopVis = if (hasValidDisplay) (displayHeight * 0.04f).toInt() else 0
        val maxBottomVis = if (hasValidDisplay) (displayHeight * 0.96f).toInt() else 0

        while (queue.isNotEmpty() && visited < 240 &&
            (pageSnippets.size < maxPageSnippets || cardCount < maxCards)
        ) {
            val (node, depth) = queue.removeFirst()
            visited++

            val cls = node.className?.toString().orEmpty()
            val isImageOrThumbnail = cls.contains("Image", ignoreCase = true) ||
                node.viewIdResourceName?.lowercase()?.let { id ->
                    id.contains("thumb") || id.contains("poster") || id.contains("cover") || id.contains("card")
                } == true

            // Check whether this node is a visible visual card / thumbnail container inside actual display bounds.
            // When harvested as a card, collect its bounded subtree labels once and DO NOT re-enqueue
            // its children into the outer BFS queue (prevents scanning the same subtree twice).
            val isCardCandidate = hasValidDisplay &&
                cardCount < maxCards &&
                depth in 2..12 &&
                (node.isClickable || isImageOrThumbnail)

            if (isCardCandidate) {
                node.getBoundsInScreen(rect)
                val onScreen = rect.bottom > minTopVis &&
                    rect.top < maxBottomVis &&
                    rect.width() >= minW &&
                    rect.height() in minH..maxH
                if (onScreen) {
                    val labels = collectSmallNodeText(node, limit = 6)
                    if (labels.isNotEmpty()) {
                        cardCount++
                        cardSnippets.addAll(labels)
                        continue
                    }
                }
            }

            if (pageSnippets.size < maxPageSnippets) {
                extractTextAndDescription(node, pageSnippets, maxPageSnippets)
            }

            if (depth < 16 && visited + queue.size < 240) {
                val remaining = (240 - visited - queue.size).coerceAtLeast(0)
                val childCount = node.childCount.coerceAtMost(16).coerceAtMost(remaining)
                for (i in 0 until childCount) {
                    node.getChild(i)?.let { queue.add(it to depth + 1) }
                }
            }
        }

        val merged = mergeAndDeduplicateEvidence(
            pageSnippets = pageSnippets,
            cardSnippets = cardSnippets,
            maxTotal = maxTotalEvidence
        )
        return CombinedContentEvidence(
            pageSnippets = pageSnippets,
            visibleCardSnippets = cardSnippets,
            mergedEvidence = merged,
            visibleCardCount = cardCount
        )
    }

    /**
     * Collects a strictly bounded sample (max 48 short snippets) of visible text and
     * contentDescription nodes for YouTube Study Mode and website-policy checks.
     * Reaches deep enough into Chrome/browser WebView DOM hierarchies (depth <= 16)
     * while bounding the number and size of collected snippets.
     */
    fun collectBoundedPageSnippets(root: AccessibilityNodeInfo?, maxSnippets: Int = 48): List<String> {
        if (root == null) return emptyList()
        val snippets = ArrayList<String>(maxSnippets)
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)
        var visited = 0

        while (queue.isNotEmpty() && snippets.size < maxSnippets && visited < 220) {
            val (node, depth) = queue.removeFirst()
            visited++

            extractTextAndDescription(node, snippets, maxSnippets)

            if (depth < 16 && snippets.size < maxSnippets && visited + queue.size < 220) {
                val remaining = (220 - visited - queue.size).coerceAtLeast(0)
                val childCount = node.childCount.coerceAtMost(16).coerceAtMost(remaining)
                for (i in 0 until childCount) {
                    node.getChild(i)?.let { queue.add(it to depth + 1) }
                }
            }
        }
        return mergeAndDeduplicateEvidence(snippets, emptyList(), maxTotal = maxSnippets)
    }

    /**
     * Collects bounded visible clickable/card items with screen bounds and text/alt-labels
     * inside browsers, Google Search, Google Images, or inspectable apps using actual
     * Android display dimensions (never inferred from partial window root bounds).
     */
    fun collectBoundedVisibleCards(
        root: AccessibilityNodeInfo?,
        screenWidth: Int,
        screenHeight: Int,
        maxCards: Int = 18
    ): List<VisibleCardCandidate> {
        if (root == null || screenWidth <= 0 || screenHeight <= 0) return emptyList()
        val out = ArrayList<VisibleCardCandidate>(maxCards)
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)
        var visited = 0
        val rect = android.graphics.Rect()
        val minW = (screenWidth * 0.22f).toInt()
        val minH = (screenHeight * 0.06f).toInt()
        val maxH = (screenHeight * 0.62f).toInt()

        while (queue.isNotEmpty() && out.size < maxCards && visited < 110) {
            val (node, depth) = queue.removeFirst()
            visited++

            val isCandidateContainer = (node.isClickable || node.className?.toString()?.contains("Image", true) == true) &&
                depth >= 2
            if (isCandidateContainer) {
                node.getBoundsInScreen(rect)
                val onScreen = rect.bottom > 80 && rect.top < screenHeight - 40 &&
                    rect.width() >= minW && rect.height() in minH..maxH
                if (onScreen) {
                    val snippets = collectSmallNodeText(node, limit = 6)
                    if (snippets.isNotEmpty()) {
                        out.add(VisibleCardCandidate(android.graphics.Rect(rect), snippets))
                        continue
                    }
                }
            }

            if (depth < 8 && out.size < maxCards && visited + queue.size < 110) {
                val remaining = (110 - visited - queue.size).coerceAtLeast(0)
                val count = node.childCount.coerceAtMost(10).coerceAtMost(remaining)
                for (i in 0 until count) {
                    node.getChild(i)?.let { queue.add(it to depth + 1) }
                }
            }
        }
        return out
    }

    /**
     * Detects whether the user is currently viewing an image search results grid, Wikimedia/direct
     * media file page, or fullscreen image preview (where transient inspection veil & delayed-load
     * rechecks provide the highest protective impact with minimal interference on normal reading).
     */
    fun isGoogleImagesOrMediaPreview(
        rawUrl: String?,
        visibleSnippets: List<String>,
        @Suppress("UNUSED_PARAMETER") isGoogleApp: Boolean
    ): Boolean {
        if (WebUrlHelpers.isImageSearchUrl(rawUrl, includeDirectImageExtensions = true)) {
            return true
        }
        val joined = visibleSnippets.take(20).joinToString(" ").lowercase(Locale.ROOT)
        return joined.contains("images may be subject to copyright") ||
            joined.contains("related images") ||
            joined.contains("visual matches")
    }

    private fun extractTextAndDescription(
        node: AccessibilityNodeInfo,
        out: MutableList<String>,
        limit: Int
    ) {
        if (out.size >= limit) return
        val text = node.text?.toString()?.trim()
        if (!text.isNullOrEmpty() && (text.length >= 2 || text.lowercase(Locale.ROOT) in SHORT_IMPORTANT_TOKENS)) {
            out.add(text.take(240))
        }
        if (out.size >= limit) return
        val desc = node.contentDescription?.toString()?.trim()
        if (!desc.isNullOrEmpty() &&
            !desc.equals(text, ignoreCase = true) &&
            (desc.length >= 2 || desc.lowercase(Locale.ROOT) in SHORT_IMPORTANT_TOKENS)
        ) {
            out.add(desc.take(240))
        }
    }

    private fun collectSmallNodeText(node: AccessibilityNodeInfo, limit: Int): List<String> {
        val result = ArrayList<String>(limit)
        val stack = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        stack.add(node to 0)
        var scanned = 0
        try {
            while (stack.isNotEmpty() && result.size < limit && scanned < 18) {
                val (curr, depth) = stack.removeFirst()
                scanned++
                try {
                    extractTextAndDescription(curr, result, limit)
                    if (depth < 4 && scanned + stack.size < 18) {
                        val remaining = (18 - scanned - stack.size).coerceAtLeast(0)
                        val count = curr.childCount.coerceAtMost(6).coerceAtMost(remaining)
                        for (i in 0 until count) {
                            curr.getChild(i)?.let { stack.add(it to depth + 1) }
                        }
                    }
                } finally {
                    if (curr !== node) safeRecycle(curr)
                }
            }
        } finally {
            while (stack.isNotEmpty()) {
                val (leftover, _) = stack.removeFirst()
                if (leftover !== node) safeRecycle(leftover)
            }
        }
        return result
    }

    @Suppress("DEPRECATION")
    private fun safeRecycle(node: AccessibilityNodeInfo) {
        runCatching { node.recycle() }
    }
}
