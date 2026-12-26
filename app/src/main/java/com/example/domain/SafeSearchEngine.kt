package com.example.domain

import com.example.protection.web.WebUrlHelpers
import java.net.URLEncoder
import java.util.Locale

/**
 * Dedicated Universal SafeSearch Enforcement Engine.
 *
 * Strictly separated from Website Blocking and YouTube Channel Allowlisting.
 * Supports:
 *  - Google SafeSearch Filter (`safe=active&ssui=on`) across Web, Images, Videos, News, Shopping
 *  - Bing Strict (`adlt=strict`) across Web, Images, Videos
 *  - DuckDuckGo Strict (`kp=1`)
 *  - Yahoo Strict (`vm=r`)
 *  - Brave Search Strict (`safesearch=strict`)
 *  - Ecosia Strict (`safesearch=strict`)
 *  - Startpage Strict (`family_filter=1`)
 *  - Qwant Strict (`s=2`)
 *  - Yandex Family (`fyandex=1`)
 *
 * Note on YouTube: YouTube is intentionally excluded from URL-layer SafeSearch (governed by Study
 * Mode only), whereas DNS-level CleanBrowsing Family and AdGuard Family resolvers enforce YouTube
 * Moderate Restricted Mode (`216.239.38.119`). Local DNS rewriter defaults YouTube mode to OFF.
 */
object SafeSearchEngine {

    sealed class Decision {
        data object NotASearchUrl : Decision()
        data class Compliant(val providerName: String, val searchQuery: String?) : Decision()
        data class EnforceRedirect(
            val providerId: String,
            val providerName: String,
            val enforcedUrl: String,
            val searchQuery: String?
        ) : Decision()
        data class BlockSettingsTamper(
            val providerName: String,
            val reason: String
        ) : Decision()
        data class BlockImageSearch(
            val providerName: String
        ) : Decision()
        data class BlockUnverifiedSearchEngine(
            val host: String
        ) : Decision()
    }

    val DEFAULT_PROVIDER_RULES: List<SafeSearchProviderRule> = listOf(
        SafeSearchProviderRule(
            providerId = "google",
            displayName = "Google SafeSearch",
            hosts = listOf(
                "google.com", "google.co.in", "google.co.uk", "google.ca",
                "google.com.au", "google.de", "google.fr", "google.co.jp",
                "google.com.br", "google.es", "google.it", "google.nl",
                "images.google.com", "images.google.co.in", "images.google.co.uk"
            ),
            searchPaths = listOf("/search", "/imgres", "/imghp"),
            strictParamKey = "safe",
            strictParamValue = "active",
            unsafeParamValues = listOf("off", "images", "moderate"),
            settingsPaths = listOf("/safesearch", "/preferences"),
            imageIndicators = listOf("tbm=isch", "udm=2", "udm=48", "/imghp", "/imgres", "images.google.", "lens.google.")
        ),
        SafeSearchProviderRule(
            providerId = "bing",
            displayName = "Bing Strict",
            hosts = listOf("bing.com"),
            searchPaths = listOf("/search", "/images", "/images/search", "/videos/search", "/news/search", "/visualsearch"),
            strictParamKey = "adlt",
            strictParamValue = "strict",
            unsafeParamValues = listOf("off", "demote", "moderate"),
            settingsPaths = listOf("/account/general", "/account/settings"),
            imageIndicators = listOf("/images", "/images/search", "/visualsearch", "view=detailv2")
        ),
        SafeSearchProviderRule(
            providerId = "duckduckgo",
            displayName = "DuckDuckGo Strict",
            hosts = listOf("duckduckgo.com", "html.duckduckgo.com", "lite.duckduckgo.com"),
            searchPaths = listOf("/", "/html", "/lite"),
            strictParamKey = "kp",
            strictParamValue = "1",
            unsafeParamValues = listOf("-2", "-1"),
            settingsPaths = listOf("/settings"),
            imageIndicators = listOf("iax=images", "ia=images", "iar=images")
        ),
        SafeSearchProviderRule(
            providerId = "yahoo",
            displayName = "Yahoo Strict",
            hosts = listOf("search.yahoo.com", "images.search.yahoo.com", "video.search.yahoo.com", "in.search.yahoo.com"),
            searchPaths = listOf("/search", "/yhs/search", "/search/images"),
            strictParamKey = "vm",
            strictParamValue = "r",
            unsafeParamValues = listOf("p", "i"),
            settingsPaths = listOf("/preferences"),
            imageIndicators = listOf("images.search.yahoo.com", "/search/images")
        ),
        SafeSearchProviderRule(
            providerId = "brave",
            displayName = "Brave Search Strict",
            hosts = listOf("search.brave.com"),
            searchPaths = listOf("/search", "/images", "/videos", "/news"),
            strictParamKey = "safesearch",
            strictParamValue = "strict",
            unsafeParamValues = listOf("off", "moderate"),
            settingsPaths = listOf("/settings"),
            imageIndicators = listOf("/images")
        ),
        SafeSearchProviderRule(
            providerId = "ecosia",
            displayName = "Ecosia Strict",
            hosts = listOf("ecosia.org"),
            searchPaths = listOf("/search", "/images", "/videos"),
            strictParamKey = "safesearch",
            strictParamValue = "strict",
            unsafeParamValues = listOf("off", "moderate"),
            settingsPaths = listOf("/settings"),
            imageIndicators = listOf("/images")
        ),
        SafeSearchProviderRule(
            providerId = "startpage",
            displayName = "Startpage Strict",
            hosts = listOf("startpage.com"),
            searchPaths = listOf("/sp/search", "/do/search", "/do/dsearch"),
            strictParamKey = "family_filter",
            strictParamValue = "1",
            unsafeParamValues = listOf("0"),
            settingsPaths = listOf("/sp/settings", "/do/mypage"),
            imageIndicators = listOf("cat=pics", "cat=images")
        ),
        SafeSearchProviderRule(
            providerId = "qwant",
            displayName = "Qwant Strict",
            hosts = listOf("qwant.com"),
            searchPaths = listOf("/"),
            strictParamKey = "s",
            strictParamValue = "2",
            unsafeParamValues = listOf("0", "1"),
            settingsPaths = listOf("/settings"),
            imageIndicators = listOf("t=images")
        ),
        SafeSearchProviderRule(
            providerId = "yandex",
            displayName = "Yandex Family",
            hosts = listOf("yandex.com", "yandex.ru", "ya.ru", "yandex.by", "yandex.kz", "yandex.com.tr", "yandex.uz"),
            searchPaths = listOf("/search", "/images", "/images/search", "/video/search"),
            strictParamKey = "fyandex",
            strictParamValue = "1",
            unsafeParamValues = listOf("0"),
            settingsPaths = listOf("/tune/search"),
            imageIndicators = listOf("/images", "/images/search")
        )
    )

    private val NON_SEARCH_SUBDOMAINS_BY_PROVIDER: Map<String, Set<String>> = mapOf(
        "bing" to setOf("accounts", "login", "support", "blogs"),
        "duckduckgo" to setOf("start", "help"),
        "ecosia" to setOf("blog", "info", "support"),
        "startpage" to setOf("support"),
        "yandex" to setOf("mail", "disk", "maps", "music", "translate", "market", "id")
    )

    // Known alternative / unverified or adult-permissive search engines
    private val KNOWN_UNVERIFIED_SEARCH_HOSTS = setOf(
        "searx.be", "searx.space", "searxng.org", "whoogle.sdf.org",
        "mojeek.com", "swisscows.com", "gibiru.com", "metager.org",
        "dogpile.com", "metacrawler.com", "webcrawler.com", "ask.com",
        "aol.com", "search.aol.com", "baidu.com", "sogou.com",
        "naver.com", "search.naver.com", "presearch.com", "kagi.com",
        "yep.com", "marginalia.nu", "gigablast.com", "excite.com"
    )

    private val NON_SEARCH_QUERY_HOSTS = setOf(
        "youtube.com", "youtu.be", "github.com", "gitlab.com",
        "stackoverflow.com", "amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca",
        "ebay.com", "walmart.com", "flipkart.com", "apple.com", "microsoft.com", "mozilla.org",
        "npmjs.com", "pypi.org", "medium.com", "x.com", "twitter.com", "imdb.com",
        "coursera.org", "udemy.com", "khanacademy.org", "archive.org",
        "developer.android.com", "developer.mozilla.org", "huggingface.co", "kaggle.com",
        "spotify.com", "reddit.com", "linkedin.com",
        "docs.google.com", "drive.google.com", "mail.google.com", "calendar.google.com",
        "maps.google.com", "translate.google.com", "scholar.google.com", "classroom.google.com",
        "support.google.com", "accounts.google.com", "myaccount.google.com", "play.google.com"
    )

    private val SEARCH_QUERY_PARAM_KEYS = listOf("q", "query", "p", "text", "wd", "k", "search_query")

    private val HELP_PROSE_EXCLUSIONS = listOf(
        "how to", "learn more", "what is", "why is", "if safesearch", "when safesearch",
        "if safe search", "when safe search", "about safesearch"
    )

    private val STANDALONE_SETTINGS_TOGGLES = setOf("filter", "blur", "off")

    /**
     * Evaluates a full browser URL (in-memory only — never stored or logged) against the
     * dedicated SafeSearch rules database.
     */
    fun evaluateUrl(
        rawUrl: String?,
        config: ContentProtectionConfig,
        strictMode: Boolean,
        rules: List<SafeSearchProviderRule> = DEFAULT_PROVIDER_RULES,
        emergencyImageSearchBlock: Boolean = false
    ): Decision {
        if (!config.safeSearchEnabled || rawUrl.isNullOrBlank()) {
            return Decision.NotASearchUrl
        }

        val trimmed = rawUrl.trim()
        val normalizedInput = when {
            trimmed.startsWith("http://", ignoreCase = true) ||
                trimmed.startsWith("https://", ignoreCase = true) -> trimmed
            trimmed.startsWith("//") -> "https:$trimmed"
            else -> "https://$trimmed"
        }

        val afterScheme = normalizedInput.substringAfter("://")
        val delimIdx = afterScheme.indexOfAny(charArrayOf('/', '\\', '?', '#'))
        val authority = if (delimIdx >= 0) afterScheme.substring(0, delimIdx) else afterScheme
        val host = DomainBlockMatcher.normalizeDomain(authority) ?: return Decision.NotASearchUrl
        val normPath = WebUrlHelpers.normalizeUrlPath(
            rawUrlOrPath = normalizedInput,
            maxDecodePasses = WebUrlHelpers.DEFAULT_MAX_DECODE_PASSES,
            lowercase = true
        )
        val rawQuery = WebUrlHelpers.extractRawQueryPart(normalizedInput)
        val rawFrag = WebUrlHelpers.extractRawFragmentPart(normalizedInput)

        val matchedProvider = findProviderForHost(host, rules)
        if (matchedProvider != null) {
            // Exclude help/support documentation paths from settings tampering
            val isHelpDocPath = WebUrlHelpers.isSupportHelpPath(normPath)
            if (strictMode && !isHelpDocPath &&
                matchedProvider.settingsPaths.any { WebUrlHelpers.pathMatchesSegment(normPath, it) }
            ) {
                return Decision.BlockSettingsTamper(
                    providerName = matchedProvider.displayName,
                    reason = "SafeSearch settings locked during Strict Mode"
                )
            }

            val multiParams = WebUrlHelpers.parseQueryMultiMap(
                rawQuery = rawQuery,
                lowercaseKeys = true,
                maxDecodePasses = WebUrlHelpers.DEFAULT_MAX_DECODE_PASSES,
                plusAsSpace = true
            )
            val fragParams = WebUrlHelpers.parseQueryMultiMap(
                rawQuery = rawFrag,
                lowercaseKeys = true,
                maxDecodePasses = WebUrlHelpers.DEFAULT_MAX_DECODE_PASSES,
                plusAsSpace = true
            )
            val searchQuery = extractSearchQueryFromMulti(multiParams)
            val strictKeyLower = matchedProvider.strictParamKey.lowercase(Locale.ROOT)
            val strictValLower = matchedProvider.strictParamValue.lowercase(Locale.ROOT)
            val unsafeLowerSet = matchedProvider.unsafeParamValues.map { it.lowercase(Locale.ROOT) }.toSet()
            val strictValues = multiParams[strictKeyLower].orEmpty().map { it.lowercase(Locale.ROOT) }
            val hasUnsafeParam = strictValues.any { it in unsafeLowerSet }

            val enforcedHost = buildCanonicalEnforcedHost(matchedProvider.providerId, host)

            // 2. Detect explicit attempt to turn SafeSearch OFF (including duplicate/conflicting params)
            if (strictMode && hasUnsafeParam &&
                matchedProvider.enforceMethod == SafeSearchEnforceMethod.URL_PARAM &&
                strictKeyLower.isNotBlank() && strictValLower.isNotBlank()
            ) {
                val enforced = buildEnforcedUrl(
                    providerId = matchedProvider.providerId,
                    cleanHost = enforcedHost,
                    path = normPath,
                    multiParams = multiParams,
                    strictKey = matchedProvider.strictParamKey,
                    strictValue = matchedProvider.strictParamValue
                )
                return Decision.EnforceRedirect(
                    providerId = matchedProvider.providerId,
                    providerName = matchedProvider.displayName,
                    enforcedUrl = enforced,
                    searchQuery = searchQuery
                )
            }

            // 3. Structural image-search check (supports emergency fallback outside Strict Mode)
            val isImageSearch = isImageSearchForProvider(
                matchedProvider = matchedProvider,
                host = host,
                normalizedInput = normalizedInput,
                normPath = normPath,
                multiParams = multiParams,
                fragParams = fragParams
            )
            val shouldBlockImage = emergencyImageSearchBlock ||
                (strictMode && config.blockImageSearchInStrictMode)
            if (isImageSearch && shouldBlockImage) {
                return Decision.BlockImageSearch(matchedProvider.displayName)
            }

            // 4. Determine if this URL is an active search results URL for this provider
            val isSearchRequest = isProviderSearchRequest(matchedProvider, host, normPath, multiParams, isImageSearch)
            if (!isSearchRequest) {
                return Decision.NotASearchUrl
            }

            // 5. Enforce strictest supported SafeSearch parameter (rejects duplicate/conflicting params
            //    and requires Google `ssui=on` with no conflicting `SSUI=off`).
            if (matchedProvider.enforceMethod != SafeSearchEnforceMethod.URL_PARAM ||
                strictKeyLower.isBlank() || strictValLower.isBlank()
            ) {
                return Decision.NotASearchUrl
            }
            val strictParamCompliant = strictValues.isNotEmpty() && strictValues.all { it == strictValLower }
            val googleSsuiCompliant = if (matchedProvider.providerId == "google") {
                val ssuiValues = multiParams["ssui"].orEmpty().map { it.lowercase(Locale.ROOT) }
                ssuiValues.isNotEmpty() && ssuiValues.all { it == "on" }
            } else {
                true
            }
            if (!strictParamCompliant || !googleSsuiCompliant) {
                val enforced = buildEnforcedUrl(
                    providerId = matchedProvider.providerId,
                    cleanHost = enforcedHost,
                    path = normPath,
                    multiParams = multiParams,
                    strictKey = matchedProvider.strictParamKey,
                    strictValue = matchedProvider.strictParamValue
                )
                return Decision.EnforceRedirect(
                    providerId = matchedProvider.providerId,
                    providerName = matchedProvider.displayName,
                    enforcedUrl = enforced,
                    searchQuery = searchQuery
                )
            }

            return Decision.Compliant(
                providerName = matchedProvider.displayName,
                searchQuery = searchQuery
            )
        }

        // 6. Unknown / Alternative Search Engine Detection (when configured in Strict Mode)
        if (strictMode && config.blockUnverifiedSearchEnginesInStrictMode) {
            if (isUnverifiedSearchEngine(host, normPath, rawQuery)) {
                return Decision.BlockUnverifiedSearchEngine(host)
            }
        }

        return Decision.NotASearchUrl
    }

    sealed class NativeGoogleAppDecision {
        data object None : NativeGoogleAppDecision()
        data class BlockSafeSearchTamper(val reason: String) : NativeGoogleAppDecision()
        data class EnforceSafeSearchInBrowser(
            val enforcedUrl: String,
            val searchQuery: String
        ) : NativeGoogleAppDecision()
        data class ImageSearchActive(
            val searchQuery: String?,
            val isBlocked: Boolean = false,
            val reason: String? = null
        ) : NativeGoogleAppDecision()
    }

    /**
     * Evaluates the native Google App (`com.google.android.googlequicksearchbox`) UI text & active
     * search query when SafeSearch is enabled.
     *
     * Guards against help-article/SERP false positives by requiring concise standalone UI-control
     * snippets and ignoring active query echoes and explanatory prose phrases.
     */
    fun evaluateNativeGoogleApp(
        query: String?,
        visibleSnippets: List<String>,
        config: ContentProtectionConfig,
        strictMode: Boolean,
        emergencyImageSearchBlock: Boolean = false
    ): NativeGoogleAppDecision {
        if (!config.safeSearchEnabled) return NativeGoogleAppDecision.None
        if (visibleSnippets.isEmpty() && query.isNullOrBlank()) return NativeGoogleAppDecision.None

        val cleanQuery = query?.trim().orEmpty()
        val lowerQuery = cleanQuery.lowercase(Locale.ROOT)
        val filteredSnippets = visibleSnippets.mapNotNull { raw ->
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return@mapNotNull null
            if (lowerQuery.isNotEmpty() && trimmed.lowercase(Locale.ROOT) == lowerQuery) return@mapNotNull null
            trimmed
        }
        val lowerConcise = filteredSnippets
            .map { it.lowercase(Locale.ROOT) }
            .filter { it.length <= 80 && HELP_PROSE_EXCLUSIONS.none { ex -> it.contains(ex) } }

        val hasSafeSearchHeader = lowerConcise.any {
            it.length <= 64 && (it.contains("safesearch") || it.contains("safe search"))
        }
        val hasSettingsActionPhrase = lowerConcise.any {
            it.length <= 64 && (
                it == "explicit results" ||
                    it.contains("turn off safesearch") ||
                    it.contains("blur explicit images") ||
                    it.contains("manage safesearch") ||
                    it.contains("show all relevant results")
                )
        }
        val toggleCount = STANDALONE_SETTINGS_TOGGLES.count { tok ->
            lowerConcise.any { it.length <= 28 && it == tok }
        }
        val onSafeSearchSettingsUi = hasSafeSearchHeader && (hasSettingsActionPhrase || toggleCount == 3)

        if (onSafeSearchSettingsUi) {
            return NativeGoogleAppDecision.BlockSafeSearchTamper(
                reason = "Google App SafeSearch settings locked by Smaranam"
            )
        }

        val showsSafeSearchOffBanner = lowerConcise.any { s ->
            s == "safesearch is off" ||
                s == "safesearch: off" ||
                s == "safesearch off" ||
                s.startsWith("safesearch is off.") ||
                s.startsWith("safesearch: off") ||
                s.contains("explicit results are not filtered")
        }

        if (showsSafeSearchOffBanner) {
            if (cleanQuery.isNotEmpty()) {
                val encoded = runCatching { URLEncoder.encode(cleanQuery, "UTF-8") }.getOrDefault(cleanQuery)
                return NativeGoogleAppDecision.EnforceSafeSearchInBrowser(
                    enforcedUrl = "https://www.google.com/search?q=$encoded&safe=active&ssui=on",
                    searchQuery = cleanQuery
                )
            }
            return NativeGoogleAppDecision.BlockSafeSearchTamper(
                reason = "Google App SafeSearch is turned off"
            )
        }

        val joinedLower = filteredSnippets.joinToString(" ").lowercase(Locale.ROOT)
        val looksLikeImageSearch = joinedLower.contains("images may be subject to copyright") ||
            joinedLower.contains("related images") ||
            joinedLower.contains("visual matches")

        if (looksLikeImageSearch) {
            val shouldBlockImage = emergencyImageSearchBlock ||
                (strictMode && config.blockImageSearchInStrictMode)
            return NativeGoogleAppDecision.ImageSearchActive(
                searchQuery = cleanQuery.takeIf { it.isNotEmpty() },
                isBlocked = shouldBlockImage,
                reason = if (shouldBlockImage) {
                    if (emergencyImageSearchBlock) {
                        "Google App image search blocked while SafeSearch emergency fallback is active"
                    } else {
                        "Google App Image Search blocked during Strict Mode"
                    }
                } else {
                    null
                }
            )
        }

        return NativeGoogleAppDecision.None
    }

    /**
     * Checks visible browser page text for SafeSearch toggle tampering inside settings pages
     * (excluding support/help hosts and long prose articles).
     */
    fun detectSafeSearchSettingsTamperText(
        host: String?,
        visibleSnippets: List<String>,
        strictMode: Boolean,
        alwaysOnSafeSearchEnabled: Boolean = false,
        rules: List<SafeSearchProviderRule> = DEFAULT_PROVIDER_RULES
    ): Boolean {
        if ((!strictMode && !alwaysOnSafeSearchEnabled) || host.isNullOrBlank()) return false
        val normalizedHost = DomainBlockMatcher.normalizeDomain(host) ?: return false
        if (WebUrlHelpers.isSupportOrHelpHost(normalizedHost)) return false
        if (findProviderForHost(normalizedHost, rules) == null) return false

        val lowerConcise = visibleSnippets
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() && it.length <= 64 && HELP_PROSE_EXCLUSIONS.none { ex -> it.contains(ex) } }

        val onSettingsUi = lowerConcise.any {
            it.contains("safesearch") ||
                it.contains("safe search") ||
                it.contains("explicit results") ||
                it.contains("strict filtering")
        }
        val showsWeakenedOption = lowerConcise.any {
            it == "safesearch is off" ||
                it == "safesearch: off" ||
                it.contains("filter explicit results") ||
                it.contains("blur explicit images") ||
                it.contains("turn off safesearch")
        }
        return onSettingsUi && showsWeakenedOption
    }

    private fun findProviderForHost(
        normalizedHost: String,
        rules: List<SafeSearchProviderRule>
    ): SafeSearchProviderRule? {
        if (WebUrlHelpers.isAnyValidatedGoogleHost(normalizedHost)) {
            return rules.firstOrNull { it.providerId == "google" }
        }
        // Reject non-search Google subdomains (`accounts.google.com`, `support.google.com`, etc.)
        if (normalizedHost.contains(".google.")) return null

        // Check Yahoo regional image/search subdomains explicitly (e.g. images.in.search.yahoo.com)
        if (normalizedHost == "search.yahoo.com" || normalizedHost.endsWith(".search.yahoo.com")) {
            return rules.firstOrNull { it.providerId == "yahoo" }
        }

        // Check Yandex regional ccTLDs explicitly
        if (WebUrlHelpers.isYandexSearchHost(normalizedHost)) {
            return rules.firstOrNull { it.providerId == "yandex" }
        }

        for (rule in rules) {
            if (rule.providerId == "google") continue
            val excludedSubs = NON_SEARCH_SUBDOMAINS_BY_PROVIDER[rule.providerId].orEmpty()
            val matched = rule.hosts.any { h ->
                val lowerRuleHost = h.lowercase(Locale.ROOT)
                if (normalizedHost == lowerRuleHost) {
                    true
                } else if (normalizedHost.endsWith(".$lowerRuleHost")) {
                    val subPrefix = normalizedHost.removeSuffix(".$lowerRuleHost")
                    val firstLabel = subPrefix.substringBefore('.')
                    firstLabel !in excludedSubs
                } else {
                    false
                }
            }
            if (matched) return rule
        }
        return null
    }

    private fun isImageSearchForProvider(
        matchedProvider: SafeSearchProviderRule,
        host: String,
        normalizedInput: String,
        normPath: String,
        multiParams: Map<String, List<String>>,
        fragParams: Map<String, List<String>>
    ): Boolean {
        if (WebUrlHelpers.isImageSearchUrl(normalizedInput, includeDirectImageExtensions = false)) {
            return true
        }
        // Honor any custom image indicators supplied via custom `rules` structurally (no raw substring on q=)
        for (indicator in matchedProvider.imageIndicators) {
            val lower = indicator.lowercase(Locale.ROOT)
            when {
                lower.startsWith("/") -> {
                    if (WebUrlHelpers.pathMatchesSegment(normPath, lower)) return true
                }
                lower.contains('=') -> {
                    val k = lower.substringBefore('=')
                    val v = lower.substringAfter('=')
                    val qHit = multiParams[k]?.any { it.lowercase(Locale.ROOT) == v } == true
                    val fHit = fragParams[k]?.any { it.lowercase(Locale.ROOT) == v } == true
                    if (qHit || fHit) return true
                }
                lower.endsWith(".") -> {
                    val prefix = lower
                    if (host.startsWith(prefix)) return true
                }
                else -> {
                    if (host == lower) return true
                }
            }
        }
        return false
    }

    private fun isProviderSearchRequest(
        rule: SafeSearchProviderRule,
        host: String,
        normPath: String,
        multiParams: Map<String, List<String>>,
        isImageSearch: Boolean
    ): Boolean {
        val hasQuery = extractSearchQueryFromMulti(multiParams) != null
        if (rule.providerId == "duckduckgo" || rule.providerId == "qwant") {
            return hasQuery || isImageSearch
        }
        if (rule.providerId == "google" && host.startsWith("images.google.") && normPath == "/") {
            return true
        }
        val pathMatches = rule.searchPaths.any { sp -> WebUrlHelpers.pathMatchesSegment(normPath, sp) }
        return pathMatches && (hasQuery || isImageSearch)
    }

    private fun isUnverifiedSearchEngine(
        host: String,
        normPath: String,
        rawQuery: String
    ): Boolean {
        if (NON_SEARCH_QUERY_HOSTS.any { host == it || host.endsWith(".$it") }) return false
        if (WebUrlHelpers.isSupportOrHelpHost(host)) return false
        if (KNOWN_UNVERIFIED_SEARCH_HOSTS.any { host == it || host.endsWith(".$it") }) return true

        val multiParams = WebUrlHelpers.parseQueryMultiMap(
            rawQuery = rawQuery,
            lowercaseKeys = true,
            maxDecodePasses = 2,
            plusAsSpace = true
        )
        val hasSearchQuery = extractSearchQueryFromMulti(multiParams) != null
        val looksLikeSearchEndpoint = host.startsWith("search.") ||
            WebUrlHelpers.pathMatchesSegment(normPath, "/search") ||
            normPath == "/web"
        return hasSearchQuery && looksLikeSearchEndpoint
    }

    private fun extractSearchQueryFromMulti(params: Map<String, List<String>>): String? {
        for (key in SEARCH_QUERY_PARAM_KEYS) {
            val values = params[key] ?: continue
            val value = values.firstOrNull { it.isNotBlank() }?.trim()
            if (!value.isNullOrEmpty()) return value
        }
        return null
    }

    fun extractSearchQuery(params: Map<String, String>): String? {
        val lowerMap = HashMap<String, String>(params.size)
        for ((k, v) in params) {
            lowerMap[k.lowercase(Locale.ROOT)] = v
        }
        for (key in SEARCH_QUERY_PARAM_KEYS) {
            val value = lowerMap[key]?.trim()
            if (!value.isNullOrEmpty()) return value
        }
        return null
    }

    fun parseQueryParams(query: String): LinkedHashMap<String, String> {
        val map = LinkedHashMap<String, String>()
        val multi = WebUrlHelpers.parseQueryMultiMap(
            rawQuery = query,
            lowercaseKeys = false,
            maxDecodePasses = 1,
            plusAsSpace = true
        )
        for ((k, vals) in multi) {
            if (vals.isNotEmpty()) {
                map[k] = vals.last()
            }
        }
        return map
    }

    private fun buildCanonicalEnforcedHost(providerId: String, normalizedHost: String): String {
        if (providerId == "google") {
            return if (normalizedHost.startsWith("images.google.") ||
                normalizedHost.startsWith("video.google.") ||
                normalizedHost.startsWith("videos.google.") ||
                normalizedHost.startsWith("encrypted.google.") ||
                normalizedHost.startsWith("lens.google.")
            ) {
                normalizedHost
            } else {
                "www.$normalizedHost"
            }
        }
        return normalizedHost
    }

    private fun buildEnforcedUrl(
        providerId: String,
        cleanHost: String,
        path: String,
        multiParams: LinkedHashMap<String, MutableList<String>>,
        strictKey: String,
        strictValue: String
    ): String {
        val strictKeyLower = strictKey.lowercase(Locale.ROOT)
        val encodedPairs = ArrayList<String>(multiParams.size + 2)
        for ((k, values) in multiParams) {
            val lowerK = k.lowercase(Locale.ROOT)
            if (lowerK == strictKeyLower) continue
            if (providerId == "google" && lowerK == "ssui") continue
            val ek = runCatching { URLEncoder.encode(k, "UTF-8") }.getOrDefault(k)
            for (v in values) {
                val ev = runCatching { URLEncoder.encode(v, "UTF-8") }.getOrDefault(v)
                encodedPairs.add("$ek=$ev")
            }
        }
        val eStrictKey = runCatching { URLEncoder.encode(strictKey, "UTF-8") }.getOrDefault(strictKey)
        val eStrictVal = runCatching { URLEncoder.encode(strictValue, "UTF-8") }.getOrDefault(strictValue)
        encodedPairs.add("$eStrictKey=$eStrictVal")
        // On Google Search, `ssui=on` locks SafeSearch across ALL signed-in Google accounts
        if (providerId == "google") {
            encodedPairs.add("ssui=on")
        }

        val cleanPath = if (path.startsWith("/")) path else "/$path"
        return "https://$cleanHost$cleanPath?${encodedPairs.joinToString("&")}"
    }
}
