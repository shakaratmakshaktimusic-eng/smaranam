package com.example

import com.example.domain.ContentProtectionConfig
import com.example.domain.SafeSearchEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SafeSearchEngineUnitTest {

    private val forcedConfig = ContentProtectionConfig(safeSearchEnabled = true)

    @Test
    fun nativeGoogleApp_safeSearchOffBanner_isRedirectedToSafeSearchUrl() {
        val decision = SafeSearchEngine.evaluateNativeGoogleApp(
            query = "study material",
            visibleSnippets = listOf("SafeSearch is off"),
            config = forcedConfig,
            strictMode = false
        )

        assertTrue(decision is SafeSearchEngine.NativeGoogleAppDecision.EnforceSafeSearchInBrowser)
        val enforced = decision as SafeSearchEngine.NativeGoogleAppDecision.EnforceSafeSearchInBrowser
        assertTrue(enforced.enforcedUrl.contains("safe=active"))
        assertTrue(enforced.enforcedUrl.contains("ssui=on"))
        assertTrue(enforced.enforcedUrl.contains("study"))
    }

    @Test
    fun nativeGoogleApp_safeSearchSettingsTampering_isBlocked() {
        val decision = SafeSearchEngine.evaluateNativeGoogleApp(
            query = null,
            visibleSnippets = listOf("SafeSearch", "Turn off SafeSearch", "Explicit results"),
            config = forcedConfig,
            strictMode = false
        )

        assertTrue(decision is SafeSearchEngine.NativeGoogleAppDecision.BlockSafeSearchTamper)
    }

    @Test
    fun supportedBrowserSearch_isRedirectedWithSafeSearchEnabled() {
        val decision = SafeSearchEngine.evaluateUrl(
            rawUrl = "https://www.google.com/search?q=study+material",
            config = forcedConfig,
            strictMode = true
        )

        assertTrue(decision is SafeSearchEngine.Decision.EnforceRedirect)
        val enforced = decision as SafeSearchEngine.Decision.EnforceRedirect
        assertTrue(enforced.enforcedUrl.contains("safe=active"))
        assertTrue(enforced.enforcedUrl.contains("ssui=on"))
    }

    @Test
    fun youtubeSearch_isNotTreatedAsASafeSearchProvider() {
        val decision = SafeSearchEngine.evaluateUrl(
            rawUrl = "https://www.youtube.com/results?search_query=study",
            config = forcedConfig,
            strictMode = true
        )

        assertEquals(SafeSearchEngine.Decision.NotASearchUrl, decision)
    }

    @Test
    fun allNineEngines_enforceStrictParamsAndRecognizeCompliantUrls() {
        val cases = listOf(
            Triple("https://www.google.co.in/search?q=gita", "safe=active", "https://www.google.co.in/search?q=gita&safe=active&ssui=on"),
            Triple("https://www.bing.com/search?q=gita", "adlt=strict", "https://www.bing.com/search?q=gita&adlt=strict"),
            Triple("https://duckduckgo.com/?q=gita", "kp=1", "https://duckduckgo.com/?q=gita&kp=1"),
            Triple("https://in.search.yahoo.com/search?p=gita", "vm=r", "https://in.search.yahoo.com/search?p=gita&vm=r"),
            Triple("https://search.brave.com/search?q=gita", "safesearch=strict", "https://search.brave.com/search?q=gita&safesearch=strict"),
            Triple("https://www.ecosia.org/search?q=gita", "safesearch=strict", "https://www.ecosia.org/search?q=gita&safesearch=strict"),
            Triple("https://www.startpage.com/sp/search?query=gita", "family_filter=1", "https://www.startpage.com/sp/search?query=gita&family_filter=1"),
            Triple("https://www.qwant.com/?q=gita", "s=2", "https://www.qwant.com/?q=gita&s=2"),
            Triple("https://yandex.kz/search?text=gita", "fyandex=1", "https://yandex.kz/search?text=gita&fyandex=1")
        )
        for ((input, expectedParam, compliantUrl) in cases) {
            val redirect = SafeSearchEngine.evaluateUrl(input, forcedConfig, strictMode = true)
            assertTrue("Expected redirect for $input, got $redirect", redirect is SafeSearchEngine.Decision.EnforceRedirect)
            val enforced = (redirect as SafeSearchEngine.Decision.EnforceRedirect).enforcedUrl
            assertTrue("Expected $expectedParam in $enforced", enforced.contains(expectedParam))

            val compliant = SafeSearchEngine.evaluateUrl(compliantUrl, forcedConfig, strictMode = true)
            assertTrue("Expected Compliant for $compliantUrl, got $compliant", compliant is SafeSearchEngine.Decision.Compliant)
        }
    }

    @Test
    fun duplicateAndCaseVariantParams_andGoogleSsuiOff_cannotBypassSafeSearch() {
        val dup = SafeSearchEngine.evaluateUrl(
            "https://www.google.com/search?q=test&safe=off&safe=active&ssui=on",
            forcedConfig,
            strictMode = true
        )
        assertTrue(dup is SafeSearchEngine.Decision.EnforceRedirect)
        val dupUrl = (dup as SafeSearchEngine.Decision.EnforceRedirect).enforcedUrl
        assertFalse(dupUrl.contains("safe=off"))
        assertTrue(dupUrl.contains("safe=active"))
        assertTrue(dupUrl.contains("ssui=on"))

        val upperQAndSafe = SafeSearchEngine.evaluateUrl(
            "https://www.google.com/search?Q=test&SAFE=off&SSUI=off",
            forcedConfig,
            strictMode = true
        )
        assertTrue(upperQAndSafe is SafeSearchEngine.Decision.EnforceRedirect)
        val fixedUrl = (upperQAndSafe as SafeSearchEngine.Decision.EnforceRedirect).enforcedUrl
        assertFalse(fixedUrl.lowercase().contains("ssui=off"))
        assertTrue(fixedUrl.contains("safe=active"))
        assertTrue(fixedUrl.contains("ssui=on"))

        val missingSsui = SafeSearchEngine.evaluateUrl(
            "https://www.google.com/search?q=test&safe=active",
            forcedConfig,
            strictMode = true
        )
        assertTrue(missingSsui is SafeSearchEngine.Decision.EnforceRedirect)
        assertTrue((missingSsui as SafeSearchEngine.Decision.EnforceRedirect).enforcedUrl.contains("ssui=on"))

        val qwantDup = SafeSearchEngine.evaluateUrl(
            "https://www.qwant.com/?Q=test&S=0&s=2",
            forcedConfig,
            strictMode = true
        )
        assertTrue(qwantDup is SafeSearchEngine.Decision.EnforceRedirect)
        assertFalse((qwantDup as SafeSearchEngine.Decision.EnforceRedirect).enforcedUrl.lowercase().contains("s=0"))
    }

    @Test
    fun spoofedAndNonSearchGoogleHosts_areNotMatchedOrRewrittenWithUserinfo() {
        val nonProviders = listOf(
            "https://google.evil.com/search?q=test",
            "https://images.google.fake.net/search?q=test",
            "https://google.com.attacker.org/search?q=test",
            "https://accounts.google.com/safesearch",
            "https://support.google.com/websearch/answer/510?hl=en",
            "https://docs.google.com/document/d/123",
            "https://mail.google.com/mail/u/0/",
            "https://www.google.com/safesearch-faq",
            "https://www.google.com/safesearch-help",
            "https://mail.yandex.ru/search?text=invoice",
            "https://accounts.bing.com/account/settings"
        )
        for (url in nonProviders) {
            val d = SafeSearchEngine.evaluateUrl(url, forcedConfig, strictMode = true)
            assertEquals("Expected NotASearchUrl for $url", SafeSearchEngine.Decision.NotASearchUrl, d)
        }

        // Userinfo must never leak into enforced redirect host
        val userinfo = SafeSearchEngine.evaluateUrl(
            "https://evil.com@www.google.com/search?q=test",
            forcedConfig,
            strictMode = true
        )
        assertTrue(userinfo is SafeSearchEngine.Decision.EnforceRedirect)
        val enforced = (userinfo as SafeSearchEngine.Decision.EnforceRedirect).enforcedUrl
        assertTrue(enforced.startsWith("https://www.google.com/"))
        assertFalse(enforced.contains("evil.com"))
    }

    @Test
    fun structuralImageSearchDetection_catchesEncodedAndFragmentWithoutQueryTextFalsePositives() {
        val blockedImages = listOf(
            "https://www.google.com/search?q=cats&tbm=%69sch",
            "https://www.google.com/search?q=cats&udm=%32",
            "https://www.google.com/search?q=cats&udm=48",
            "https://www.google.com/search?q=cats#tbm=isch",
            "https://lens.google.com/search?ep=gisbubu",
            "https://duckduckgo.com/?q=cats&iax=%69mages",
            "https://images.in.search.yahoo.com/search/images?p=cats",
            "https://search.yahoo.com/search/images?p=cats",
            "https://yandex.com/images?text=cats",
            "https://www.bing.com/visualsearch?q=cats"
        )
        for (url in blockedImages) {
            val d = SafeSearchEngine.evaluateUrl(
                rawUrl = url,
                config = forcedConfig,
                strictMode = false,
                emergencyImageSearchBlock = true
            )
            assertTrue("Expected BlockImageSearch for $url, got $d", d is SafeSearchEngine.Decision.BlockImageSearch)
        }

        // Query text merely mentioning `tbm=isch` or `site/images` must NOT trigger BlockImageSearch
        val falsePositives = listOf(
            "https://www.google.com/search?q=what+is+tbm%3Disch&safe=active&ssui=on",
            "https://search.brave.com/search?q=example.com%2Fimages&safesearch=strict",
            "https://www.bing.com/search?q=site/images/&adlt=strict"
        )
        for (url in falsePositives) {
            val d = SafeSearchEngine.evaluateUrl(
                rawUrl = url,
                config = forcedConfig,
                strictMode = true,
                emergencyImageSearchBlock = true
            )
            assertTrue("Expected Compliant for $url, got $d", d is SafeSearchEngine.Decision.Compliant)
        }
    }

    @Test
    fun nativeGoogleAppAndSettingsTamper_guardAgainstHelpArticlesAndDistinguishBlockedImages() {
        // Help article prose discussing SafeSearch must NOT trigger BlockSafeSearchTamper
        val helpDecision = SafeSearchEngine.evaluateNativeGoogleApp(
            query = "how to know if safesearch is off",
            visibleSnippets = listOf(
                "how to know if safesearch is off",
                "Learn how to manage SafeSearch settings and filter explicit results on your device.",
                "If SafeSearch is off, explicit results may appear in search results."
            ),
            config = forcedConfig,
            strictMode = true
        )
        assertEquals(SafeSearchEngine.NativeGoogleAppDecision.None, helpDecision)

        // Normal web SERP with "Images" tab + "Visit"/"Save"/"Share" must NOT trigger ImageSearchActive
        val serpDecision = SafeSearchEngine.evaluateNativeGoogleApp(
            query = "bhagavad gita",
            visibleSnippets = listOf("All", "Images", "Videos", "Visit", "Save", "Share"),
            config = forcedConfig,
            strictMode = false,
            emergencyImageSearchBlock = true
        )
        assertEquals(SafeSearchEngine.NativeGoogleAppDecision.None, serpDecision)

        // Strong image-viewer signal returns ImageSearchActive(isBlocked = true) instead of BlockSafeSearchTamper
        val blockedImage = SafeSearchEngine.evaluateNativeGoogleApp(
            query = "temple",
            visibleSnippets = listOf("Images may be subject to copyright", "Visual matches"),
            config = forcedConfig,
            strictMode = false,
            emergencyImageSearchBlock = true
        )
        assertTrue(blockedImage is SafeSearchEngine.NativeGoogleAppDecision.ImageSearchActive)
        val img = blockedImage as SafeSearchEngine.NativeGoogleAppDecision.ImageSearchActive
        assertTrue(img.isBlocked)
        assertTrue(!img.reason.isNullOrBlank())

        // detectSafeSearchSettingsTamperText excludes support host and prose, catches real settings UI
        assertFalse(
            SafeSearchEngine.detectSafeSearchSettingsTamperText(
                host = "support.google.com",
                visibleSnippets = listOf("SafeSearch", "Turn off SafeSearch"),
                strictMode = true
            )
        )
        assertFalse(
            SafeSearchEngine.detectSafeSearchSettingsTamperText(
                host = "google.evil.com",
                visibleSnippets = listOf("SafeSearch", "Turn off SafeSearch"),
                strictMode = true
            )
        )
        assertFalse(
            SafeSearchEngine.detectSafeSearchSettingsTamperText(
                host = "www.google.com",
                visibleSnippets = listOf("How to turn off SafeSearch if you want to manage explicit results in your account"),
                strictMode = true
            )
        )
        assertTrue(
            SafeSearchEngine.detectSafeSearchSettingsTamperText(
                host = "WWW.GOOGLE.COM",
                visibleSnippets = listOf("SafeSearch", "Filter explicit results"),
                strictMode = true
            )
        )
    }
}
