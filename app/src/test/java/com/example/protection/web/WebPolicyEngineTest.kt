package com.example.protection.web

import com.example.domain.CompactDomainIndex
import com.example.domain.DomainBlockMatcher
import com.example.domain.WebsiteCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WebPolicyEngineTest {

    private val domainIndex = CompactDomainIndex()
    private val engine = WebPolicyEngine(domainIndex)

    @Test
    fun alwaysOnAdultBlocking_blocksEvenWithoutActiveSession_andZeroSideEffectsOnTvVideo() {
        val adult = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://www.pornhub.com/video/123",
                isSessionActive = false
            )
        )
        assertTrue(adult is WebPolicyDecision.BlockDomain)
        val b = adult as WebPolicyDecision.BlockDomain
        assertEquals("pornhub.com", b.host)
        assertEquals(WebsiteCategory.ADULT, b.category)

        // Visiting github.com/fmhy/FMHY must block as BlockProhibitedMedia with ZERO TV_VIDEO mutation
        val githubFmhy = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://github.com/fmhy/FMHY",
                isSessionActive = false
            )
        )
        assertTrue(githubFmhy is WebPolicyDecision.BlockProhibitedMedia)
        assertNull(
            "WebPolicyEngine must never auto-learn github.com into TV_VIDEO",
            domainIndex.containsDomain("github.com", setOf(WebsiteCategory.TV_VIDEO))
        )
    }

    @Test
    fun wikimediaExclusion_isFocusSessionOnly_andOverridesAllowlist() {
        val outsideSession = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://en.wikipedia.org/wiki/Bhagavad_Gita",
                isSessionActive = false
            )
        )
        assertEquals(WebPolicyDecision.Allow, outsideSession)

        val insideSession = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://en.wikipedia.org/wiki/Bhagavad_Gita",
                isSessionActive = true,
                allowedWebPatterns = setOf("wikipedia.org")
            )
        )
        assertTrue(insideSession is WebPolicyDecision.BlockDomain)
        assertEquals("en.wikipedia.org", (insideSession as WebPolicyDecision.BlockDomain).host)
    }

    @Test
    fun allowlist_stillInspectsRedirectsAndSafeSearchAndEmergencyImageBlock() {
        val allowGoogle = setOf("google.com")

        val redirToNetflix = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://www.google.com/url?q=https://netflix.com/watch/123",
                allowedWebPatterns = allowGoogle
            )
        )
        assertTrue(redirToNetflix is WebPolicyDecision.BlockProhibitedMedia)
        assertEquals("netflix.com", (redirToNetflix as WebPolicyDecision.BlockProhibitedMedia).host)

        val redirToSafe = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://www.google.com/url?q=https://vedabase.io",
                allowedWebPatterns = allowGoogle
            )
        )
        assertEquals(WebPolicyDecision.Allow, redirToSafe)

        val searchRedirect = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://www.google.com/search?q=bhagavad+gita",
                allowedWebPatterns = allowGoogle
            )
        )
        assertTrue(searchRedirect is WebPolicyDecision.SafeSearchRedirect)
        val ss = searchRedirect as WebPolicyDecision.SafeSearchRedirect
        assertEquals("Google SafeSearch", ss.provider)
        assertTrue(ss.enforcedUrl.contains("safe=active"))
        assertTrue(ss.enforcedUrl.contains("ssui=on"))

        val redirWithSafeOff = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://www.google.com/url?q=https://netflix.com&safe=off",
                allowedWebPatterns = emptySet()
            )
        )
        assertTrue(
            "Redirect block must beat outer safe=off SafeSearchRedirect",
            redirWithSafeOff is WebPolicyDecision.BlockProhibitedMedia
        )

        val emergencyImage = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://www.google.com/search?q=flowers&tbm=isch",
                isStrictMode = false,
                emergencyImageSearchBlock = true,
                allowedWebPatterns = allowGoogle
            )
        )
        assertTrue(emergencyImage is WebPolicyDecision.BlockImageSearch)
    }

    @Test
    fun emergencyImageSearchBlock_doesNotBreakEverydaySiteSearch() {
        val siteSearch = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://docs.example.com/search?q=kotlin",
                isStrictMode = false,
                emergencyImageSearchBlock = true
            )
        )
        assertEquals(WebPolicyDecision.Allow, siteSearch)
    }

    @Test
    fun customBlockOverridesSafeSearch_andUiTextWithNodeJsFindsRealUrl() {
        val customBlocked = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://www.google.com/search?q=kotlin",
                customBlockedDomains = setOf("google.com")
            )
        )
        assertTrue(customBlocked is WebPolicyDecision.BlockDomain)
        assertEquals("Custom Filter", (customBlocked as WebPolicyDecision.BlockDomain).reason)

        val mixedText = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "node.js docs https://www.pornhub.com/path"
            )
        )
        assertTrue(mixedText is WebPolicyDecision.BlockDomain)
        assertEquals("pornhub.com", (mixedText as WebPolicyDecision.BlockDomain).host)

        val fileOnly = engine.evaluate(WebPolicyRequest(rawUrlOrText = "node.js"))
        assertEquals(WebPolicyDecision.Allow, fileOnly)
    }

    @Test
    fun domainBlockMatcherAndWebUrlHelpers_hardeningEdgeCases() {
        assertEquals("evil.com", DomainBlockMatcher.normalizeDomain("https://good.com@evil.com/path"))
        assertEquals("evil.com", DomainBlockMatcher.normalizeDomain("https://a@b@evil.com/path"))
        assertEquals("evil.com", DomainBlockMatcher.normalizeDomain("https://evil.com\\@good.com"))
        assertEquals("example.com", DomainBlockMatcher.normalizeDomain("m.www.example.com"))
        assertEquals("example.com", DomainBlockMatcher.normalizeDomain("mobile.m.www.example.com"))
        assertEquals("xn--bcher-kva.de", DomainBlockMatcher.normalizeDomain("https://BÜCHER.DE。/shop"))
        assertNull(DomainBlockMatcher.normalizeDomain("127.0.0.1"))
        assertNull(DomainBlockMatcher.normalizeDomain("v1.0"))
        assertNull(DomainBlockMatcher.normalizeDomain("[::1]:8080/path"))

        val extractedMixed = DomainBlockMatcher.extractUrlFromUiText("node.js v1.0 https://vedabase.io/en/")
        assertEquals("vedabase.io", extractedMixed?.host)

        // Allowlist query/host/traversal boundaries
        val queryRule = setOf("youtube.com?list=study")
        assertTrue(DomainBlockMatcher.isAllowedByWebsiteAllowlist("youtube.com", "youtube.com?list=study&index=2", queryRule))
        assertFalse(DomainBlockMatcher.isAllowedByWebsiteAllowlist("youtube.com", "youtube.com?list=study2", queryRule))
        assertFalse(DomainBlockMatcher.isAllowedByWebsiteAllowlist("youtube.com", "youtube.com?list=study/evil", queryRule))
        assertFalse(
            DomainBlockMatcher.isAllowedByWebsiteAllowlist(
                "a.com",
                "b.com/a.com/secret",
                setOf("a.com/secret")
            )
        )
        assertFalse(
            DomainBlockMatcher.isAllowedByWebsiteAllowlist(
                "youtube.com",
                "youtube.com/@3blue1brown/../shorts/abc",
                setOf("youtube.com/@3blue1brown")
            )
        )

        // Unicode/IDN extraction, trailing punctuation, email rejection, balanced parens
        assertEquals(
            "https://उदाहरण.भारत/search?q=गीता&safe=off",
            WebUrlHelpers.extractRawUrlWithQuery("See https://उदाहरण.भारत/search?q=गीता&safe=off).")
        )
        assertEquals(
            "https://en.wikipedia.org/wiki/Foo_(bar)",
            WebUrlHelpers.extractRawUrlWithQuery("Read (https://en.wikipedia.org/wiki/Foo_(bar))!")
        )
        assertEquals(
            "http://[::1]:8080/path?a=1",
            WebUrlHelpers.extractRawUrlWithQuery("local http://[::1]:8080/path?a=1")
        )
        assertNull(WebUrlHelpers.extractRawUrlWithQuery("contact user@example.com for help"))

        // Bounded percent decode preserves literal + and leaves malformed %ZZ / %2 intact
        assertEquals("a+b%ZZ%2", WebUrlHelpers.decodePercentBounded("a+b%ZZ%2", 5))

        // BrowserUrlExtractor pure-Kotlin helpers
        assertNull(WebUrlHelpers.sanitizeGoogleAppQueryCandidate("Search with Lens"))
        assertNull(WebUrlHelpers.sanitizeGoogleAppQueryCandidate("About 1,230 results"))
        assertNull(WebUrlHelpers.sanitizeGoogleAppQueryCandidate("line1\nline2"))
        assertEquals("bhagavad gita", WebUrlHelpers.sanitizeGoogleAppQueryCandidate("  bhagavad gita  "))
        assertTrue(WebUrlHelpers.shouldSkipWindowInspection("com.android.systemui", null))
        assertFalse(WebUrlHelpers.shouldSkipWindowInspection("com.android.systemui", "ChromeCustomTabActivity"))
        assertFalse(
            WebUrlHelpers.isBrowserChromePageMarker(
                viewId = "com.example:id/body",
                text = "Downloads",
                desc = null,
                inWebView = true,
                depth = 2
            )
        )
        assertTrue(
            WebUrlHelpers.isBrowserChromePageMarker(
                viewId = "com.android.chrome:id/ntp_content",
                text = null,
                desc = null,
                inWebView = true,
                depth = 10
            )
        )
        assertTrue(WebUrlHelpers.isImageSearchUrl("https://cdn.example.com/photo.jpg?w=800", includeDirectImageExtensions = true))
        assertFalse(WebUrlHelpers.isImageSearchUrl("https://images.google.evil.com/", includeDirectImageExtensions = false))
    }

    @Test
    fun webPolicyEngine_handlesMultiParamAndSchemelessAndSpacesInQuery() {
        val multi = engine.evaluate(
            WebPolicyRequest(
                rawUrlOrText = "https://redirect.example.org/?u=https://safe.com&u=https://pornhub.com"
            )
        )
        assertTrue(multi is WebPolicyDecision.BlockDomain)
        assertEquals(WebsiteCategory.ADULT, (multi as WebPolicyDecision.BlockDomain).category)

        val schemeless = engine.evaluate(
            WebPolicyRequest(rawUrlOrText = "www.google.co.in/url?q=https%3A%2F%2Ffmhy.net")
        )
        assertTrue(schemeless is WebPolicyDecision.BlockProhibitedMedia)

        val spacesInQuery = engine.evaluate(
            WebPolicyRequest(rawUrlOrText = "https://www.google.com/search?q=bhagavad gita")
        )
        assertTrue(spacesInQuery is WebPolicyDecision.SafeSearchRedirect)
    }
}
