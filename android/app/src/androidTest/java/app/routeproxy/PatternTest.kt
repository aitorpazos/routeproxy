package app.routeproxy

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PatternTest {
    @Test fun wildcardUsesTorOnlyAndProtectsUnmatchedOnion() {
        Native.initialize(InstrumentationRegistry.getInstrumentation().targetContext)
        val rule = DomainRule.create("*.onion", "", false)
        val text = Setup.tor(Profile.DEFAULT, "eos_tor", rule, "9050")
        assertEquals("eos_tor", Native.preview(text, "service.onion"))
        assertEquals("eos_tor", Native.preview(text, "a.b.ONION."))
        assertEquals("local", Native.preview(text, "notonion.example"))
        assertTrue(Native.preview(Profile.DEFAULT, "service.onion").startsWith("!"))
        assertFalse(text.contains("cloudflare"))
        assertTrue(Native.validate(Setup.tor(Profile.DEFAULT, "tor", rule, "1080")).startsWith("!"))
    }
    @Test fun userRegexRoundTripsThroughNativePreview() {
        Native.initialize(InstrumentationRegistry.getInstrumentation().targetContext)
        val pattern = "^api[0-9]+\\.example\\.org$"
        val rule = DomainRule.create(pattern,"api3.example.org",true)
        val text = rule.append(Profile.DEFAULT + "\n[exits.other]\nkind='direct'\ndns='system'\n", "other")
        assertEquals("other",Native.preview(text,rule.sample))
        assertEquals("local", Native.preview(text,"api.example.org"))
        assertTrue(Native.validate(DomainRule.create("[", "example.org",true).append(Profile.DEFAULT,"local")).startsWith("!"))
        assertThrows(IllegalArgumentException::class.java) { DomainRule.create("abc\n[[rules]]", "example.org", true) }
        assertThrows(IllegalArgumentException::class.java) { DomainRule.create("*.test", "", true) }
    }
}
