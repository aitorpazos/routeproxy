package app.routeproxy

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class IrohSetupTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private fun peer(): String {
        Native.initialize(context)
        return Native.requireSuccess(Native.peerId(java.io.File(context.cacheDir, "test-exit").absolutePath))
    }

    @Test fun directRouteAndSecondDomainRetainExistingPolicy() {
        val id = peer()
        val original = Profile.DEFAULT + "\n# Keep this note\n"
        val first = Native.requireSuccess(Native.addIroh(original, id, "home.test", "192.0.2.15:35410"))
        assertTrue(first.contains("# Keep this note"))
        assertTrue(first.contains("192.0.2.15:35410"))
        assertTrue(first.contains("[peer.direct]"))
        assertFalse(first.contains("discovery = true"))
        val second = Native.requireSuccess(Native.addIroh(first, id, "lab.test", ""))
        assertEquals("peer_${id.take(12)}", Native.preview(second,"git.home.test"))
        assertEquals(Native.preview(second,"lab.test"), Native.preview(second,"git.home.test"))
        assertEquals("local",Native.preview(second,"nothome.test"))
        assertFalse(Native.validate(second).startsWith("!"))
    }

    @Test fun rejectsIncompleteOrConflictingPairings() {
        val id = peer()
        val base = Profile.DEFAULT
        for (invalid in listOf("", "0.0.0.0:35410", "127.0.0.1:99", "192.0.2.8:0", "example.test:80", "bad\n[[rules]]")) {
            assertTrue(Native.addIroh(base, id, "home.test", invalid).startsWith("!"))
        }
        val valid = Native.requireSuccess(Native.addIroh(base, id, "home.test", "[2001:db8::1]:35410"))
        assertTrue(Native.addIroh(valid,id,"other.test","192.0.2.9:35410").startsWith("!"))
        assertTrue(Native.addIroh(base, "bad", "home.test", "192.0.2.9:35410").startsWith("!"))
        val shadow = base + "\n[[rules]]\nsuffix='test'\nexit='local'\n"
        assertTrue(Native.addIroh(shadow,id,"home.test","192.0.2.9:35410").startsWith("!"))
        val relay = base + "\n[peer]\nrelay='https://relay.example.org'\nrelay_only=true\n"
        assertFalse(Native.addIroh(relay,id,"home.test","").startsWith("!"))
        assertTrue(Native.addIroh(relay,id,"home.test","192.0.2.9:35410").startsWith("!"))
    }
}
