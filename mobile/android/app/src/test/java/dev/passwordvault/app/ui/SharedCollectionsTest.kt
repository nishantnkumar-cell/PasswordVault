package dev.passwordvault.app.ui

import dev.passwordvault.app.ui.settings.liveSyncLabel
import dev.passwordvault.app.ui.settings.looksLikeInvite
import dev.passwordvault.app.ui.settings.sharedLine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.vault_mobile.MemberView
import uniffi.vault_mobile.SharedInfo

class SharedCollectionsTest {
    private fun info(owner: Boolean = false, error: String? = null, items: UInt = 2u) = SharedInfo(
        "ab", "Family", owner,
        listOf(MemberView("Alex Example", "1111"), MemberView("Sam Example", "2222")),
        items, error, null, "https://sync.example.test",
    )

    @Test fun lineSaysWhoAndHowMany() {
        assertEquals("Member · 2 people · 2 items", sharedLine(info()))
        assertEquals("You made it · 2 people · 1 item", sharedLine(info(owner = true, items = 1u)))
    }

    @Test fun lineShowsAProblemInstead() {
        val msg = "You are no longer a member of this shared collection."
        assertEquals(msg, sharedLine(info(error = msg)))
    }

    @Test fun intervalLabels() {
        assertEquals("Only when I sync", liveSyncLabel(0))
        assertEquals("30 seconds", liveSyncLabel(30))
        assertEquals("1 minute", liveSyncLabel(60))
        assertEquals("5 minutes", liveSyncLabel(300))
    }

    @Test fun inviteLinksAreRecognised() {
        assertTrue(looksLikeInvite("https://sync.example.test/join#s1.abc.def"))
        assertFalse(looksLikeInvite("https://sync.example.test/join#v1.abc.def"))
    }
}
