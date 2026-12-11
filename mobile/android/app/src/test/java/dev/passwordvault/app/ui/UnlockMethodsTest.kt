package dev.passwordvault.app.ui

import dev.passwordvault.app.ui.settings.canRemoveSlot
import dev.passwordvault.app.ui.settings.importSummary
import dev.passwordvault.app.ui.settings.newPasswordProblem
import dev.passwordvault.app.ui.settings.recoveryCodeLines
import dev.passwordvault.app.ui.settings.slotName
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.vault_mobile.ImportResult
import uniffi.vault_mobile.SlotInfo

class UnlockMethodsTest {
    private val LONG = "x".repeat(10)
    private fun slot(factor: String, label: String = factor, id: String = factor) =
        SlotInfo(id, label, factor, true, null)

    @Test fun passwordRules() {
        assertEquals("Type your current master password.", newPasswordProblem("", LONG, LONG))
        assertEquals("Use at least 8 characters.", newPasswordProblem("old", "short", "short"))
        assertEquals("The two new passwords are different.", newPasswordProblem("old", LONG, LONG.dropLast(1) + "y"))
        assertNull(newPasswordProblem("old", LONG, LONG))
    }

    @Test fun lastPasswordCannotBeRemoved() {
        val one = listOf(slot("password"), slot("recovery code"))
        assertFalse(canRemoveSlot(one[0], one))
        assertTrue(canRemoveSlot(one[1], one))
        val two = listOf(slot("password", id = "a"), slot("password", id = "b"))
        assertTrue(canRemoveSlot(two[0], two))
    }

    @Test fun slotNameSkipsRepeatedKind() {
        assertEquals("Password", slotName(slot("password")))
        assertEquals("YubiKey", slotName(slot("security key", "YubiKey")))
    }

    @Test fun recoveryCodeIsSplitInPairs() {
        assertEquals("AAAA-BBBB\nCCCC-DDDD\nEEEE", recoveryCodeLines(listOf("AAAA", "BBBB", "CCCC", "DDDD", "EEEE").joinToString("-")))
    }

    @Test fun importSummaryMentionsSkipped() {
        assertEquals("Imported 1 item from the CSV file.", importSummary(ImportResult(1u, 0u, "CSV")))
        assertTrue(importSummary(ImportResult(3u, 2u, "Bitwarden")).contains("2 entries"))
        assertTrue(importSummary(ImportResult(3u, 1u, "Bitwarden")).contains("1 entry"))
    }
}
