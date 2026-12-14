package dev.passwordvault.app.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.vault_mobile.ItemSummary
import uniffi.vault_mobile.Kind

class SaveAndOtpTest {
    private fun login(id: String, host: String?, user: String) =
        ItemSummary(id, Kind.LOGIN, "t", user, false, false, host, 0uL)

    // ---- one-time code fields ---------------------------------------------------

    @Test fun otpFieldsAreRecognisedFromTheirOwnLabels() {
        assertTrue(looksLikeOtpField(listOf("smsotpcode"), ""))
        assertTrue(looksLikeOtpField(emptyList(), "otp_input"))
        assertTrue(looksLikeOtpField(emptyList(), "totp"))
        assertTrue(looksLikeOtpField(emptyList(), "enter your verification code"))
        assertTrue(looksLikeOtpField(emptyList(), "two-factor 2fa"))
    }

    @Test fun ordinaryFieldsAreNotOtpFields() {
        assertFalse(looksLikeOtpField(emptyList(), "postcode"))
        assertFalse(looksLikeOtpField(emptyList(), "username"))
        assertFalse(looksLikeOtpField(listOf("username"), "email"))
        assertFalse(looksLikeOtpField(emptyList(), "zip code"))
    }

    @Test fun aCodeOnTheLoginFramesPageIsFilled() {
        val fields = listOf(
            FieldCandidate("u", "example.com", secret = false, user = true),
            FieldCandidate("p", "example.com", secret = true, user = false),
            FieldCandidate("c", "example.com", secret = false, user = false, otp = true),
        )
        assertEquals(ChosenFields("u", "p", "example.com", "c"), chooseFields(fields))
    }

    @Test fun aCodeInAnotherFramesIsLeftOut() {
        val fields = listOf(
            FieldCandidate("u", "example.com", secret = false, user = true),
            FieldCandidate("p", "example.com", secret = true, user = false),
            FieldCandidate("c", "ads.example.net", secret = false, user = false, otp = true),
        )
        assertEquals(ChosenFields("u", "p", "example.com", null), chooseFields(fields))
    }

    @Test fun aCodeOnlyPageUsesItsOwnDomain() {
        val c = chooseFields(listOf(FieldCandidate("c", "example.com", secret = false, user = false, otp = true)))
        assertEquals(ChosenFields<String>(null, null, "example.com", "c"), c)
    }

    // ---- saving ---------------------------------------------------------------------

    @Test fun sharedTextGivesTheHostAndATitle() {
        val f = formFromShared("Example Shop https://www.example.com/cart?id=3", "Example Shop", "gen")!!
        assertEquals("https://www.example.com", f.url)
        assertEquals("Example Shop", f.title)
        assertEquals("gen", f.secret)
        assertEquals("", f.username)
    }

    @Test fun aSubjectThatIsAnAddressIsNotATitle() {
        val f = formFromShared("https://www.example.com/", "https://www.example.com/", "g")!!
        assertEquals("example.com", f.title)
    }

    @Test fun plainHttpAndNonAddressesAreNotOffered() {
        assertNull(hostFromShared("http://example.com/"))
        assertNull(hostFromShared("just some words"))
        assertNull(hostFromShared("https://localhost/"))
        assertNull(formFromShared("no address here", null, "g"))
    }

    @Test fun aWebLoginIsBoundToItsHostAnAppLoginToNothing() {
        val web = formFromDraft(SaveDraft("alex", "pw1", "Login.Example.com", "org.example.browser"), null)
        assertEquals("https://login.example.com", web.url)
        val app = formFromDraft(SaveDraft("alex", "pw1", null, "org.example.app"), "Example")
        assertEquals("", app.url)
        assertEquals("Example", app.title)
        assertTrue(app.note.contains("org.example.app"))
    }

    @Test fun planUpdatesTheSameAccountAndSkipsTheSamePassword() {
        val existing = listOf(login("1", "example.com", "alex"), login("2", "other.example.org", "alex"))
        val form = SaveForm("t", "https://example.com", "Alex", "new", "")
        assertEquals(SavePlan.Update("1"), planSave(form, "example.com", existing) { "old" })
        assertNull(planSave(form, "example.com", existing) { "new" })
        assertEquals(SavePlan.New, planSave(form.copy(username = "sam"), "example.com", existing) { "old" })
        assertEquals(SavePlan.New, planSave(form, "unknown.example", existing) { "old" })
    }

    @Test fun aShareWithoutAnAccountNeverUpdates() {
        val existing = listOf(login("1", "example.com", ""))
        val form = SaveForm("t", "https://example.com", "", "generated", "")
        assertEquals(SavePlan.New, planSave(form, "example.com", existing) { "old" })
    }
}
