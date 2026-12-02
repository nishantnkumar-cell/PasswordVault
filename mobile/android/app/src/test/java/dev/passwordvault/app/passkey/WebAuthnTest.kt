package dev.passwordvault.app.passkey

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WebAuthnTest {
    private val create = """
        {"rp":{"id":"example.com","name":"Example"},
         "user":{"id":"dXNlci0x","name":"alex@example.com","displayName":"Alex Example"},
         "challenge":"AAECAw","pubKeyCredParams":[{"type":"public-key","alg":-257},{"type":"public-key","alg":-7}],
         "excludeCredentials":[{"type":"public-key","id":"AQID"}]}
    """.trimIndent()

    @Test
    fun readsWhatAWebsiteAsksToMake() {
        val c = WebAuthn.parseCreate(create, null)
        assertEquals("example.com", c.rpId)
        assertArrayEquals("user-1".toByteArray(), c.userHandle)
        assertEquals("alex@example.com", c.userName)
        assertArrayEquals(byteArrayOf(0, 1, 2, 3), c.challenge)
        assertEquals(1, c.exclude.size)
        assertTrue(c.es256)
        // No rp.id: the page's own host.
        val noRp = create.replace("\"id\":\"example.com\",", "")
        assertEquals("login.example.com", WebAuthn.parseCreate(noRp, "login.example.com").rpId)
    }

    @Test
    fun readsASignIn() {
        val g = WebAuthn.parseGet("""{"challenge":"AAECAw","rpId":"example.com","allowCredentials":[{"type":"public-key","id":"AQID"}]}""", null)
        assertEquals("example.com", g.rpId)
        assertArrayEquals(byteArrayOf(1, 2, 3), g.allow.single())
    }

    @Test
    fun aPageMayUseOnlyItsOwnSite() {
        assertTrue(WebAuthn.mayUse("https://example.com", "example.com"))
        assertTrue(WebAuthn.mayUse("https://login.example.com", "example.com"))
        assertFalse(WebAuthn.mayUse("https://example.com.evil.test", "example.com"))
        assertFalse(WebAuthn.mayUse("https://badexample.com", "example.com"))
        assertFalse(WebAuthn.mayUse("http://example.com", "example.com"))
        assertFalse(WebAuthn.mayUse("https://example.com", "com"))
        // An app: the website checks which apps it accepts.
        assertTrue(WebAuthn.mayUse("android:apk-key-hash:abc", "example.com"))
    }

    @Test
    fun buildsTheAnswers() {
        val client = WebAuthn.clientData("webauthn.get", byteArrayOf(0, 1, 2, 3), "https://example.com")
        val parsed = JSONObject(String(client))
        assertEquals("AAECAw", parsed.getString("challenge"))
        assertEquals("https://example.com", parsed.getString("origin"))
        val json = JSONObject(WebAuthn.assertionJson(byteArrayOf(1, 2, 3), client, byteArrayOf(9), byteArrayOf(8), "u".toByteArray()))
        assertEquals("AQID", json.getString("id"))
        assertEquals("dQ", json.getJSONObject("response").getString("userHandle"))
        val reg = JSONObject(WebAuthn.registrationJson(byteArrayOf(1), client, byteArrayOf(2), byteArrayOf(3), byteArrayOf(4)))
        assertEquals(-7, reg.getJSONObject("response").getInt("publicKeyAlgorithm"))
    }
}
