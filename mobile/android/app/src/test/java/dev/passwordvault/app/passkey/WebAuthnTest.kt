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
        assertFalse(WebAuthn.mayUse("android:apk-key-hash:abc", "example.com"))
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

    @Test
    fun readsPrfAndLargeBlobRequests() {
        val get = """{"challenge":"AAEC","rpId":"example.com","extensions":{
            "prf":{"eval":{"first":"AQID"},"evalByCredential":{"BAUG":{"first":"Bwg","second":"CQo"}}},
            "largeBlob":{"read":true}}}"""
        val plain = WebAuthn.parseGetExtensions(get, byteArrayOf(1, 2, 3))
        assertTrue(plain.prf)
        assertArrayEquals(byteArrayOf(1, 2, 3), plain.prfFirst)
        assertEquals(null, plain.prfSecond)
        assertTrue(plain.blobRead)
        // The entry for this credential wins over the general one.
        val by = WebAuthn.parseGetExtensions(get, byteArrayOf(4, 5, 6))
        assertArrayEquals(byteArrayOf(7, 8), by.prfFirst)
        assertArrayEquals(byteArrayOf(9, 10), by.prfSecond)
        assertFalse(WebAuthn.parseGetExtensions("""{"challenge":"AA"}""", null).prf)

        val made = WebAuthn.parseCreateExtensions("""{"extensions":{"prf":{},"largeBlob":{"support":"preferred"}}}""")
        assertTrue(made.prf)
        assertTrue(made.blobSupport)
    }

    @Test
    fun answersExtensionsAsTheSpecificationPrescribes() {
        val ext = WebAuthn.Extensions(prf = true, prfFirst = byteArrayOf(1), blobRead = true)
        val r = WebAuthn.getResults(ext, byteArrayOf(1, 1) to byteArrayOf(2, 2), byteArrayOf(9), false)
        assertEquals("AQE", r.getJSONObject("prf").getJSONObject("results").getString("first"))
        assertEquals("AgI", r.getJSONObject("prf").getJSONObject("results").getString("second"))
        assertEquals("CQ", r.getJSONObject("largeBlob").getString("blob"))
        val w = WebAuthn.getResults(WebAuthn.Extensions(blobWrite = byteArrayOf(1)), null, null, true)
        assertTrue(w.getJSONObject("largeBlob").getBoolean("written"))
        assertFalse(w.has("prf"))
        val c = WebAuthn.createResults(WebAuthn.Extensions(prf = true, blobSupport = true), null)
        assertTrue(c.getJSONObject("prf").getBoolean("enabled"))
        assertTrue(c.getJSONObject("largeBlob").getBoolean("supported"))
        assertTrue(c.getJSONObject("credProps").getBoolean("rk"))
        // No extension asked, none answered but credProps.
        assertFalse(WebAuthn.createResults(WebAuthn.Extensions(), null).has("prf"))
    }
}
