package dev.passwordvault.app.passkey

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AssetLinksTest {
    private val rel = "delegate_permission/common.get_login_creds"
    private val file = """[
      {"relation":["delegate_permission/common.handle_all_urls"],
       "target":{"namespace":"android_app","package_name":"com.other","sha256_cert_fingerprints":["AA:BB"]}},
      {"relation":["$rel"],
       "target":{"namespace":"android_app","package_name":"com.example.app","sha256_cert_fingerprints":["aa:bb:cc","DD:EE"]}}
    ]"""

    @Test
    fun listsTheAppWithItsCertificate() {
        assertTrue(AssetLinks.allows(file, "com.example.app", setOf("AA:BB:CC")))
        assertTrue(AssetLinks.allows(file, "com.example.app", setOf("DDEE", "aabbcc")))
    }

    @Test
    fun refusesOtherAppsRelationsAndCertificates() {
        assertFalse(AssetLinks.allows(file, "com.other", setOf("AA:BB")))
        assertFalse(AssetLinks.allows(file, "com.example.app", setOf("00:11")))
        // Every signing certificate of the app must be listed.
        assertFalse(AssetLinks.allows(file, "com.example.app", setOf("AA:BB:CC", "00:11")))
        assertFalse(AssetLinks.allows(file, "com.example.app", emptySet()))
        assertFalse(AssetLinks.allows(file, "", setOf("AA:BB:CC")))
        assertFalse(AssetLinks.allows("not json", "com.example.app", setOf("AA:BB:CC")))
        assertFalse(AssetLinks.allows("{}", "com.example.app", setOf("AA:BB:CC")))
    }

    @Test
    fun wontFetchOddHosts() {
        assertTrue(AssetLinks.fetchWellKnown("exa mple.com/x", "assetlinks.json") == null)
        assertTrue(AssetLinks.fetchWellKnown("", "assetlinks.json") == null)
    }
}
