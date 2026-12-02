package dev.passwordvault.app.passkey

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * The WebAuthn JSON that Android's Credential Manager passes to a passkey
 * provider and expects back (the W3C `PublicKeyCredentialCreationOptionsJSON`,
 * `RegistrationResponseJSON` and their sign-in counterparts). Pure functions,
 * tested on the JVM.
 */
object WebAuthn {
    const val ES256 = -7

    fun b64(bytes: ByteArray): String = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Base64url, with or without padding (some sites send standard Base64). */
    fun unb64(text: String): ByteArray =
        java.util.Base64.getUrlDecoder().decode(text.trimEnd('=').replace('+', '-').replace('/', '_'))

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    /** What a website asks for when it makes a passkey. */
    data class Create(
        val rpId: String,
        val challenge: ByteArray,
        val userHandle: ByteArray,
        val userName: String,
        val displayName: String,
        val exclude: List<ByteArray>,
        val es256: Boolean,
    )

    /** What a website asks for when it signs in with a passkey. */
    data class Get(val rpId: String, val challenge: ByteArray, val allow: List<ByteArray>)

    private fun ids(list: JSONArray?): List<ByteArray> =
        (0 until (list?.length() ?: 0)).map { unb64(list!!.getJSONObject(it).getString("id")) }

    /** `rp.id` may be left out; then it is the page's or app's own host. */
    fun parseCreate(json: String, fallbackRp: String?): Create {
        val o = JSONObject(json)
        val rp = o.getJSONObject("rp")
        val user = o.getJSONObject("user")
        val params = o.optJSONArray("pubKeyCredParams")
        val es256 = (0 until (params?.length() ?: 0)).any { params!!.getJSONObject(it).optInt("alg") == ES256 }
        return Create(
            rpId = rp.optString("id").ifEmpty { fallbackRp ?: throw IllegalArgumentException("no website") },
            challenge = unb64(o.getString("challenge")),
            userHandle = unb64(user.getString("id")),
            userName = user.optString("name"),
            displayName = user.optString("displayName"),
            exclude = ids(o.optJSONArray("excludeCredentials")),
            es256 = es256,
        )
    }

    fun parseGet(json: String, fallbackRp: String?): Get {
        val o = JSONObject(json)
        return Get(
            rpId = o.optString("rpId").ifEmpty { fallbackRp ?: throw IllegalArgumentException("no website") },
            challenge = unb64(o.getString("challenge")),
            allow = ids(o.optJSONArray("allowCredentials")),
        )
    }

    /** `clientDataJSON` for a caller that did not build its own (an app, not a browser). */
    fun clientData(type: String, challenge: ByteArray, origin: String): ByteArray =
        JSONObject()
            .put("type", type)
            .put("challenge", b64(challenge))
            .put("origin", origin)
            .put("crossOrigin", false)
            .toString()
            .toByteArray()

    /** The host of an `https://` origin, or null. */
    fun hostOf(origin: String?): String? =
        origin?.takeIf { it.startsWith("https://") }?.removePrefix("https://")?.substringBefore('/')?.substringBefore(':')
            ?.lowercase()?.takeIf { it.isNotEmpty() }

    /**
     * Whether a web page at [origin] may use passkeys for [rpId]: its own host
     * or a parent domain of it. App origins (`android:apk-key-hash:...`) are
     * checked by the website itself, which lists the apps it accepts.
     */
    fun mayUse(origin: String, rpId: String): Boolean {
        if (origin.startsWith("android:apk-key-hash:")) return true
        val host = hostOf(origin) ?: return false
        val rp = rpId.lowercase()
        return host == rp || (host.endsWith(".$rp") && rp.contains('.'))
    }

    fun registrationJson(
        credentialId: ByteArray,
        clientDataJson: ByteArray,
        attestationObject: ByteArray,
        authenticatorData: ByteArray,
        publicKey: ByteArray,
    ): String {
        val id = b64(credentialId)
        return JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put(
                "response",
                JSONObject()
                    .put("clientDataJSON", b64(clientDataJson))
                    .put("attestationObject", b64(attestationObject))
                    .put("authenticatorData", b64(authenticatorData))
                    .put("publicKey", b64(publicKey))
                    .put("publicKeyAlgorithm", ES256)
                    .put("transports", JSONArray().put("internal").put("hybrid")),
            )
            .put("clientExtensionResults", JSONObject().put("credProps", JSONObject().put("rk", true)))
            .toString()
    }

    fun assertionJson(
        credentialId: ByteArray,
        clientDataJson: ByteArray,
        authenticatorData: ByteArray,
        signature: ByteArray,
        userHandle: ByteArray,
    ): String {
        val id = b64(credentialId)
        return JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put(
                "response",
                JSONObject()
                    .put("clientDataJSON", b64(clientDataJson))
                    .put("authenticatorData", b64(authenticatorData))
                    .put("signature", b64(signature))
                    .put("userHandle", b64(userHandle)),
            )
            .put("clientExtensionResults", JSONObject())
            .toString()
    }
}
