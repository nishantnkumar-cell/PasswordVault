package dev.passwordvault.app.passkey

import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONArray

/**
 * Digital Asset Links (https://developers.google.com/digital-asset-links):
 * how a website says which Android apps may use passkeys for it. A passkey
 * provider must check this itself before it makes or uses a passkey for an
 * app: the app's package name and signing certificates are given by Android,
 * and the website must list them in
 * `https://<rpId>/.well-known/assetlinks.json` under the relation
 * [RELATION]. Nothing is trusted without that file.
 */
object AssetLinks {
    /** The relation Credential Manager uses for passkeys and saved logins. */
    const val RELATION = "delegate_permission/common.get_login_creds"
    private const val MAX_BYTES = 256 * 1024
    private const val TTL_MS = 10 * 60 * 1000L

    /** Uppercase hex without colons, so `ab:cd` and `ABCD` compare equal. */
    fun normalize(fingerprint: String): String = fingerprint.filter { it != ':' && !it.isWhitespace() }.uppercase()

    /**
     * Whether [json] (an assetlinks.json) lists [packageName] with every one
     * of the app's signing certificates ([certSha256], hex) for [RELATION].
     * A statement for other relations or other apps never counts; a damaged
     * file allows nothing.
     */
    fun allows(json: String, packageName: String, certSha256: Set<String>): Boolean {
        if (packageName.isEmpty() || certSha256.isEmpty()) return false
        val want = certSha256.map(::normalize).toSet()
        val list = try { JSONArray(json) } catch (e: Exception) { return false }
        for (i in 0 until list.length()) {
            val st = list.optJSONObject(i) ?: continue
            val relations = st.optJSONArray("relation") ?: continue
            if ((0 until relations.length()).none { relations.optString(it) == RELATION }) continue
            val target = st.optJSONObject("target") ?: continue
            if (target.optString("namespace") != "android_app" || target.optString("package_name") != packageName) continue
            val prints = target.optJSONArray("sha256_cert_fingerprints") ?: continue
            val have = (0 until prints.length()).map { normalize(prints.optString(it)) }.toSet()
            if (want.all { it in have }) return true
        }
        return false
    }

    /**
     * The text of a file under `https://<host>/.well-known/`, or null. HTTPS
     * only, redirects are not followed (the file must be on the host itself,
     * as the specifications require), 10 seconds, at most 256 KiB. Blocking:
     * call off the main thread.
     */
    fun fetchWellKnown(host: String, name: String): String? {
        if (host.isEmpty() || !host.all { it.isLetterOrDigit() || it == '.' || it == '-' }) return null
        val cached = cache[host to name]
        if (cached != null && System.currentTimeMillis() - cached.first < TTL_MS) return cached.second
        val text = try {
            val c = URL("https://$host/.well-known/$name").openConnection() as HttpURLConnection
            try {
                c.instanceFollowRedirects = false
                c.connectTimeout = 10_000
                c.readTimeout = 10_000
                c.requestMethod = "GET"
                if (c.responseCode != 200) null
                else c.inputStream.use { s ->
                    val out = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(8192)
                    while (true) {
                        val n = s.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        if (out.size() > MAX_BYTES) return null
                    }
                    out.toString(Charsets.UTF_8.name())
                }
            } finally {
                c.disconnect()
            }
        } catch (e: Exception) {
            null
        }
        cache[host to name] = System.currentTimeMillis() to text
        return text
    }

    private val cache = java.util.concurrent.ConcurrentHashMap<Pair<String, String>, Pair<Long, String?>>()

    /** Check an app against its website's file (fetches it). */
    fun verify(rpId: String, packageName: String, certSha256: Set<String>): Boolean =
        fetchWellKnown(rpId, "assetlinks.json")?.let { allows(it, packageName, certSha256) } == true
}
