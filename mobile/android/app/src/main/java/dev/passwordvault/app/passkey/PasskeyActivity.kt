package dev.passwordvault.app.passkey

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import dev.passwordvault.app.VaultApp
import dev.passwordvault.app.data.VaultState
import dev.passwordvault.app.ui.theme.VaultTheme
import dev.passwordvault.app.ui.unlock.UnlockScreen
import kotlinx.coroutines.launch

/**
 * Asks the user, then makes a passkey or signs in with one, for Android's
 * Credential Manager. Unlocking here (fingerprint or master password) is the
 * check that the user is who they say, so the website is told so.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyActivity : FragmentActivity() {
    private val vault get() = (application as VaultApp).vault

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val wasOpen = vault.isUnlocked
        setContent {
            VaultTheme(dynamicColor = vault.settings.dynamicColor) {
                val state by vault.state.collectAsStateWithLifecycle()
                if (state is VaultState.Locked) {
                    UnlockScreen(vault, state as VaultState.Locked)
                } else {
                    when (intent.action) {
                        ACTION_UNLOCK -> LaunchedEffect(Unit) { answerUnlock() }
                        ACTION_CREATE -> Create(verified = !wasOpen)
                        ACTION_GET -> LaunchedEffect(Unit) { answerGet(verified = !wasOpen) }
                        else -> LaunchedEffect(Unit) { cancel() }
                    }
                }
            }
        }
    }

    // ---- unlock, then list the passkeys -------------------------------------

    private fun answerUnlock() {
        val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: return cancel()
        val result = Intent()
        PendingIntentHandler.setBeginGetCredentialResponse(result, PasskeyProviderService.entries(this, vault, request))
        setResult(RESULT_OK, result)
        finish()
    }

    // ---- sign in ---------------------------------------------------------------

    private fun answerGet(verified: Boolean) {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return cancel()
        val item = intent.getStringExtra(EXTRA_ITEM) ?: return cancel()
        val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull() ?: return cancel()
        lifecycleScope.launch {
            try {
                val origin = originOf(request.callingAppInfo, option.requestData.getString(ORIGIN_KEY))
                val get = WebAuthn.parseGet(option.requestJson, WebAuthn.hostOf(origin))
                authorize(request.callingAppInfo, origin, get.rpId)
                val given = option.clientDataHash.takeIf { request.callingAppInfo.isOriginPopulated() }
                val clientData = clientDataFor(given, "webauthn.get", get.challenge, origin)
                val hash = given ?: WebAuthn.sha256(clientData)
                val signed = vault.signPasskey(item, get.rpId, hash, verified)
                val ext = WebAuthn.parseGetExtensions(option.requestJson, signed.credentialId)
                val prf = if (ext.prf && ext.prfFirst != null) {
                    vault.passkeyPrf(item, get.rpId, ext.prfFirst, ext.prfSecond).let { it.first to it.second }
                } else null
                var blob: ByteArray? = null
                var written = false
                if (ext.blobRead) blob = vault.passkeyLargeBlob(item, get.rpId)
                ext.blobWrite?.let { w ->
                    written = runCatching { vault.setPasskeyLargeBlob(item, get.rpId, w) }.isSuccess
                }
                val results = WebAuthn.getResults(ext, prf, blob, written)
                val json = WebAuthn.assertionJson(
                    signed.credentialId, clientData, signed.authenticatorData, signed.signature, signed.userHandle, results,
                )
                val result = Intent()
                PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(json)))
                setResult(RESULT_OK, result)
                finish()
            } catch (e: Exception) {
                val result = Intent()
                PendingIntentHandler.setGetCredentialException(result, androidx.credentials.exceptions.GetCredentialUnknownException(e.message))
                setResult(RESULT_OK, result)
                finish()
            }
        }
    }

    // ---- make a passkey --------------------------------------------------------

    @Composable
    private fun Create(verified: Boolean) {
        val request = remember { PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) }
        val call = request?.callingRequest as? CreatePublicKeyCredentialRequest
        val scope = rememberCoroutineScope()
        var error by remember { mutableStateOf<String?>(null) }
        var busy by remember { mutableStateOf(false) }
        val parsed = remember {
            runCatching {
                val origin = originOf(request!!.callingAppInfo, call!!.origin)
                origin to WebAuthn.parseCreate(call.requestJson, WebAuthn.hostOf(origin))
            }
        }
        if (call == null || parsed.isFailure) {
            LaunchedEffect(Unit) { cancel() }
            return
        }
        val (origin, create) = parsed.getOrThrow()
        Surface(Modifier.fillMaxSize()) {
            Column(
                Modifier.fillMaxSize().padding(28.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Icon(Icons.Outlined.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text("Save a passkey for ${create.rpId}?", style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
                Text(
                    (if (create.userName.isNotEmpty()) "For ${create.userName}. " else "") + "It is kept in your vault and syncs with it.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center) }
                Spacer(Modifier.height(8.dp))
                Button(
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth().height(56.dp),
                    onClick = {
                        busy = true
                        scope.launch {
                            val given = call.clientDataHash.takeIf { request!!.callingAppInfo.isOriginPopulated() }
                            runCatching { make(request!!.callingAppInfo, origin, create, call.requestJson, given, verified) }
                                .onFailure { error = it.message; busy = false }
                        }
                    },
                ) { Text("Save passkey") }
                TextButton(onClick = ::cancel) { Text("Cancel") }
            }
        }
    }

    private suspend fun make(
        callingApp: CallingAppInfo,
        origin: String,
        create: WebAuthn.Create,
        requestJson: String,
        clientDataHash: ByteArray?,
        verified: Boolean,
    ) {
        require(create.es256) { "This website asks for a kind of passkey Secret Vault can't make." }
        authorize(callingApp, origin, create.rpId)
        val clientData = clientDataFor(clientDataHash, "webauthn.create", create.challenge, origin)
        // The hash the website checks: the browser's, or that of the JSON built here.
        val made = vault.createPasskey(create.rpId, create.userHandle, create.userName, create.displayName, create.exclude, verified)
        val ext = WebAuthn.parseCreateExtensions(requestJson)
        val prf = if (ext.prf && ext.prfFirst != null) {
            vault.passkeyPrf(made.itemId, create.rpId, ext.prfFirst, ext.prfSecond).let { it.first to it.second }
        } else null
        val json = WebAuthn.registrationJson(
            made.credentialId, clientData, made.attestationObject, made.authenticatorData, made.publicKey,
            WebAuthn.createResults(ext, prf),
        )
        val result = Intent()
        PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(json))
        setResult(RESULT_OK, result)
        finish()
    }

    // ---- helpers ---------------------------------------------------------------

    /**
     * The caller's origin: the web page's, as a browser reports it, or the
     * app's own (`android:apk-key-hash:` and its signing certificate's SHA-256).
     */
    private fun originOf(app: CallingAppInfo, reported: String?): String {
        // A browser is trusted to name a page's origin only if it is on the
        // list of privileged apps (Google's, bundled; a debug build trusts
        // any caller Android lets set an origin, for testing).
        if (app.isOriginPopulated() && !reported.isNullOrEmpty()) {
            val debuggable = (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val allowed = runCatching { app.getOrigin(privilegedApps()) }.getOrNull()
            if (allowed != null) return allowed.trimEnd('/')
            if (debuggable) return reported.trimEnd('/')
            throw IllegalStateException("This browser is not on the list of apps trusted to name a website.")
        }
        return "android:apk-key-hash:" + WebAuthn.b64(WebAuthn.sha256(signerCerts(app).first()))
    }

    private fun privilegedApps(): String =
        resources.openRawResource(dev.passwordvault.app.R.raw.privileged_apps).bufferedReader().use { it.readText() }

    private fun signerCerts(app: CallingAppInfo): List<ByteArray> {
        val certs = app.signingInfo.apkContentsSigners.map { it.toByteArray() }
        if (certs.isEmpty()) throw IllegalStateException("The app asking has no signature.")
        return certs
    }

    /**
     * Whether the caller may use passkeys for [rpId]: its own page or a
     * parent domain; an app that the website's `assetlinks.json` lists; a
     * page from another site that the website's `.well-known/webauthn`
     * lists (related origin requests, at most five domain labels).
     */
    private suspend fun authorize(app: CallingAppInfo, origin: String, rpId: String) {
        if (origin.startsWith("android:apk-key-hash:")) {
            val certs = signerCerts(app).map { c ->
                WebAuthn.sha256(c).joinToString(":") { "%02X".format(it) }
            }.toSet()
            val ok = withContext(Dispatchers.IO) { AssetLinks.verify(rpId, app.packageName, certs) }
            check(ok) { "$rpId does not list this app (its assetlinks.json must name it)." }
        } else if (!WebAuthn.mayUse(origin, rpId)) {
            val doc = withContext(Dispatchers.IO) { AssetLinks.fetchWellKnown(rpId, "webauthn") }
            check(doc != null && uniffi.vault_mobile.relatedOriginAllowed(origin, rpId, doc)) {
                "This page may not use passkeys for $rpId."
            }
        }
    }

    /**
     * A browser builds `clientDataJSON` itself and passes only its hash; the
     * response's copy is then a stand-in the browser replaces. For an app,
     * build it here.
     */
    private fun clientDataFor(hash: ByteArray?, type: String, challenge: ByteArray, origin: String): ByteArray =
        if (hash != null) "{}".toByteArray() else WebAuthn.clientData(type, challenge, origin)

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }

    companion object {
        const val ACTION_CREATE = "dev.passwordvault.app.passkey.CREATE"
        const val ACTION_GET = "dev.passwordvault.app.passkey.GET"
        const val ACTION_UNLOCK = "dev.passwordvault.app.passkey.UNLOCK"
        const val EXTRA_ITEM = "item"
        /** Where a browser's `GetPublicKeyCredentialOption` carries the page's origin. */
        private const val ORIGIN_KEY = "androidx.credentials.BUNDLE_KEY_REQUEST_ORIGIN"
    }
}
