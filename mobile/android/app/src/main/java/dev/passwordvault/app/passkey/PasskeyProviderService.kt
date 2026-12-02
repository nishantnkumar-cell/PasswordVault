package dev.passwordvault.app.passkey

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import dev.passwordvault.app.VaultApp

/**
 * Secret Vault as a passkey provider in Android's Credential Manager
 * (Android 14 and later). Android asks here first, without showing anything:
 * this offers "Save in Secret Vault" for a new passkey, and the saved
 * passkeys (or "Unlock Secret Vault" while locked) for a sign-in. Choosing one
 * opens [PasskeyActivity], which asks the user and answers.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyProviderService : CredentialProviderService() {
    private val vault get() = (application as VaultApp).vault

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request !is BeginCreatePublicKeyCredentialRequest) {
            callback.onError(CreateCredentialUnknownException("Secret Vault keeps passkeys only."))
            return
        }
        val entry = CreateEntry.Builder("Secret Vault", pending(PasskeyActivity.ACTION_CREATE, 1))
            .setDescription("Keep the passkey in your vault. It syncs with it.")
            .build()
        callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        try {
            callback.onResult(entries(this, vault, request))
        } catch (e: Exception) {
            callback.onError(GetCredentialUnknownException(e.message))
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // Secret Vault keeps no sign-in state for apps.
        callback.onResult(null)
    }

    private fun pending(action: String, code: Int, extra: String? = null): PendingIntent =
        pendingIntent(this, action, code, extra)

    companion object {
        fun pendingIntent(context: android.content.Context, action: String, code: Int, item: String? = null): PendingIntent {
            val intent = Intent(context, PasskeyActivity::class.java).setAction(action)
            if (item != null) intent.putExtra(PasskeyActivity.EXTRA_ITEM, item)
            // Mutable: Android adds the request to the intent.
            return PendingIntent.getActivity(context, code, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }

        /**
         * The answer to a sign-in's first question: each saved passkey for the
         * website, or, while the vault is locked, a way to unlock it.
         */
        fun entries(context: android.content.Context, vault: dev.passwordvault.app.data.VaultRepository, request: BeginGetCredentialRequest): BeginGetCredentialResponse {
            val out = BeginGetCredentialResponse.Builder()
            if (!vault.isUnlocked) {
                out.addAuthenticationAction(
                    AuthenticationAction("Unlock Secret Vault", pendingIntent(context, PasskeyActivity.ACTION_UNLOCK, 2)),
                )
                return out.build()
            }
            val list = mutableListOf<CredentialEntry>()
            for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
                val get = runCatching { WebAuthn.parseGet(option.requestJson, null) }.getOrNull() ?: continue
                for (p in vault.passkeysFor(get.rpId, get.allow)) {
                    val code = p.itemId.hashCode()
                    list += PublicKeyCredentialEntry.Builder(
                        context,
                        p.userName.ifEmpty { p.rpId },
                        pendingIntent(context, PasskeyActivity.ACTION_GET, code, p.itemId),
                        option,
                    ).setDisplayName("Secret Vault").build()
                }
            }
            return out.setCredentialEntries(list).build()
        }
    }
}
