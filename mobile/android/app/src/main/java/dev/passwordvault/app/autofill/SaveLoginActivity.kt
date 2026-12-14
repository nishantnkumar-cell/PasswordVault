package dev.passwordvault.app.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.passwordvault.app.VaultApp
import dev.passwordvault.app.data.VaultRepository
import dev.passwordvault.app.data.VaultState
import dev.passwordvault.app.ui.items.strongPassword
import dev.passwordvault.app.ui.theme.VaultTheme
import dev.passwordvault.app.ui.unlock.SecretField
import dev.passwordvault.app.ui.unlock.UnlockScreen
import kotlinx.coroutines.launch
import uniffi.vault_mobile.ItemEdit
import uniffi.vault_mobile.Kind
import uniffi.vault_mobile.TotpEdit
import uniffi.vault_mobile.UrlRecord

/**
 * "Save this login?": opened by Android after a login form was submitted in
 * another app or a browser (autofill save), or from the share sheet when the
 * user shares a page to Secret Vault. It never saves without the user pressing
 * Save, and shows the address it will be bound to. The vault is unlocked first.
 */
class SaveLoginActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val vault = (application as VaultApp).vault
        val setup = form() ?: return finish()
        setContent {
            VaultTheme(dynamicColor = vault.settings.dynamicColor) {
                val state by vault.state.collectAsStateWithLifecycle()
                if (state is VaultState.Locked) {
                    UnlockScreen(vault, state as VaultState.Locked)
                } else {
                    SaveSheet(vault, setup.first, setup.second, onDone = ::finish)
                }
            }
        }
    }

    /** The form to show and the host it is bound to, from the intent. */
    private fun form(): Pair<SaveForm, String?>? {
        if (intent.action == Intent.ACTION_SEND) {
            val text = intent.getStringExtra(Intent.EXTRA_TEXT)
            val form = formFromShared(text, intent.getStringExtra(Intent.EXTRA_SUBJECT), "") ?: return null
            return form to hostFromShared(text)
        }
        val draft = SaveDraft(
            username = intent.getStringExtra(EXTRA_USER).orEmpty(),
            password = intent.getStringExtra(EXTRA_SECRET).orEmpty(),
            webDomain = intent.getStringExtra(EXTRA_DOMAIN),
            packageName = intent.getStringExtra(EXTRA_PACKAGE).orEmpty(),
        )
        if (draft.password.isEmpty()) return null
        val label = runCatching {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(draft.packageName, 0)).toString()
        }.getOrNull()
        return formFromDraft(draft, label) to draft.webDomain?.lowercase()
    }

    companion object {
        private const val EXTRA_USER = "user"
        private const val EXTRA_SECRET = "secret"
        private const val EXTRA_DOMAIN = "domain"
        private const val EXTRA_PACKAGE = "package"

        fun intentSender(context: Context, d: SaveDraft): IntentSender {
            val intent = Intent(context, SaveLoginActivity::class.java)
                .putExtra(EXTRA_USER, d.username)
                .putExtra(EXTRA_SECRET, d.password)
                .putExtra(EXTRA_DOMAIN, d.webDomain)
                .putExtra(EXTRA_PACKAGE, d.packageName)
            // Immutable: nothing is added to it; it is cancelled once used.
            return PendingIntent.getActivity(
                context, d.hashCode(), intent,
                PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            ).intentSender
        }
    }
}

@Composable
private fun SaveSheet(vault: VaultRepository, start: SaveForm, host: String?, onDone: () -> Unit) {
    val scope = rememberCoroutineScope()
    val items by vault.items.collectAsStateWithLifecycle()
    var title by remember { mutableStateOf(start.title) }
    var url by remember { mutableStateOf(start.url) }
    var username by remember { mutableStateOf(start.username) }
    // From the share sheet there is nothing typed yet: offer a strong one.
    var secret by remember { mutableStateOf(start.secret.ifEmpty { strongPassword(vault.settings) }) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val logins = remember(items) { items.filter { it.kind == Kind.LOGIN } }
    val form = SaveForm(title, url, username, secret, start.note)
    val plan = remember(items, username, secret, host) { planSave(form, host, logins) { vault.item(it)?.password } }

    fun save() {
        busy = true
        error = null
        scope.launch {
            runCatching {
                if (plan is SavePlan.Update) {
                    val old = vault.item(plan.id) ?: throw IllegalStateException("That login no longer exists.")
                    vault.save(
                        plan.id,
                        ItemEdit(
                            kind = old.kind, title = old.title, username = old.username, password = secret,
                            urls = old.urls, totp = TotpEdit.Keep, card = old.card, identity = old.identity,
                            fields = old.fields, notes = old.notes,
                        ),
                    )
                } else {
                    vault.save(
                        null,
                        ItemEdit(
                            kind = Kind.LOGIN, title = title, username = username, password = secret,
                            urls = if (url.isBlank()) emptyList() else listOf(UrlRecord(url.trim(), false, false)),
                            totp = TotpEdit.Keep, card = null, identity = null, fields = emptyList(), notes = start.note,
                        ),
                    )
                }
            }.onSuccess { onDone() }.onFailure { error = it.message ?: "Could not save."; busy = false }
        }
    }

    if (plan == null) {
        // The same password is already saved for this account: nothing to ask.
        AlertDialog(
            onDismissRequest = onDone,
            title = { Text("Already saved") },
            text = { Text("This login is already in your vault with this password.") },
            confirmButton = { TextButton(onClick = onDone) { Text("OK") } },
        )
        return
    }
    val update = plan is SavePlan.Update
    Surface(Modifier.fillMaxWidth()) {
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(if (update) "Update the saved password?" else "Save this login?", style = MaterialTheme.typography.headlineSmall)
            if (update) {
                Text("A login for this account is already saved. Its password will be replaced; the old one stays in its history.")
            } else {
                OutlinedTextField(title, { title = it }, label = { Text("Name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    url, { url = it }, label = { Text("Website") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    supportingText = {
                        Text(if (url.isBlank()) "No website: it will not be offered anywhere automatically." else "It will be offered on this site only.")
                    },
                )
            }
            OutlinedTextField(username, { username = it }, label = { Text("Username") }, singleLine = true, enabled = !update, modifier = Modifier.fillMaxWidth())
            SecretField(secret, { secret = it }, "Password", Modifier.fillMaxWidth())
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            TextButton(enabled = !busy && secret.isNotEmpty() && (update || title.isNotBlank()), onClick = ::save) {
                Text(if (update) "Update password" else "Save login")
            }
            TextButton(enabled = !busy, onClick = onDone) { Text("Not now") }
        }
    }
}
