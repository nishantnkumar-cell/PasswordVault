package dev.passwordvault.app.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.passwordvault.app.data.VaultRepository
import dev.passwordvault.app.ui.components.SecureClipboard
import dev.passwordvault.app.ui.unlock.SecretField
import dev.passwordvault.app.ui.unlock.findActivity
import kotlinx.coroutines.launch
import uniffi.vault_mobile.SlotInfo

/** The shortest master password the core accepts (`check_new_password` in vault-mobile). */
const val MIN_PASSWORD_CHARS = 8

/** A message for the first thing wrong with a new password, or null when it can be used. */
fun newPasswordProblem(current: String, new: String, repeated: String): String? = when {
    current.isEmpty() -> "Type your current master password."
    new.codePointCount(0, new.length) < MIN_PASSWORD_CHARS -> "Use at least $MIN_PASSWORD_CHARS characters."
    new != repeated -> "The two new passwords are different."
    else -> null
}

/** Whether the slot may be removed: the last password-only method is how a phone unlocks. */
fun canRemoveSlot(slot: SlotInfo, all: List<SlotInfo>): Boolean =
    slot.factor != "password" || all.count { it.factor == "password" } > 1

/** A recovery code in lines of two groups, easier to copy onto paper. */
fun recoveryCodeLines(code: String): String = code.split("-").chunked(2).joinToString("\n") { it.joinToString("-") }

/** Which unlock-method dialog is open. */
sealed interface UnlockDialog {
    data object ChangePassword : UnlockDialog
    data object NewCode : UnlockDialog
    data object RevokeOthers : UnlockDialog
    data class Remove(val slot: SlotInfo) : UnlockDialog
    data class ShowCode(val code: String, val title: String) : UnlockDialog
}

@Composable
fun UnlockDialogs(vault: VaultRepository, dialog: UnlockDialog?, onClose: (String?) -> Unit, show: (UnlockDialog) -> Unit) {
    when (dialog) {
        null -> {}
        UnlockDialog.ChangePassword -> ChangePasswordDialog(vault) { onClose(if (it) "Master password changed." else null) }
        UnlockDialog.NewCode -> Busy(
            title = "Make a new recovery code?",
            body = "Your current recovery code stops working. The new one is shown once.",
            action = "Make new code",
            onCancel = { onClose(null) },
            run = { vault.newRecoveryCode() },
            done = { show(UnlockDialog.ShowCode(it, "Your new recovery code")) },
        )
        UnlockDialog.RevokeOthers -> RevokeOthersDialog(vault, onCancel = { onClose(null) }) {
            show(UnlockDialog.ShowCode(it, "Other methods removed"))
        }
        is UnlockDialog.Remove -> Busy(
            title = "Remove ${slotName(dialog.slot)}?",
            body = "It stops unlocking this vault. If it might be in someone else's hands, use " +
                "\"Remove all other unlock methods\" instead: that also changes the vault's key.",
            action = "Remove",
            onCancel = { onClose(null) },
            run = { vault.removeSlot(dialog.slot.id) },
            done = { onClose("${slotName(dialog.slot)} removed.") },
        )
        is UnlockDialog.ShowCode -> RecoveryCodeDialog(dialog.code, dialog.title) { onClose(null) }
    }
}

fun slotName(s: SlotInfo): String {
    val named = s.label.isNotBlank() && !s.label.equals(s.factor, ignoreCase = true)
    return if (named) s.label else s.factor.replaceFirstChar { it.uppercase() }
}

/** A confirmation that runs [run] and reports its error in the dialog. */
@Composable
private fun <T> Busy(
    title: String,
    body: String,
    action: String,
    onCancel: () -> Unit,
    run: suspend () -> T,
    done: (T) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onCancel() },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(body)
                if (busy) Working()
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = {
                busy = true
                error = null
                scope.launch {
                    runCatching { run() }
                        .onSuccess { done(it) }
                        .onFailure { error = it.message ?: "That did not work." }
                    busy = false
                }
            }) { Text(action) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onCancel) { Text("Cancel") } },
    )
}

@Composable
private fun Working() = Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
    Text("Working… this takes a few seconds.")
}

@Composable
private fun ChangePasswordDialog(vault: VaultRepository, onDone: (Boolean) -> Unit) {
    val scope = rememberCoroutineScope()
    var current by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var repeated by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val problem = newPasswordProblem(current, new, repeated)
    AlertDialog(
        onDismissRequest = { if (!busy) onDone(false) },
        title = { Text("Change master password") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                SecretField(current, { current = it }, "Current master password")
                SecretField(new, { new = it }, "New master password")
                SecretField(repeated, { repeated = it }, "Type it again")
                Text(
                    if (new.isNotEmpty() && repeated.isNotEmpty() && new != repeated) "The two new passwords are different."
                    else "Use at least 12 characters, or four random words. Your recovery code and other unlock methods keep working.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (busy) Working()
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = problem == null && !busy, onClick = {
                busy = true
                error = null
                scope.launch {
                    runCatching { vault.changePassword(current, new) }
                        .onSuccess { onDone(true) }
                        .onFailure { error = it.message ?: "That did not work." }
                    busy = false
                }
            }) { Text("Change") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = { onDone(false) }) { Text("Cancel") } },
    )
}

@Composable
private fun RevokeOthersDialog(vault: VaultRepository, onCancel: () -> Unit, onCode: (String) -> Unit) {
    val scope = rememberCoroutineScope()
    val activity = LocalContext.current.findActivity()
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onCancel() },
        title = { Text("Remove all other unlock methods") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Gives the vault a new key and keeps only your master password. Every security key, TPM, " +
                        "phone passkey, other password and recovery code stops working, and you get a new " +
                        "recovery code. Other devices ask for the master password once at their next sync.",
                )
                SecretField(password, { password = it }, "Master password")
                if (busy) Working()
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = password.isNotEmpty() && !busy, onClick = {
                busy = true
                error = null
                scope.launch {
                    runCatching { vault.revokeOthers(password, activity) }
                        .onSuccess { onCode(it) }
                        .onFailure { error = it.message ?: "That did not work." }
                    busy = false
                }
            }) { Text("Remove", color = MaterialTheme.colorScheme.error) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onCancel) { Text("Cancel") } },
    )
}

/** A new recovery code, shown once, like the one at setup. */
@Composable
private fun RecoveryCodeDialog(code: String, title: String, onDone: () -> Unit) {
    val context = LocalContext.current
    var saved by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = {},
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(recoveryCodeLines(code), style = MaterialTheme.typography.titleMedium)
                TextButton(onClick = { SecureClipboard.copy(context, "Recovery code", code, sensitive = true, clearAfterSeconds = 60) }) {
                    Text("Copy (cleared in 60 s)")
                }
                Text("Write it on paper and keep it somewhere safe, in place of the old one, which no longer works. It is shown only now.")
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(top = 4.dp)) {
                    Checkbox(checked = saved, onCheckedChange = { saved = it })
                    Text("I wrote it down")
                }
            }
        },
        confirmButton = { TextButton(enabled = saved, onClick = onDone) { Text("Done") } },
    )
}
