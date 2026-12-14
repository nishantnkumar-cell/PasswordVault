package dev.passwordvault.app.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.passwordvault.app.data.VaultRepository
import dev.passwordvault.app.ui.components.SecureClipboard
import kotlinx.coroutines.launch
import uniffi.vault_mobile.SharedInfo
import uniffi.vault_mobile.SharingCard

/** One line for a collection in the Settings list. */
fun sharedLine(c: SharedInfo): String = when {
    c.error != null -> c.error.orEmpty()
    else -> {
        val people = c.members.size
        val items = if (c.items == 1u) "item" else "items"
        "${if (c.owner) "You made it" else "Member"} · $people ${if (people == 1) "person" else "people"} · ${c.items} $items"
    }
}

/** A short name for a sync check interval, for the Settings choice. */
fun liveSyncLabel(seconds: Int): String = when (seconds) {
    0 -> "Only when I sync"
    in 1..59 -> "$seconds seconds"
    else -> "${seconds / 60} minute${if (seconds / 60 == 1) "" else "s"}"
}

/** True when the text looks like a shared-collection invite rather than a link for the own vault. */
fun looksLikeInvite(link: String): Boolean = link.contains("#s1.")

/** The person's sharing card, to send to a collection's owner. */
@Composable
fun SharingCardDialog(vault: VaultRepository, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var name by remember { mutableStateOf(vault.sharingName().orEmpty()) }
    var card by remember { mutableStateOf<SharingCard?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val hasName = vault.sharingName() != null
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("Your sharing card") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Send this card to the person who made the collection. They add you with it, then send you an invite link.")
                if (!hasName && card == null) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text("Your name, as the others see it") },
                        singleLine = true,
                        enabled = !busy,
                    )
                }
                card?.let {
                    Text("Safety code: ${it.safety}", style = MaterialTheme.typography.titleSmall)
                    Text("Read the safety code to the owner (in person or by phone) so they know the card is yours.", style = MaterialTheme.typography.bodySmall)
                    Text(it.card, style = MaterialTheme.typography.bodySmall)
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            val c = card
            if (c == null) {
                TextButton(enabled = !busy && (hasName || name.isNotBlank()), onClick = {
                    busy = true
                    error = null
                    scope.launch {
                        runCatching { vault.sharingCard(name.takeIf { it.isNotBlank() }) }
                            .onSuccess { card = it }
                            .onFailure { error = it.message ?: "That did not work." }
                        busy = false
                    }
                }) { Text(if (hasName) "Show card" else "Make card") }
            } else {
                TextButton(onClick = { SecureClipboard.copy(context, "Sharing card", c.card, sensitive = false, clearAfterSeconds = 300) }) {
                    Text("Copy card")
                }
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text("Close") } },
    )
}

/** Join a shared collection with the owner's invite link. */
@Composable
fun JoinSharedDialog(vault: VaultRepository, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    var link by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("Join a shared collection") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("The owner adds your sharing card first, then sends an invite link (valid 10 minutes). Paste it here.")
                OutlinedTextField(
                    value = link,
                    onValueChange = { link = it },
                    label = { Text("Invite link") },
                    maxLines = 4,
                    enabled = !busy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
                )
                if (link.isNotBlank() && !looksLikeInvite(link)) {
                    Text("This does not look like an invite to a shared collection.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy && link.isNotBlank(), onClick = {
                busy = true
                error = null
                scope.launch {
                    runCatching { vault.joinShared(link.trim()) }
                        .onSuccess { onClose() }
                        .onFailure { error = it.message ?: "Joining did not work." }
                    busy = false
                }
            }) { Text(if (busy) "Joining…" else "Join") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text("Cancel") } },
    )
}

/** Confirm leaving a collection. */
@Composable
fun LeaveSharedDialog(vault: VaultRepository, c: SharedInfo, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text(if (c.owner) "${c.name} is yours" else "Leave ${c.name}?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    if (c.owner) "Leaving a collection you made deletes it for everyone. Do that on a computer."
                    else "This phone's access is removed and the collection's items disappear from this phone. The others keep theirs.",
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            if (!c.owner) {
                TextButton(enabled = !busy, onClick = {
                    busy = true
                    scope.launch {
                        runCatching { vault.leaveShared(c.id) }
                            .onSuccess { onClose() }
                            .onFailure { error = it.message ?: "That did not work." }
                        busy = false
                    }
                }) { Text("Leave", color = MaterialTheme.colorScheme.error) }
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text(if (c.owner) "Close" else "Cancel") } },
    )
}
