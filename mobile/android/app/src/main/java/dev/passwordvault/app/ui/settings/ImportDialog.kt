package dev.passwordvault.app.ui.settings

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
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
import dev.passwordvault.app.data.VaultRepository
import kotlinx.coroutines.launch
import uniffi.vault_mobile.ImportResult

/** What the import dialog says after a file was read. */
fun importSummary(r: ImportResult): String {
    val items = "Imported ${r.imported} item${if (r.imported == 1u) "" else "s"} from the ${r.format} file."
    if (r.skipped == 0u) return items
    val n = r.skipped
    return "$items $n entr${if (n == 1u) "y" else "ies"} had a type the vault doesn't hold (such as Bitwarden SSH keys) and were left out."
}

/** Import a Bitwarden JSON or a password CSV picked with the system file picker. */
@Composable
fun ImportDialog(vault: VaultRepository, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    var picked by remember { mutableStateOf<Uri?>(null) }
    var result by remember { mutableStateOf<ImportResult?>(null) }
    var deleted by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        error = null
        result = null
        deleted = false
        scope.launch {
            runCatching { vault.importFile(uri) }
                .onSuccess { result = it; picked = uri }
                .onFailure { error = it.message ?: "That did not work." }
            busy = false
        }
    }
    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("Import from another app") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Export your passwords from the other app as a file, then choose it here. Every login, note, card and identity in it becomes a new item. Importing twice adds the items twice.")
                Text("Bitwarden: Tools > Export vault, format .json (unencrypted).", style = MaterialTheme.typography.bodySmall)
                Text("Chrome, Edge or Firefox: export passwords as a CSV file.", style = MaterialTheme.typography.bodySmall)
                Text("Apple Passwords: File > Export All Passwords to File, on a Mac.", style = MaterialTheme.typography.bodySmall)
                result?.let {
                    Text(importSummary(it), color = MaterialTheme.colorScheme.primary)
                    if (deleted) {
                        Text("Export file deleted.")
                    } else {
                        Text("The export holds every password in plain text. Delete it now, and from the Downloads trash.")
                        picked?.let { uri ->
                            TextButton(onClick = {
                                scope.launch {
                                    if (vault.deleteFile(uri)) deleted = true
                                    else error = "Could not delete the file. Delete it in your Files app."
                                }
                            }) { Text("Delete the export file", color = MaterialTheme.colorScheme.error) }
                        }
                    }
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy, onClick = { picker.launch(arrayOf("text/csv", "application/json", "text/plain", "text/comma-separated-values", "*/*")) }) {
                Text(if (busy) "Importing…" else "Choose export file")
            }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onClose) { Text("Close") } },
    )
}
