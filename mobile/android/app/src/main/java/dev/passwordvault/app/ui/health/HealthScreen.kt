package dev.passwordvault.app.ui.health

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.passwordvault.app.data.VaultRepository
import kotlinx.coroutines.launch
import uniffi.vault_mobile.HealthEntry
import uniffi.vault_mobile.HealthReason
import uniffi.vault_mobile.HealthSummary

/** Weak, reused and old passwords, and sites with two-step sign-in to add. */
@Composable
fun HealthScreen(vault: VaultRepository) {
    val items by vault.items.collectAsStateWithLifecycle()
    var report by remember { mutableStateOf<HealthSummary?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val browser = LocalUriHandler.current
    // Checked again whenever the items change (a dismissal saves one).
    LaunchedEffect(items) { report = vault.health() }

    fun open(url: String) {
        error = runCatching { browser.openUri(url) }.exceptionOrNull()?.let { "No browser could open the page." }
    }

    fun dismiss(id: String, reason: HealthReason) {
        scope.launch {
            error = runCatching { vault.dismissHealth(id, reason) }.exceptionOrNull()?.message
            report = vault.health()
        }
    }

    @Composable
    fun Entry(entry: HealthEntry, reason: HealthReason) {
        Column {
            Text(entry.title, style = MaterialTheme.typography.titleMedium)
            Row {
                entry.changeUrl?.let { url -> TextButton(onClick = { open(url) }) { Text("Change password") } }
                entry.site?.let { url -> TextButton(onClick = { open(url) }) { Text("Open site") } }
                TextButton(onClick = { dismiss(entry.id, reason) }) { Text("Dismiss") }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().statusBarsPadding(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { Text("Password health", style = MaterialTheme.typography.headlineSmall) }
        error?.let { item { Text(it, color = MaterialTheme.colorScheme.error) } }
        val r = report
        if (r == null) {
            item { Text("Checking your logins…") }
            return@LazyColumn
        }
        item {
            Text(
                "Checked ${r.checked} logins on this phone. Nothing about your passwords is sent anywhere. " +
                    "Breached passwords are not checked on phones yet.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        r.reused.forEachIndexed { n, group ->
            item { Text("Reused password ${n + 1}", style = MaterialTheme.typography.titleLarge) }
            group.items.forEach { e -> item { Entry(e, HealthReason.REUSED) } }
        }
        listOf(
            Triple("Weak", r.weak, HealthReason.WEAK),
            Triple("Old", r.old, HealthReason.OLD),
            Triple("Two-step available", r.twoStep, HealthReason.TWO_STEP),
        ).forEach { (name, list, reason) ->
            if (list.isNotEmpty()) {
                item { Text("$name (${list.size})", style = MaterialTheme.typography.titleLarge) }
                list.forEach { e -> item { Entry(e, reason) } }
            }
        }
    }
}
