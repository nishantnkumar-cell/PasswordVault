package dev.passwordvault.app.autofill

import java.net.URI
import uniffi.vault_mobile.ItemSummary

/** The login the "save this login" sheet starts from. */
data class SaveForm(val title: String, val url: String, val username: String, val secret: String, val note: String = "")

/** What saving would do. */
sealed interface SavePlan {
    /** A new login. */
    data object New : SavePlan

    /** A login for this site and account exists; its password differs, so offer to update it. */
    data class Update(val id: String) : SavePlan
}

private val URL_IN_TEXT = Regex("""https?://[^\s<>"']+""", RegexOption.IGNORE_CASE)

/**
 * The website in text another app shares ("Page title https://example.com/a",
 * as browsers send it). Only the host is kept: logins are bound to origins.
 * Returns null when there is no web address, or when it is not `https`
 * (a login for a plain `http` page is not worth offering from a share).
 * The text comes from another app, so it only pre-fills a form the user reads.
 */
fun hostFromShared(text: String?): String? {
    val m = URL_IN_TEXT.find(text.orEmpty()) ?: return null
    val uri = runCatching { URI(m.value.trimEnd('.', ',', ')', ';')) }.getOrNull() ?: return null
    if (!uri.scheme.equals("https", ignoreCase = true)) return null
    val host = uri.host?.lowercase()?.trim('.') ?: return null
    return host.takeIf { it.contains('.') && it.length <= 253 }
}

/** The pre-filled form for something shared from a browser or another app. */
fun formFromShared(text: String?, subject: String?, generated: String): SaveForm? {
    val host = hostFromShared(text) ?: hostFromShared(subject) ?: return null
    // A subject that is just the address is no title.
    val title = subject?.trim()?.takeIf { it.isNotEmpty() && !it.startsWith("http", ignoreCase = true) && it.length <= 100 }
        ?: host.removePrefix("www.")
    return SaveForm(title = title, url = "https://$host", username = "", secret = generated)
}

/** The form for a login the user just submitted in another app or page. */
fun formFromDraft(d: SaveDraft, appLabel: String?): SaveForm {
    val host = d.webDomain?.lowercase()?.trim('.')?.takeIf { it.isNotEmpty() }
    return if (host != null) {
        SaveForm(title = host.removePrefix("www."), url = "https://$host", username = d.username, secret = d.password)
    } else {
        // An app does not prove which website it belongs to, so no address is kept
        // (a login with one would be offered for that site).
        SaveForm(
            title = appLabel?.takeIf { it.isNotBlank() } ?: d.packageName,
            url = "",
            username = d.username,
            secret = d.password,
            note = "Saved from the app ${d.packageName}",
        )
    }
}

private fun sameSite(a: String?, b: String?) =
    !a.isNullOrEmpty() && !b.isNullOrEmpty() && a.removePrefix("www.") == b.removePrefix("www.")

/**
 * New login, or update of one already saved for this site and account.
 * [logins] are the vault's logins; [secretOf] reads a login's current
 * password. Nothing to offer (null) when the same password is already saved.
 */
fun planSave(form: SaveForm, host: String?, logins: List<ItemSummary>, secretOf: (String) -> String?): SavePlan? {
    // Without an account name nothing is known to be the same login.
    if (form.username.isBlank()) return SavePlan.New
    val same = logins.firstOrNull { sameSite(it.host, host) && it.subtitle.equals(form.username, ignoreCase = true) }
        ?: return SavePlan.New
    return if (secretOf(same.id) == form.secret) null else SavePlan.Update(same.id)
}
