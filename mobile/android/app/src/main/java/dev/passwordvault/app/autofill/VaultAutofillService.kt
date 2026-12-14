package dev.passwordvault.app.autofill

import android.app.assist.AssistStructure
import android.content.Context
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import dev.passwordvault.app.R
import dev.passwordvault.app.VaultApp
import uniffi.vault_mobile.ItemDetail

/** The fields to fill on a screen and where the screen came from. */
data class FillTarget(
    val username: AutofillId?,
    val password: AutofillId?,
    /** The web page's domain as the browser reported it; null in native apps. */
    val webDomain: String?,
    val packageName: String,
    /** A field for a one-time code (on a second-step page). */
    val otp: AutofillId? = null,
) {
    val ids: List<AutofillId> get() = listOfNotNull(username, password, otp)
}

/**
 * Android autofill. Logins are suggested only for a web page whose domain
 * the browser reported and that the login is bound to, with the same origin
 * rules as the browser extension. In other apps, and when nothing matches,
 * the only suggestion is "Search Secret Vault", which opens the vault so the
 * user picks a login on purpose.
 */
class VaultAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancel: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
        val target = parse(structure)
        if (target.ids.isEmpty() || target.packageName == packageName) return callback.onSuccess(null)
        val vault = (application as VaultApp).vault
        val response = FillResponse.Builder()
        if (vault.isUnlocked && target.webDomain != null) {
            vault.loginsFor(target.webDomain)
                // On a code-only page only logins that have a code are useful.
                .filter { target.otp == null || target.password != null || it.hasTotp }
                .take(5)
                .forEach { s ->
                    vault.item(s.id)?.let {
                        response.addDataset(dataset(this, target, it, s.title, s.subtitle, otpFor(vault, target, s.id)))
                    }
                }
        }
        // Always offer to open the vault: to unlock it, or to pick by hand.
        val label = if (vault.isUnlocked) getString(R.string.autofill_search) else getString(R.string.autofill_unlock)
        @Suppress("DEPRECATION")
        val open = Dataset.Builder(presentation(this, label, target.webDomain ?: ""))
        target.ids.forEach { open.setValue(it, null) }
        open.setAuthentication(AutofillActivity.intentSender(this, target))
        response.addDataset(open.build())
        // Ask to save what the user types when they submit a login form. The
        // password is required: a page with only a username or code is not a
        // sign-up or sign-in worth saving.
        if (target.password != null) {
            val info = SaveInfo.Builder(
                SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                arrayOf(target.password),
            )
            target.username?.let { info.setOptionalIds(arrayOf(it)) }
            response.setSaveInfo(info.build())
        }
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess()
        val draft = parseSave(structure)
        // Nothing typed, or this app's own screen: nothing to offer.
        if (draft == null || draft.packageName == packageName) return callback.onSuccess()
        callback.onSuccess(SaveLoginActivity.intentSender(this, draft))
    }

    companion object {
        fun presentation(context: Context, title: String, subtitle: String): RemoteViews =
            RemoteViews(context.packageName, android.R.layout.simple_list_item_2).apply {
                setTextViewText(android.R.id.text1, title)
                setTextViewText(android.R.id.text2, subtitle)
            }

        @Suppress("DEPRECATION")
        fun dataset(context: Context, target: FillTarget, item: ItemDetail, title: String, subtitle: String, otp: String? = null): Dataset {
            val b = Dataset.Builder(presentation(context, title, subtitle))
            target.username?.let { b.setValue(it, AutofillValue.forText(item.username)) }
            target.password?.let { b.setValue(it, AutofillValue.forText(item.password)) }
            target.otp?.let { id -> otp?.let { b.setValue(id, AutofillValue.forText(it)) } }
            return b.build()
        }

        /** The item's current one-time code, when the screen has a field for one. */
        fun otpFor(vault: dev.passwordvault.app.data.VaultRepository, target: FillTarget, id: String): String? =
            if (target.otp == null) null else vault.totp(id)?.code

        fun parse(structure: AssistStructure): FillTarget {
            val fields = collect(structure)
            val chosen = chooseFields(fields.map { it.candidate })
            return FillTarget(chosen.username, chosen.password, chosen.webDomain, structure.activityComponent.packageName, chosen.otp)
        }

        /** What the user typed into the login form, after they submitted it. */
        fun parseSave(structure: AssistStructure): SaveDraft? {
            val fields = collect(structure)
            val chosen = chooseFields(fields.map { it.candidate })
            fun text(id: AutofillId?) = fields.firstOrNull { it.candidate.id == id }?.text.orEmpty()
            val password = text(chosen.password)
            if (chosen.password == null || password.isEmpty()) return null
            return SaveDraft(
                username = text(chosen.username),
                password = password,
                webDomain = chosen.webDomain,
                packageName = structure.activityComponent.packageName,
            )
        }

        private class Collected(val candidate: FieldCandidate<AutofillId>, val text: String)

        private fun collect(structure: AssistStructure): List<Collected> {
            val fields = mutableListOf<Collected>()
            // A node's web domain applies to everything under it, until an
            // inner frame (an iframe from another site) reports its own.
            fun visit(n: AssistStructure.ViewNode, inherited: String?) {
                val domain = n.webDomain?.takeIf { it.isNotBlank() } ?: inherited
                val id = n.autofillId
                if (id != null && n.autofillType == View.AUTOFILL_TYPE_TEXT) {
                    val hints = n.autofillHints?.map { it.lowercase() }.orEmpty()
                    val words = listOfNotNull(n.idEntry, n.hint, n.htmlInfo?.attributes?.firstOrNull { it.first == "name" }?.second)
                        .joinToString(" ").lowercase()
                    val variation = n.inputType and InputType.TYPE_MASK_VARIATION
                    val secretField = hints.any { View.AUTOFILL_HINT_PASSWORD in it } ||
                        variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                        n.htmlInfo?.attributes?.any { it.first == "type" && it.second == View.AUTOFILL_HINT_PASSWORD } == true
                    val isUser = hints.any { it == View.AUTOFILL_HINT_USERNAME.lowercase() || it == View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase() || "username" in it || "email" in it } ||
                        variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS ||
                        listOf("user", "email", "login", "account").any { it in words }
                    val isOtp = !secretField && looksLikeOtpField(hints, words)
                    if (secretField || isUser || isOtp) {
                        val text = n.autofillValue?.takeIf { it.isText }?.textValue?.toString().orEmpty()
                        fields += Collected(FieldCandidate(id, domain, secretField, isUser && !isOtp, otp = isOtp), text)
                    }
                }
                for (i in 0 until n.childCount) visit(n.getChildAt(i), domain)
            }
            for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, null)
            return fields
        }
    }
}

/** A text field that may take a username or a password, with the web domain of the frame it is in. */
data class FieldCandidate<T>(val id: T, val webDomain: String?, val secret: Boolean, val user: Boolean, val otp: Boolean = false)

/** The fields to fill, and the one web domain they all belong to (null if none or if they differ). */
data class ChosenFields<T>(val username: T?, val password: T?, val webDomain: String?, val otp: T? = null)

/**
 * Pick the password field (the first one) and the username field before
 * it, from the same frame only: a page can embed another site's frame,
 * and a login must never be filled into a field of a site it isn't bound
 * to. The domain is the chosen fields' own, never one seen elsewhere on
 * the screen.
 */
fun <T> chooseFields(fields: List<FieldCandidate<T>>): ChosenFields<T> {
    val logins = fields.filter { !it.otp }
    val passIndex = logins.indexOfFirst { it.secret }
    val pass = logins.getOrNull(passIndex)
    val user = if (pass != null) {
        logins.subList(0, passIndex).firstOrNull { it.user && !it.secret && it.webDomain == pass.webDomain }
    } else {
        logins.firstOrNull { it.user && !it.secret }
    }
    val domain = (pass ?: user)?.webDomain
    // A code field is filled only when it is in the same frame as the login
    // fields; on a page of its own (no login fields) it decides the domain.
    val otp = if (pass != null || user != null) {
        fields.firstOrNull { it.otp && it.webDomain == domain }
    } else {
        fields.firstOrNull { it.otp }
    }
    return ChosenFields(user?.id, pass?.id, if (pass == null && user == null) otp?.webDomain else domain, otp?.id)
}

/**
 * Whether a text field takes a one-time code. Uses what the app or page says
 * about the field (autofill hints, id, name, hint text), never what is typed.
 * [words] is the lowercase id, hint and name joined with spaces.
 */
fun looksLikeOtpField(hints: List<String>, words: String): Boolean {
    if (hints.any { "otp" in it || "one-time" in it || "onetime" in it }) return true
    val tokens = words.split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
    val marks = setOf("otp", "totp", "2fa", "mfa", "authenticator", "onetime", "verification", "passcode")
    if (tokens.any { it in marks }) return true
    return words.contains("one-time") || words.contains("one time")
}

/** What the user typed into a login form, for the "save this login?" question. */
data class SaveDraft(
    val username: String,
    val password: String,
    /** The web page's domain as the browser reported it; null in native apps. */
    val webDomain: String?,
    val packageName: String,
)
