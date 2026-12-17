package dev.passwordvault.app.data

import android.content.Context
import android.net.Uri
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import uniffi.vault_mobile.ItemDetail
import uniffi.vault_mobile.ItemEdit
import uniffi.vault_mobile.ImportResult
import uniffi.vault_mobile.ItemSummary
import uniffi.vault_mobile.LockedVault
import uniffi.vault_mobile.MobileException
import uniffi.vault_mobile.HealthReason
import uniffi.vault_mobile.HealthSummary
import uniffi.vault_mobile.PasskeyIdentity
import uniffi.vault_mobile.PasskeyMade
import uniffi.vault_mobile.PasskeySigned
import uniffi.vault_mobile.PrfOutput
import uniffi.vault_mobile.CxfImport
import uniffi.vault_mobile.SharedInfo
import uniffi.vault_mobile.SharingCard
import uniffi.vault_mobile.SlotInfo
import uniffi.vault_mobile.TotpCode
import uniffi.vault_mobile.VaultSession
import uniffi.vault_mobile.cloudJoin
import uniffi.vault_mobile.cloudLeave
import uniffi.vault_mobile.createVault

/** Where the app is: no vault yet, locked, or open. */
sealed interface VaultState {
    data object NoVault : VaultState
    data class Locked(val quickUnlock: Boolean, val hasPassword: Boolean) : VaultState
    data object Unlocked : VaultState
}

/** The state of the folder sync, for the status pill and Settings. */
data class SyncStatus(
    val enabled: Boolean = false,
    val lastSyncMillis: Long = 0,
    val error: String? = null,
    val needsPassword: Boolean = false,
    val conflicts: Int = 0,
)

/** The state of cloud sync, for Settings. `server` is null when it is off. */
data class SharedStatus(val busy: Boolean = false, val error: String? = null)

data class CloudStatus(
    val server: String? = null,
    val busy: Boolean = false,
    val lastSyncMillis: Long = 0,
    val error: String? = null,
    val needsPassword: Boolean = false,
    val conflicts: Int = 0,
)

/**
 * The one vault on this phone: its file, its unlocked session and the
 * folder and cloud sync. Every call that runs Argon2, touches files or uses
 * the network is a suspend function on [Dispatchers.IO]/[Dispatchers.Default].
 */
class VaultRepository(private val context: Context) {
    val settings = Settings(context)
    val quickUnlock = QuickUnlock(context)

    private val cloudAccess = CloudAccessStore(context)
    private val cloudBook = CloudBookkeeping(settings)

    /** One cloud sync, join or leave at a time. Taken before [lock], never inside it. */
    private val cloudLock = Mutex()

    /** Goes up when cloud sync is turned off or replaced, so a sync still running is dropped. */
    @Volatile private var cloudEpoch = 0

    private val file = File(context.filesDir, "vault.svault")
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()

    @Volatile private var session: VaultSession? = null

    private val _state = MutableStateFlow<VaultState>(VaultState.NoVault)
    val state: StateFlow<VaultState> = _state.asStateFlow()

    private val _items = MutableStateFlow<List<ItemSummary>>(emptyList())
    val items: StateFlow<List<ItemSummary>> = _items.asStateFlow()

    private val _sync = MutableStateFlow(SyncStatus())
    val sync: StateFlow<SyncStatus> = _sync.asStateFlow()

    private val _cloud = MutableStateFlow(CloudStatus())
    val cloud: StateFlow<CloudStatus> = _cloud.asStateFlow()

    private val sharedDir = File(context.filesDir, "shared")

    /** One shared collection syncs at a time. Taken before [lock], never inside it. */
    private val sharedLock = Mutex()

    private val _shared = MutableStateFlow<List<SharedInfo>>(emptyList())

    /** The shared collections this person belongs to (docs/sharing.md). */
    val shared: StateFlow<List<SharedInfo>> = _shared.asStateFlow()

    private val _sharedItems = MutableStateFlow<Map<String, List<ItemSummary>>>(emptyMap())

    /** The items of each shared collection that could be opened, by collection ID. */
    val sharedItems: StateFlow<Map<String, List<ItemSummary>>> = _sharedItems.asStateFlow()

    private val _sharedStatus = MutableStateFlow(SharedStatus())
    val sharedStatus: StateFlow<SharedStatus> = _sharedStatus.asStateFlow()

    /** Bumped on every change so open detail screens reload. */
    private val _revision = MutableStateFlow(0L)
    val revision: StateFlow<Long> = _revision.asStateFlow()

    init {
        refreshState()
    }

    private fun refreshState() {
        _sync.update { it.copy(enabled = settings.syncUri != null) }
        _cloud.update { it.copy(server = if (cloudAccess.isOn) settings.cloudServer ?: "your sync server" else null) }
        if (session != null) {
            _state.value = VaultState.Unlocked
            return
        }
        val locked = readLocked()
        _state.value = if (locked == null) {
            VaultState.NoVault
        } else {
            VaultState.Locked(
                quickUnlock = quickUnlock.isEnabled && !fullUnlockDue(),
                hasPassword = locked.hasPasswordSlot(),
            )
        }
    }

    /** Quick unlock needs the master password again after 14 days. */
    fun fullUnlockDue(): Boolean =
        System.currentTimeMillis() - settings.lastFullUnlockMillis > FULL_UNLOCK_EVERY_MS

    private fun readLocked(): LockedVault? = try {
        if (file.exists()) LockedVault(file.readBytes()) else null
    } catch (e: MobileException) {
        null
    }

    // ---- creating and joining -------------------------------------------

    /** Create a vault; returns the recovery code to show once. */
    suspend fun create(password: String): String = withContext(Dispatchers.Default) {
        lock.withLock {
            check(!file.exists()) { "a vault already exists" }
            val nv = createVault(password, settings.deviceId)
            session = nv.session
            writeLocal(nv.session.toBytes())
            settings.lastFullUnlockMillis = System.currentTimeMillis()
            afterOpen()
            nv.recoveryCode
        }
    }

    /**
     * Join a vault kept in a cloud folder: copy the synced file and keep it
     * merged from then on. Unlock it afterwards with its master password.
     */
    suspend fun join(uri: Uri) = withContext(Dispatchers.IO) {
        lock.withLock {
            val bytes = readUri(uri)
            LockedVault(bytes) // throws if it is not a vault
            writeLocal(bytes)
            settings.syncUri = uri
            refreshState()
        }
    }

    // ---- unlocking ----------------------------------------------------------

    suspend fun unlockPassword(password: String) = openWith(full = true) { locked ->
        locked.unlockPassword(password, settings.deviceId)
    }

    suspend fun unlockRecovery(code: String) = openWith(full = true) { locked ->
        locked.unlockRecovery(code, settings.deviceId)
    }

    suspend fun unlockBiometric(activity: FragmentActivity) {
        val (wrap, parked) = quickUnlock.unwrap(activity)
        try {
            openWith(full = false) { locked -> locked.resume(parked, wrap, settings.deviceId) }
        } catch (e: MobileException) {
            // The key was rotated on another device, or the file replaced.
            quickUnlock.disable()
            refreshState()
            throw e
        } finally {
            wrap.fill(0)
        }
    }

    private suspend fun openWith(full: Boolean, open: (LockedVault) -> VaultSession) =
        withContext(Dispatchers.Default) {
            lock.withLock {
                val locked = readLocked() ?: throw IOException("The vault file is missing.")
                session = open(locked)
                if (full) settings.lastFullUnlockMillis = System.currentTimeMillis()
            }
            afterOpen()
            syncFolderNow()
            // The vault is usable at once; the network can take its time.
            cloudSyncInBackground()
            sharedSyncInBackground()
            startLive()
        }

    private fun afterOpen() {
        val s = session ?: return
        val gen = s.generation().toLong()
        if (gen > settings.highestGeneration) settings.highestGeneration = gen
        loadShared(s)
        reloadItems()
        _state.value = VaultState.Unlocked
    }

    /** Turn on fingerprint or face unlock for the open vault. */
    suspend fun enableQuickUnlock(activity: FragmentActivity) {
        val s = session ?: return
        quickUnlock.enable(activity) { wrap -> s.park(wrap) }
    }

    fun lock() {
        stopLive()
        session?.destroy()
        session = null
        _items.value = emptyList()
        _shared.value = emptyList()
        _sharedItems.value = emptyMap()
        refreshState()
    }

    val isUnlocked: Boolean get() = session != null

    // ---- reading and editing --------------------------------------------

    private fun reloadItems() {
        _items.value = session?.items().orEmpty()
        reloadShared()
        _revision.update { it + 1 }
    }

    private fun reloadShared() {
        val s = session ?: return
        val list = s.sharedList()
        _shared.value = list
        _sharedItems.value = list.filter { it.error == null }.associate { it.id to runCatching { s.sharedItems(it.id) }.getOrDefault(emptyList()) }
    }

    /** [collection] is a shared collection's ID, or null for the person's own vault. */
    fun item(id: String, collection: String? = null): ItemDetail? = try {
        if (collection == null) session?.item(id) else session?.sharedItem(collection, id)
    } catch (e: MobileException.NotFound) {
        null
    }

    fun totp(id: String, collection: String? = null): TotpCode? {
        val now = (System.currentTimeMillis() / 1000).toULong()
        return if (collection == null) session?.totp(id, now) else session?.sharedTotp(collection, id, now)
    }

    fun loginsFor(domain: String): List<ItemSummary> = session?.loginsFor(domain).orEmpty()

    fun slots(): List<SlotInfo> = session?.slots().orEmpty()

    // ---- unlock methods and import -----------------------------------------

    /** After a slot change: save, and re-seal quick unlock when the vault key changed. */
    private suspend fun afterSlotChange(s: VaultSession, rekeyed: Boolean, activity: FragmentActivity?) {
        persist(s)
        if (rekeyed && quickUnlock.isEnabled) {
            // The parked key belongs to the old vault key. Seal it again when we can
            // ask for the fingerprint, otherwise turn quick unlock off.
            if (activity != null) {
                runCatching { quickUnlock.enable(activity) { wrap -> s.park(wrap) } }
                    .onFailure { quickUnlock.disable() }
            } else {
                quickUnlock.disable()
            }
        }
        refreshState()
    }

    /** Replace the master password (runs Argon2id several times). */
    suspend fun changePassword(current: String, new: String) = withContext(Dispatchers.Default) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            s.changePassword(current, new)
            settings.lastFullUnlockMillis = System.currentTimeMillis()
            afterSlotChange(s, rekeyed = false, activity = null)
        }
    }

    /** A new recovery code (shown once); older codes stop working. */
    suspend fun newRecoveryCode(): String = withContext(Dispatchers.Default) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            val code = s.newRecoveryCode()
            afterSlotChange(s, rekeyed = false, activity = null)
            code
        }
    }

    suspend fun removeSlot(id: String) = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            s.removeSlot(id)
            afterSlotChange(s, rekeyed = false, activity = null)
        }
    }

    /** Lost device or key: new vault key, only this password and a new recovery code remain. */
    suspend fun revokeOthers(password: String, activity: FragmentActivity?): String = withContext(Dispatchers.Default) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            val code = s.revokeOthers(password)
            settings.lastFullUnlockMillis = System.currentTimeMillis()
            afterSlotChange(s, rekeyed = true, activity = activity)
            code
        }
    }

    /** Import a Bitwarden JSON or a password CSV the user picked. */
    suspend fun importFile(uri: Uri): ImportResult = withContext(Dispatchers.IO) {
        val text = try {
            Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(readUri(uri))).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw IOException("That file isn't a text export. Export as CSV or unencrypted JSON.")
        }
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            val r = s.importExport(text)
            persist(s)
            r
        }
    }

    /** Delete an export file after importing it: it holds every password in plain text. */
    suspend fun deleteFile(uri: Uri): Boolean = withContext(Dispatchers.IO) {
        runCatching { android.provider.DocumentsContract.deleteDocument(context.contentResolver, uri) }
            .getOrDefault(false)
    }

    /** Create (`id` null) or update an item; returns its ID. */
    suspend fun save(id: String?, edit: ItemEdit, collection: String? = null): String = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            if (collection != null) {
                val newId = s.sharedSaveItem(collection, id, edit)
                persistShared(s, collection)
                return@withContext newId
            }
            mergeFolder(s, null)
            val newId = s.saveItem(id, edit)
            persist(s)
            newId
        }
    }

    /** Password health of this person's own items; null when locked. */
    suspend fun health(): HealthSummary? = withContext(Dispatchers.Default) { session?.health() }

    /** Hide one health finding for one item, and save. */
    suspend fun dismissHealth(id: String, reason: HealthReason) = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            s.dismissHealth(id, reason)
            persist(s)
        }
    }

    /** Add a one-time code to the login [to], or to a new login; returns its ID. */
    suspend fun addCode(input: String, title: String, account: String, to: String?): String = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            val id = s.addCode(input, title, account, to)
            persist(s)
            id
        }
    }

    // ---- passkeys (the credential provider) ------------------------------------

    fun passkeysFor(rpId: String, allow: List<ByteArray>): List<PasskeyIdentity> =
        runCatching { session?.passkeysFor(rpId, allow) }.getOrNull().orEmpty()

    /** Make and save a passkey before the website is answered. */
    suspend fun createPasskey(
        rpId: String,
        userHandle: ByteArray,
        userName: String,
        displayName: String,
        exclude: List<ByteArray>,
        verified: Boolean,
    ): PasskeyMade =
        withContext(Dispatchers.IO) {
            lock.withLock {
                val s = session ?: throw IllegalStateException("locked")
                mergeFolder(s, null)
                val made = s.passkeyCreate(rpId, userHandle, userName, displayName, exclude, verified)
                persist(s)
                made
            }
        }

    fun signPasskey(itemId: String, rpId: String, clientDataHash: ByteArray, verified: Boolean): PasskeySigned {
        val s = session ?: throw IllegalStateException("locked")
        return s.passkeySign(itemId, rpId, clientDataHash, verified)
    }

    fun passkeyPrf(itemId: String, rpId: String, first: ByteArray, second: ByteArray?): PrfOutput {
        val s = session ?: throw IllegalStateException("locked")
        return s.passkeyPrf(itemId, rpId, first, second)
    }

    fun passkeyLargeBlob(itemId: String, rpId: String): ByteArray? =
        (session ?: throw IllegalStateException("locked")).passkeyLargeBlob(itemId, rpId)

    suspend fun setPasskeyLargeBlob(itemId: String, rpId: String, blob: ByteArray) = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            s.passkeySetLargeBlob(itemId, rpId, blob)
            persist(s)
        }
    }

    /** Every passkey as a Credential Exchange file (holds private keys). */
    suspend fun exportPasskeysCxf(): String = withContext(Dispatchers.IO) {
        lock.withLock { (session ?: throw IllegalStateException("locked")).passkeysExportCxf() }
    }

    suspend fun importPasskeysCxf(text: String): CxfImport = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            mergeFolder(s, null)
            val r = s.passkeysImportCxf(text)
            if (r.imported > 0u) persist(s)
            r
        }
    }

    suspend fun delete(id: String, collection: String? = null) = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: return@withLock
            if (collection != null) {
                s.sharedDeleteItem(collection, id)
                persistShared(s, collection)
                return@withLock
            }
            mergeFolder(s, null)
            s.deleteItem(id)
            persist(s)
        }
    }

    // ---- files ----------------------------------------------------------------

    private fun persist(s: VaultSession) {
        val bytes = s.toBytes()
        writeLocal(bytes)
        settings.syncUri?.let { uri ->
            runCatching { writeUri(uri, bytes) }
                .onFailure { e -> _sync.update { it.copy(error = "Could not write the synced copy: ${e.message}") } }
        }
        reloadItems()
        if (cloudAccess.isOn) {
            cloudBook.changed()
            cloudSyncInBackground()
        }
    }

    private fun writeLocal(bytes: ByteArray) {
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(file)) throw IOException("could not save the vault")
    }

    private fun readUri(uri: Uri): ByteArray =
        context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            ?: throw FileNotFoundException("The synced file could not be opened.")

    private fun writeUri(uri: Uri, bytes: ByteArray) {
        context.contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes) }
            ?: throw FileNotFoundException("The synced file could not be written.")
    }

    // ---- sync -------------------------------------------------------------------

    /** Use [uri] (picked with the system file picker) as the synced copy. */
    suspend fun setSyncFile(uri: Uri?, create: Boolean) = withContext(Dispatchers.IO) {
        lock.withLock {
            settings.syncUri = uri
            _sync.value = SyncStatus(enabled = uri != null)
            val s = session
            if (uri != null && s != null && create) writeUri(uri, s.toBytes())
        }
        syncNow()
    }

    /** Sync now, folder and cloud. Pass the master password after a re-key. */
    suspend fun syncNow(password: String? = null) {
        syncFolderNow(password)
        syncCloudNow(password)
        syncSharedNow()
    }

    private suspend fun syncFolderNow(password: String? = null) = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: return@withLock
            mergeFolder(s, password)
        }
    }

    fun syncInBackground() {
        scope.launch { runCatching { syncNow() } }
    }

    // ---- cloud sync -------------------------------------------------------------

    private fun cloudSyncInBackground() {
        if (cloudAccess.isOn) scope.launch { runCatching { syncCloudNow() } }
    }

    /**
     * Merge with the sync server's copy and upload when it lacks something.
     * The vault stays usable meanwhile: only the file writes take [lock].
     */
    suspend fun syncCloudNow(password: String? = null) = withContext(Dispatchers.IO) {
        cloudLock.withLock {
            // Again while something was saved during the previous round.
            var rounds = 0
            while (rounds++ < 3 && cloudRound(password)) Unit
        }
    }

    /** One exchange with the server; true when another is due at once. */
    private suspend fun cloudRound(password: String?): Boolean {
        val s = session ?: return false
        if (!cloudAccess.isOn) return false
        val access = cloudAccess.read()
        if (access == null) {
            _cloud.update { it.copy(error = "This phone's cloud sync access can't be read. Stop cloud sync and join again with a new link.") }
            return false
        }
        val epoch = cloudEpoch
        val ticket = cloudBook.begin()
        _cloud.update { it.copy(busy = true) }
        try {
            val r = s.cloudSync(access, ticket.known?.toULong(), ticket.dirty, password)
            var more = false
            lock.withLock {
                // Locked, removed or turned off meanwhile: leave the file alone
                // and the version as it was, so the next sync fetches again.
                if (epoch != cloudEpoch || session !== s) return false
                if (r.changed) {
                    writeLocal(s.toBytes())
                    settings.syncUri?.let { uri -> runCatching { writeUri(uri, s.toBytes()) } }
                    reloadItems()
                }
                more = cloudBook.finished(ticket, r.version.toLong())
            }
            _cloud.update {
                it.copy(
                    lastSyncMillis = System.currentTimeMillis(),
                    error = null,
                    needsPassword = false,
                    conflicts = it.conflicts + r.conflicts.toInt(),
                )
            }
            return more
        } catch (e: CancellationException) {
            throw e
        } catch (e: MobileException.Rekeyed) {
            if (epoch == cloudEpoch) _cloud.update { it.copy(error = e.message, needsPassword = true) }
        } catch (e: Exception) {
            // A session destroyed by locking ends up here too; nothing to report then.
            if (epoch == cloudEpoch && session === s) _cloud.update { it.copy(error = e.message) }
        } finally {
            _cloud.update { it.copy(busy = false) }
        }
        return false
    }

    private fun deviceName(): String =
        if (context.resources.configuration.smallestScreenWidthDp >= 600) "Android tablet" else "Android phone"

    /**
     * Join cloud sync with a link from a computer when there is no vault here
     * yet: keep this phone's access and the downloaded vault, which then
     * opens with the master password.
     */
    suspend fun joinCloud(link: String) = withContext(Dispatchers.IO) {
        cloudLock.withLock {
            val j = cloudJoin(link, deviceName())
            var kept = false
            try {
                val bytes = j.file ?: throw IOException(
                    "The vault is not on the server yet. Open the vault on your computer with its sync helper running, then make a new link.",
                )
                LockedVault(bytes).destroy() // throws if it is not a vault
                lock.withLock {
                    check(!file.exists()) { "a vault already exists" }
                    writeLocal(bytes)
                    keepAccess(j.access, j.server, j.version?.toLong(), upload = false)
                }
                kept = true
            } finally {
                // Don't leave a device on the server that this phone forgot.
                if (!kept) runCatching { cloudLeave(j.access) }
            }
            refreshState()
        }
    }

    /**
     * Turn cloud sync on for the open vault with a link from a computer. The
     * vault on the server must be this one; the two are merged.
     */
    suspend fun addCloud(link: String) {
        withContext(Dispatchers.IO) {
            cloudLock.withLock {
                val s = session ?: throw IllegalStateException("locked")
                val j = cloudJoin(link, deviceName())
                var kept = false
                try {
                    j.file?.let { bytes ->
                        val theirs = LockedVault(bytes)
                        val same = try { theirs.vaultId() == s.vaultId() } finally { theirs.destroy() }
                        if (!same) throw IOException(
                            "The vault on that server is a different vault from the one on this phone. Remove this one first (Settings, Remove the vault from this device) to use that one.",
                        )
                    }
                    keepAccess(j.access, j.server, version = null, upload = true)
                    kept = true
                } finally {
                    if (!kept) runCatching { cloudLeave(j.access) }
                }
                refreshState()
            }
        }
        syncCloudNow()
    }

    private fun keepAccess(access: String, server: String, version: Long?, upload: Boolean) {
        cloudEpoch++
        cloudAccess.save(access)
        settings.cloudServer = server
        cloudBook.reset(version, upload)
        _cloud.value = CloudStatus(server = server)
    }

    /**
     * Stop cloud sync here: this phone's access on the server is deleted, in
     * the background; the vault stays on this phone and on the server.
     */
    fun leaveCloud() {
        if (!cloudAccess.isOn) return
        val access = cloudAccess.read()
        cloudEpoch++
        cloudAccess.clear()
        settings.cloudServer = null
        cloudBook.reset(version = null, upload = false)
        _cloud.value = CloudStatus()
        if (access != null) scope.launch { runCatching { cloudLeave(access) } }
    }

    private fun mergeFolder(s: VaultSession, password: String?) {
        val uri = settings.syncUri ?: return
        val theirs = try {
            readUri(uri)
        } catch (e: Exception) {
            _sync.update { it.copy(error = "Could not read the synced copy: ${e.message}") }
            return
        }
        try {
            val r = s.merge(theirs, password)
            if (r.changed) {
                writeLocal(s.toBytes())
                reloadItems()
                // What came from the folder goes to the sync server too.
                if (cloudAccess.isOn) cloudBook.changed()
            }
            if (r.changed || r.otherBehind) writeUri(uri, s.toBytes())
            _sync.update {
                it.copy(
                    lastSyncMillis = System.currentTimeMillis(),
                    error = null,
                    needsPassword = false,
                    conflicts = it.conflicts + r.conflicts.toInt(),
                )
            }
        } catch (e: MobileException.Rekeyed) {
            _sync.update { it.copy(error = e.message, needsPassword = true) }
        } catch (e: MobileException.BadFile) {
            // Half-downloaded by the cloud app; try again next time.
            _sync.update { it.copy(error = "The synced copy is incomplete; trying again later.") }
        } catch (e: MobileException) {
            _sync.update { it.copy(error = e.message) }
        }
    }


    // ---- shared collections ---------------------------------------------------

    private fun sharedFile(id: String) = File(sharedDir, "$id.svault")

    /** Open the stored copy of every collection in the vault's list. */
    private fun loadShared(s: VaultSession) {
        for (c in s.sharedList()) {
            val f = sharedFile(c.id)
            if (f.exists()) runCatching { s.sharedLoad(c.id, f.readBytes()) }
        }
    }

    /** Write a collection's file, then sync it in the background. Takes [lock]'s place: call inside it. */
    private fun persistShared(s: VaultSession, id: String) {
        writeShared(id, s.sharedBytes(id))
        reloadItems()
        sharedSyncInBackground()
    }

    private fun writeShared(id: String, bytes: ByteArray) {
        sharedDir.mkdirs()
        val f = sharedFile(id)
        val tmp = File(sharedDir, "$id.tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(f)) {
            f.delete()
            check(tmp.renameTo(f)) { "could not save the shared collection" }
        }
    }

    private fun sharedSyncInBackground() {
        if (session?.sharedList()?.isNotEmpty() == true) scope.launch { runCatching { syncSharedNow() } }
    }

    /** Merge every shared collection with the server's copy and upload what it lacks. */
    suspend fun syncSharedNow() = withContext(Dispatchers.IO) {
        sharedLock.withLock {
            val s = session ?: return@withLock
            val ids = s.sharedList().map { it.id }
            if (ids.isEmpty()) return@withLock
            _sharedStatus.update { it.copy(busy = true) }
            var error: String? = null
            for (id in ids) {
                try {
                    val r = s.sharedSync(id)
                    lock.withLock {
                        if (session !== s) return@withLock
                        if (r.changed) writeShared(id, s.sharedBytes(id))
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    if (session === s) error = e.message
                }
            }
            if (session === s) {
                reloadItems()
                _sharedStatus.value = SharedStatus(busy = false, error = error)
            }
        }
    }

    /** This person's card for a collection's owner; makes the identity first if needed. */
    suspend fun sharingCard(name: String?): SharingCard = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            val had = s.sharingName() != null
            val card = s.sharingCard(name)
            if (!had) persist(s)
            card
        }
    }

    fun sharingName(): String? = session?.sharingName()

    /** Join a shared collection with the owner's invite link. */
    suspend fun joinShared(link: String): SharedInfo = withContext(Dispatchers.IO) {
        sharedLock.withLock {
            lock.withLock {
                val s = session ?: throw IllegalStateException("locked")
                val info = s.sharedJoin(link, deviceName())
                writeShared(info.id, s.sharedBytes(info.id))
                persist(s)
                info
            }
        }
    }

    /** Leave a collection you are a member of (an owner deletes it on a computer). */
    suspend fun leaveShared(id: String) = withContext(Dispatchers.IO) {
        sharedLock.withLock {
            lock.withLock {
                val s = session ?: throw IllegalStateException("locked")
                s.sharedLeave(id)
                sharedFile(id).delete()
                persist(s)
            }
        }
    }

    /** Move one of the person's own items into a collection, or one of its items out of it. */
    suspend fun moveShared(itemId: String, collection: String, into: Boolean) = withContext(Dispatchers.IO) {
        lock.withLock {
            val s = session ?: throw IllegalStateException("locked")
            if (into) s.sharedMoveIn(collection, itemId) else s.sharedMoveOut(collection, itemId)
            writeShared(collection, s.sharedBytes(collection))
            persist(s)
            sharedSyncInBackground()
        }
    }

    // ---- live updates ---------------------------------------------------------

    private var live: Job? = null

    /**
     * Keep the open vault current without a manual refresh: while it is
     * unlocked and the app is showing, ask the server every
     * [Settings.liveSyncSeconds] seconds whether anything changed. The server
     * answers "unchanged" without sending the file, so a quiet vault costs
     * a few hundred bytes per check. The sync server has no push channel
     * (a phone would need Google's or Apple's push service for that), so
     * this is polling.
     */
    @Synchronized
    fun startLive() {
        if (live?.isActive == true || session == null) return
        live = scope.launch {
            while (isActive && session != null) {
                val every = settings.liveSyncSeconds
                if (every <= 0) { delay(IDLE_CHECK_MS); continue }
                delay(every * 1000L)
                if (session == null || !foreground) continue
                runCatching { syncCloudNow() }
                runCatching { syncSharedNow() }
            }
        }
    }

    @Synchronized
    fun stopLive() {
        live?.cancel()
        live = null
    }

    @Volatile private var foreground = true

    /** The app came to or left the foreground (called from the process lifecycle). */
    fun setForeground(on: Boolean) {
        foreground = on
        if (on) startLive()
    }

    // ---- reset ------------------------------------------------------------------

    /** Remove the vault from this phone (the synced copy is left alone). */
    fun removeFromDevice() {
        leaveCloud()
        lock()
        sharedDir.deleteRecursively()
        quickUnlock.disable()
        file.delete()
        settings.syncUri = null
        refreshState()
    }

    companion object {
        const val FULL_UNLOCK_EVERY_MS = 14L * 24 * 60 * 60 * 1000
        private const val IDLE_CHECK_MS = 5_000L
    }
}
