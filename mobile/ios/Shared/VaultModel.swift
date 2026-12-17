import AuthenticationServices
import Foundation
import Observation
#if canImport(UIKit)
import UIKit
#endif

/// The one vault on this device, shared by the app and the AutoFill
/// extension: its file, its unlocked session and the folder sync. Argon2
/// and file work run off the main actor.
@MainActor
@Observable
final class VaultModel {
    enum State: Equatable {
        case noVault
        case locked(quickUnlock: Bool, hasPassword: Bool)
        case unlocked
    }

    struct SyncStatus: Equatable {
        /// Folder sync (iCloud Drive or another Files location).
        var enabled = false
        /// Cloud sync: the server's address.
        var cloud: String?
        var busy = false
        var last: Date?
        var error: String?
        var needsPassword = false
        var conflicts = 0
    }

    private(set) var state: State = .noVault
    private(set) var items: [ItemSummary] = []
    private(set) var sync = SyncStatus()
    /// The shared collections this person belongs to (docs/sharing.md).
    private(set) var shared: [SharedInfo] = []
    private(set) var sharedItems: [String: [ItemSummary]] = [:]
    private(set) var sharedError: String?
    /// Bumped on every change so open detail views reload.
    private(set) var revision = 0
    /// An `otpauth://` link iOS handed us (a setup QR code or link), waiting
    /// until the vault is open to become a new item.
    var pendingCodeSetup: CodeSetup?

    @ObservationIgnored private var session: VaultSession?
    @ObservationIgnored private var liveTask: Task<Void, Never>?
    @ObservationIgnored fileprivate var sharedBusy = false
    @ObservationIgnored fileprivate(set) var foreground = true
    /// The AutoFill extension turns this off: it fills from the local copy
    /// and leaves the (possibly slow) iCloud merge to the app.
    @ObservationIgnored var syncOnOpen = true

    init() { refreshState() }

    var isUnlocked: Bool { session != nil }

    func refreshState() {
        sync.enabled = Prefs.syncBookmark != nil
        sync.cloud = CloudAccess.isOn ? (CloudAccess.server ?? "your sync server") : nil
        if session != nil { state = .unlocked; return }
        guard let data = try? Data(contentsOf: AppGroup.vaultFile), let locked = try? LockedVault(bytes: data) else {
            state = .noVault
            return
        }
        state = .locked(
            quickUnlock: QuickUnlock.isEnabled && !Prefs.fullUnlockDue,
            hasPassword: locked.hasPasswordSlot()
        )
    }

    // MARK: Creating and joining

    /// Create a vault; returns the recovery code to show once.
    func create(password: String) async throws -> String {
        let device = Prefs.deviceId
        let nv = try await Task.detached { try createVault(password: password, device: device) }.value
        session = nv.session
        try writeLocal(try nv.session.toBytes())
        Prefs.lastFullUnlock = Date()
        afterOpen()
        return nv.recoveryCode
    }

    /// Join a vault kept in iCloud Drive or another Files location: copy it
    /// here and keep it merged from then on.
    func join(url: URL) throws {
        let bookmark = try withAccess(url) {
            _ = try LockedVault(bytes: try Data(contentsOf: url))
            try writeLocal(try Data(contentsOf: url))
            return try url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil)
        }
        Prefs.syncBookmark = bookmark
        refreshState()
    }

    /// Join cloud sync with a link from a computer (Add a device on its Sync
    /// page, or `vault cloud link`) when there is no vault here yet: keep
    /// this device's access and the downloaded vault, which then opens with
    /// the master password.
    func joinCloud(link: String) async throws {
        let name = deviceName()
        let j = try await Task.detached { try cloudJoin(link: link, name: name) }.value
        guard let file = j.file else {
            _ = try? await Task.detached { try cloudLeave(access: j.access) }.value
            throw MobileError.Invalid(message: "The vault is not on the server yet. Open the vault on your computer with its sync helper running, then make a new link.")
        }
        _ = try LockedVault(bytes: file)
        try CloudAccess.save(j.access)
        CloudAccess.version = j.version
        CloudAccess.server = j.server
        CloudAccess.dirty = false
        try writeLocal(file)
        refreshState()
    }

    /// Turn cloud sync on for the open vault with a link from a computer.
    /// The vault on the server must be this one; the two are merged.
    func addCloud(link: String) async throws {
        let s = try unlocked()
        let name = deviceName()
        let j = try await Task.detached { try cloudJoin(link: link, name: name) }.value
        if let file = j.file, (try? LockedVault(bytes: file).vaultId()) != s.vaultId() {
            _ = try? await Task.detached { try cloudLeave(access: j.access) }.value
            throw MobileError.DifferentVault(message: "The vault on that server is a different vault from the one on this device. Remove this one first (Settings, Remove from This Device) to use that one.")
        }
        try CloudAccess.save(j.access)
        CloudAccess.server = j.server
        CloudAccess.version = nil
        CloudAccess.dirty = true
        refreshState()
        await syncNow()
    }

    /// Stop cloud sync here: this device's access on the server is deleted;
    /// the vault stays on this device and on the server.
    func leaveCloud() async {
        if let a = CloudAccess.access {
            _ = try? await Task.detached { try cloudLeave(access: a) }.value
        }
        CloudAccess.clear()
        sync.error = nil
        refreshState()
    }

    private func deviceName() -> String {
        #if canImport(UIKit)
        return UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #else
        return "iPhone"
        #endif
    }

    // MARK: Unlocking

    func unlock(password: String) async throws {
        try await open(full: true) { try $0.unlockPassword(password: password, device: $1) }
    }

    func unlock(recoveryCode: String) async throws {
        try await open(full: true) { try $0.unlockRecovery(code: recoveryCode, device: $1) }
    }

    func unlockWithBiometrics() async throws {
        let (wrap, parked) = try await QuickUnlock.unwrap(reason: "Unlock Secret Vault")
        do {
            try await open(full: false) { try $0.resume(parked: parked, wrap: wrap, device: $1) }
        } catch let e as MobileError {
            // The key was rotated on another device, or the file was replaced.
            QuickUnlock.disable()
            refreshState()
            throw e
        }
    }

    private func open(full: Bool, _ unlock: @escaping @Sendable (LockedVault, UInt64) throws -> VaultSession) async throws {
        let device = Prefs.deviceId
        let s = try await Task.detached {
            let locked = try LockedVault(bytes: try Data(contentsOf: AppGroup.vaultFile))
            return try unlock(locked, device)
        }.value
        session = s
        if full { Prefs.lastFullUnlock = Date() }
        afterOpen()
        if syncOnOpen { await syncNow() }
    }

    private func afterOpen() {
        if let s = session { loadShared(s) }
        reloadItems()
        state = .unlocked
        startLive()
    }

    func enableQuickUnlock() throws {
        guard let s = session else { return }
        try QuickUnlock.enable { try s.park(wrap: $0) }
    }

    func lock() {
        stopLive()
        session = nil
        items = []
        shared = []
        sharedItems = [:]
        refreshState()
    }

    // MARK: Reading and editing

    private func reloadItems() {
        items = session?.items() ?? []
        reloadShared()
        revision += 1
        if Prefs.keyboardSuggestions { publishIdentities() }
    }

    /// `collection` is a shared collection's ID, or nil for the person's own vault.
    func item(_ id: String, collection: String? = nil) -> ItemDetail? {
        if let c = collection { return try? session?.sharedItem(id: c, item: id) }
        return try? session?.item(id: id)
    }

    func totp(_ id: String, collection: String? = nil) -> TotpCode? {
        guard let s = session else { return nil }
        let now = UInt64(Date().timeIntervalSince1970)
        if let c = collection { return (try? s.sharedTotp(id: c, item: id, now: now)) ?? nil }
        return try? s.totp(id: id, now: now)
    }

    func logins(for domain: String) -> [ItemSummary] { session?.loginsFor(page: domain) ?? [] }

    func slots() -> [SlotInfo] { session?.slots() ?? [] }

    /// The encrypted vault file as it stands, for saving a synced copy.
    func fileBytes() -> Data? { try? session?.toBytes() }

    @discardableResult
    func save(id: String?, edit: ItemEdit, collection: String? = nil) throws -> String {
        guard let s = session else { throw MobileError.Invalid(message: "The vault is locked.") }
        if let c = collection {
            let newId = try s.sharedSaveItem(id: c, item: id, edit: edit)
            try persistShared(s, c)
            return newId
        }
        mergeFolder(s, password: nil)
        let newId = try s.saveItem(id: id, edit: edit)
        try persist(s)
        return newId
    }

    /// Adds a one-time code to the login `to`, or to a new login.
    @discardableResult
    func addCode(_ input: String, title: String, account: String, to: String?) throws -> String {
        guard let s = session else { throw MobileError.Invalid(message: "The vault is locked.") }
        mergeFolder(s, password: nil)
        let id = try s.addCode(input: input, title: title, account: account, to: to)
        try persist(s)
        return id
    }

    // MARK: Password health

    /// Password health of this person's own items; nil when locked.
    func health() async -> HealthSummary? {
        guard let s = session else { return nil }
        return await Task.detached { s.health() }.value
    }

    /// Hide one health finding for one item, and save.
    func dismissHealth(_ id: String, reason: HealthReason) throws {
        guard let s = session else { return }
        mergeFolder(s, password: nil)
        try s.dismissHealth(id: id, reason: reason)
        try persist(s)
    }

    // MARK: Passkeys (the AutoFill extension, iOS's passkey sheets)

    func passkeys(for rpId: String, allow: [Data]) -> [PasskeyIdentity] {
        (try? session?.passkeysFor(rpId: rpId, allow: allow)) ?? []
    }

    /// Make and save a passkey before the website is answered.
    func createPasskey(rpId: String, userHandle: Data, userName: String, exclude: [Data]) throws -> PasskeyMade {
        guard let s = session else { throw MobileError.Invalid(message: "The vault is locked.") }
        mergeFolder(s, password: nil)
        let made = try s.passkeyCreate(rpId: rpId, userHandle: userHandle, userName: userName,
                                       userDisplayName: userName, exclude: exclude, userVerified: true)
        try persist(s)
        refreshSuggestions()
        return made
    }

    func signPasskey(itemId: String, rpId: String, clientDataHash: Data) throws -> PasskeySigned {
        guard let s = session else { throw MobileError.Invalid(message: "The vault is locked.") }
        return try s.passkeySign(itemIdHex: itemId, rpId: rpId, clientDataHash: clientDataHash, userVerified: true)
    }

    func delete(id: String, collection: String? = nil) throws {
        guard let s = session else { return }
        if let c = collection {
            try s.sharedDeleteItem(id: c, item: id)
            try persistShared(s, c)
            return
        }
        mergeFolder(s, password: nil)
        try s.deleteItem(id: id)
        try persist(s)
    }

    // MARK: Unlock methods, import and keys

    private func unlocked() throws -> VaultSession {
        guard let s = session else { throw MobileError.Invalid(message: "The vault is locked.") }
        return s
    }

    /// After a change to the unlock methods: save, and park the key again
    /// for Face ID or Touch ID when the vault key changed.
    private func afterSlotChange(_ s: VaultSession, rekeyed: Bool) throws {
        try persist(s)
        if rekeyed && QuickUnlock.isEnabled {
            do { try enableQuickUnlock() } catch { QuickUnlock.disable() }
        }
    }

    /// Replace the master password. Argon2id runs several times, off the main actor.
    func changePassword(current: String, new: String) async throws {
        let s = try unlocked()
        mergeFolder(s, password: nil)
        try await Task.detached { try s.changePassword(current: current, new: new) }.value
        Prefs.lastFullUnlock = Date()
        try afterSlotChange(s, rekeyed: false)
    }

    /// A new recovery code (shown once); older codes stop working.
    func newRecoveryCode() async throws -> String {
        let s = try unlocked()
        mergeFolder(s, password: nil)
        let code = try await Task.detached { try s.newRecoveryCode() }.value
        try afterSlotChange(s, rekeyed: false)
        return code
    }

    func removeSlot(_ id: String) throws {
        let s = try unlocked()
        mergeFolder(s, password: nil)
        try s.removeSlot(id: id)
        try afterSlotChange(s, rekeyed: false)
    }

    /// Lost or stolen device or key: new vault key, only this password and a
    /// new recovery code (returned) remain.
    func revokeOthers(password: String) async throws -> String {
        let s = try unlocked()
        mergeFolder(s, password: nil)
        let code = try await Task.detached { try s.revokeOthers(password: password) }.value
        Prefs.lastFullUnlock = Date()
        try afterSlotChange(s, rekeyed: true)
        return code
    }

    /// Import a Bitwarden JSON or a password CSV picked in Files.
    func importFile(_ url: URL) throws -> ImportResult {
        let s = try unlocked()
        let text = try withAccess(url) { () throws -> String in
            let data = try coordinatedRead(url)
            guard let t = String(data: data, encoding: .utf8) else {
                throw MobileError.Invalid(message: "That file isn't a text export. Export as CSV or unencrypted JSON.")
            }
            return t
        }
        mergeFolder(s, password: nil)
        let r = try s.importExport(data: text)
        try persist(s)
        return r
    }

    /// Delete an export file after importing it: it holds every password in plain text.
    func deleteFile(_ url: URL) throws {
        try withAccess(url) {
            var err: NSError?
            var result: Result<Void, Error> = .success(())
            NSFileCoordinator().coordinate(writingItemAt: url, options: .forDeleting, error: &err) { u in
                result = Result { try FileManager.default.removeItem(at: u) }
            }
            if let err { throw err }
            try result.get()
        }
    }

    func keyPublic(_ id: String) -> KeyPublic? { (try? session?.keyPublic(id: id)) ?? nil }

    @discardableResult
    func generateSshKey(title: String, kind: SshKeyKind, confirm: Bool) throws -> String {
        let s = try unlocked()
        mergeFolder(s, password: nil)
        let id = try s.generateSshKey(title: title, kind: kind, confirm: confirm)
        try persist(s)
        return id
    }

    // MARK: Files

    private func persist(_ s: VaultSession) throws {
        let bytes = try s.toBytes()
        try writeLocal(bytes)
        if let url = syncURL() {
            do { try withAccess(url) { try coordinatedWrite(bytes, to: url) } }
            catch { sync.error = "Could not write the synced copy: \(describe(error))" }
        }
        reloadItems()
        if CloudAccess.isOn {
            CloudAccess.dirty = true
            // The AutoFill extension leaves the upload to the app.
            if syncOnOpen { Task { await syncCloud(s, password: nil) } }
        }
    }

    private func writeLocal(_ bytes: Data) throws {
        try bytes.write(to: AppGroup.vaultFile, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    // MARK: Sync

    private func syncURL() -> URL? {
        guard let b = Prefs.syncBookmark else { return nil }
        var stale = false
        guard let url = try? URL(resolvingBookmarkData: b, options: [], relativeTo: nil, bookmarkDataIsStale: &stale) else { return nil }
        if stale, let fresh = try? withAccess(url, { try url.bookmarkData() }) { Prefs.syncBookmark = fresh }
        return url
    }

    /// Use `url` (picked in Files) as the synced copy. `create` writes this
    /// vault there first; otherwise the file must be this vault.
    func setSync(url: URL?, create: Bool) async {
        guard let url else {
            Prefs.syncBookmark = nil
            sync = SyncStatus(cloud: sync.cloud)
            return
        }
        do {
            let bookmark = try withAccess(url) {
                if create, let s = session { try coordinatedWrite(try s.toBytes(), to: url) }
                return try url.bookmarkData()
            }
            Prefs.syncBookmark = bookmark
            sync = SyncStatus(enabled: true)
            await syncNow()
        } catch {
            sync.error = describe(error)
        }
    }

    /// Merge the synced copy now. Pass the master password after a re-key.
    func syncNow(password: String? = nil) async {
        guard let s = session else { return }
        mergeFolder(s, password: password)
        await syncCloud(s, password: password)
        await syncShared(s)
    }

    /// Merge with the cloud sync server's copy, and upload when it lacks
    /// something. The network part runs off the main actor.
    private func syncCloud(_ s: VaultSession, password: String?) async {
        guard let access = CloudAccess.access, !sync.busy else { return }
        sync.busy = true
        defer { sync.busy = false }
        let known = CloudAccess.version
        let dirty = CloudAccess.dirty
        do {
            let r = try await Task.detached {
                try s.cloudSync(access: access, known: known, dirty: dirty, password: password)
            }.value
            CloudAccess.version = r.version
            CloudAccess.dirty = false
            if r.changed {
                try writeLocal(try s.toBytes())
                reloadItems()
            }
            sync.last = Date()
            sync.error = nil
            sync.needsPassword = false
            sync.conflicts += Int(r.conflicts)
        } catch MobileError.Rekeyed(let m) {
            sync.error = m
            sync.needsPassword = true
        } catch {
            sync.error = describe(error)
        }
    }

    private func mergeFolder(_ s: VaultSession, password: String?) {
        guard let url = syncURL() else { return }
        do {
            try withAccess(url) {
                let theirs = try coordinatedRead(url)
                let r = try s.merge(bytes: theirs, password: password)
                if r.changed { try writeLocal(try s.toBytes()) }
                if r.changed || r.otherBehind { try coordinatedWrite(try s.toBytes(), to: url) }
                sync.last = Date()
                sync.error = nil
                sync.needsPassword = false
                sync.conflicts += Int(r.conflicts)
                if r.changed { reloadItems() }
            }
        } catch MobileError.Rekeyed(let m) {
            sync.error = m
            sync.needsPassword = true
        } catch MobileError.BadFile {
            sync.error = "The synced copy is incomplete; trying again later."
        } catch {
            sync.error = describe(error)
        }
    }

    private func withAccess<T>(_ url: URL, _ body: () throws -> T) throws -> T {
        let ok = url.startAccessingSecurityScopedResource()
        defer { if ok { url.stopAccessingSecurityScopedResource() } }
        return try body()
    }

    /// Reads through NSFileCoordinator so iCloud Drive downloads the latest
    /// version first.
    private func coordinatedRead(_ url: URL) throws -> Data {
        try? FileManager.default.startDownloadingUbiquitousItem(at: url)
        var result: Result<Data, Error> = .failure(CocoaError(.fileReadUnknown))
        var err: NSError?
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &err) { u in
            result = Result { try Data(contentsOf: u) }
        }
        if let err { throw err }
        return try result.get()
    }

    private func coordinatedWrite(_ data: Data, to url: URL) throws {
        var result: Result<Void, Error> = .success(())
        var err: NSError?
        NSFileCoordinator().coordinate(writingItemAt: url, options: .forReplacing, error: &err) { u in
            result = Result { try data.write(to: u, options: .atomic) }
        }
        if let err { throw err }
        try result.get()
    }

    // MARK: AutoFill suggestions

    /// Re-send the suggestions, e.g. after AutoFill was switched on in iOS
    /// Settings while the vault was open.
    func refreshSuggestions() {
        if Prefs.keyboardSuggestions { publishIdentities() }
    }

    /// Tell iOS which sites have logins and passkeys so the QuickType bar and
    /// passkey sheets can offer them. Usernames, sites and passkey IDs only;
    /// passwords and keys stay in the vault.
    private func publishIdentities() {
        guard let s = session else { return }
        var ids: [any ASCredentialIdentity] = []
        for summary in items where summary.kind == .login {
            guard let detail = try? s.item(id: summary.id) else { continue }
            for u in detail.urls {
                guard let host = hostOf(url: u.url) else { continue }
                let service = ASCredentialServiceIdentifier(identifier: host, type: .domain)
                ids.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: detail.username, recordIdentifier: summary.id))
            }
        }
        for p in s.passkeyIdentities() {
            ids.append(ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: p.rpId, userName: p.userName,
                credentialID: p.credentialId, userHandle: p.userHandle, recordIdentifier: p.itemId))
        }
        // The async calls: `ids` is handed over, not shared with a callback.
        Task {
            guard await ASCredentialIdentityStore.shared.state().isEnabled else { return }
            try? await ASCredentialIdentityStore.shared.replaceCredentialIdentities(ids)
        }
    }

    // MARK: Reset

    /// Remove the vault from this device (the synced copy is left alone).
    func removeFromDevice() {
        lock()
        try? FileManager.default.removeItem(at: Self.sharedDir)
        QuickUnlock.disable()
        try? FileManager.default.removeItem(at: AppGroup.vaultFile)
        Prefs.syncBookmark = nil
        if let a = CloudAccess.access {
            Task.detached { _ = try? cloudLeave(access: a) }
        }
        CloudAccess.clear()
        ASCredentialIdentityStore.shared.removeAllCredentialIdentities { _, _ in }
        refreshState()
    }
}

// MARK: - Shared collections and live updates

extension VaultModel {
    static var sharedDir: URL { AppGroup.container.appendingPathComponent("shared", isDirectory: true) }

    private static func sharedFile(_ id: String) -> URL { sharedDir.appendingPathComponent("\(id).svault") }

    fileprivate func loadShared(_ s: VaultSession) {
        for c in s.sharedList() {
            if let data = try? Data(contentsOf: Self.sharedFile(c.id)) { _ = try? s.sharedLoad(id: c.id, bytes: data) }
        }
    }

    fileprivate func reloadShared() {
        guard let s = session else { return }
        let list = s.sharedList()
        shared = list
        var map: [String: [ItemSummary]] = [:]
        for c in list where c.error == nil { map[c.id] = (try? s.sharedItems(id: c.id)) ?? [] }
        sharedItems = map
    }

    private func writeShared(_ s: VaultSession, _ id: String) throws {
        try FileManager.default.createDirectory(at: Self.sharedDir, withIntermediateDirectories: true)
        try s.sharedBytes(id: id).write(to: Self.sharedFile(id), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    /// Write a collection's file after a change, then send it in the background.
    fileprivate func persistShared(_ s: VaultSession, _ id: String) throws {
        try writeShared(s, id)
        reloadItems()
        if syncOnOpen { Task { await syncShared(s) } }
    }

    /// Merge every collection with the server's copy and upload what it lacks.
    func syncShared(_ s: VaultSession) async {
        guard !sharedBusy, !s.sharedList().isEmpty else { return }
        sharedBusy = true
        defer { sharedBusy = false }
        var problem: String?
        for c in s.sharedList() {
            do {
                let r = try await Task.detached { try s.sharedSync(id: c.id) }.value
                if r.changed { try writeShared(s, c.id) }
            } catch {
                problem = describe(error)
            }
        }
        if session === s {
            reloadItems()
            sharedError = problem
        }
    }

    /// This person's card for a collection's owner; makes the identity first if needed.
    func sharingCard(name: String?) throws -> SharingCard {
        let s = try unlocked()
        let had = s.sharingName() != nil
        let card = try s.sharingCard(name: name)
        if !had { try persist(s) }
        return card
    }

    var sharingName: String? { session?.sharingName() }

    /// Join a shared collection with the owner's invite link.
    func joinShared(link: String) async throws {
        let s = try unlocked()
        let name = deviceName()
        let info = try await Task.detached { try s.sharedJoin(link: link, deviceName: name) }.value
        try writeShared(s, info.id)
        try persist(s)
    }

    /// Leave a collection you are a member of (an owner deletes it on a computer).
    func leaveShared(_ id: String) async throws {
        let s = try unlocked()
        try await Task.detached { try s.sharedLeave(id: id) }.value
        try? FileManager.default.removeItem(at: Self.sharedFile(id))
        try persist(s)
    }

    /// Move one of the person's own items into a collection, or one of its items out of it.
    func moveShared(item: String, collection: String, into: Bool) throws {
        let s = try unlocked()
        if into { try s.sharedMoveIn(id: collection, item: item) } else { try s.sharedMoveOut(id: collection, item: item) }
        try writeShared(s, collection)
        try persist(s)
        if syncOnOpen { Task { await syncShared(s) } }
    }

    /// Keep the open vault current without a manual refresh: while it is
    /// unlocked and the app is showing, ask the server every
    /// `Prefs.liveSyncSeconds` whether anything changed. The server answers
    /// "unchanged" without sending the file. It has no push channel (that
    /// would need Apple's push service and a developer account), so this is
    /// a quick check, not a live connection.
    func startLive() {
        guard syncOnOpen, liveTask == nil else { return }
        liveTask = Task { [weak self] in
            while !Task.isCancelled {
                let every = Prefs.liveSyncSeconds
                try? await Task.sleep(for: .seconds(every > 0 ? every : 5))
                guard !Task.isCancelled, let self, every > 0, let s = self.session else { continue }
                if self.foreground {
                    await self.syncCloud(s, password: nil)
                    await self.syncShared(s)
                }
            }
        }
    }

    func stopLive() {
        liveTask?.cancel()
        liveTask = nil
    }

    func setForeground(_ on: Bool) {
        foreground = on
        if on, session != nil { startLive() }
    }
}
