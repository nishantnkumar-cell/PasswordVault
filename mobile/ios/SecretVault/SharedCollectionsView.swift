import SwiftUI

/// Settings › Shared Collections: the family collections this person
/// belongs to (docs/sharing.md). A phone is a member's device: it joins with
/// an invite link, reads and edits items, and syncs. Making a collection and
/// adding or removing people are done in the desktop app.
struct SharedCollectionsView: View {
    @Environment(VaultModel.self) private var vault
    @State private var joining = false
    @State private var showCard = false
    @State private var leaving: SharedInfo?
    @State private var live = Prefs.liveSyncSeconds
    @State private var error: String?

    var body: some View {
        let _ = vault.revision
        Form {
            Section {
                ForEach(vault.shared, id: \.id) { c in
                    NavigationLink {
                        SharedItemsView(collection: c)
                    } label: {
                        VStack(alignment: .leading) {
                            Text(c.name)
                            Text(SharedCollectionsView.line(c)).font(.caption).foregroundStyle(c.error == nil ? Color.secondary : Palette.warn)
                        }
                    }
                    .swipeActions {
                        Button("Leave", role: .destructive) { leaving = c }
                    }
                }
                Button { joining = true } label: { Label("Join a Shared Collection", systemImage: "person.2.badge.plus") }
                Button { showCard = true } label: { Label("Your Sharing Card", systemImage: "person.text.rectangle") }
            } footer: {
                Text("The owner adds your sharing card first, then sends an invite link. Making a collection and adding or removing people are done in the desktop app.")
            }
            Section {
                Picker("Check for Changes", selection: $live) {
                    ForEach([0, 15, 30, 60, 300], id: \.self) { Text(Self.liveLabel($0)).tag($0) }
                }
                .onChange(of: live) { _, v in Prefs.liveSyncSeconds = v }
            } footer: {
                Text(vault.sharedError ?? "While the app is open and unlocked it asks your sync server whether anything changed, and merges it. The server has no push channel, so this is a quick check, not a live connection.")
            }
            if let error { Section { Text(error).foregroundStyle(.red) } }
        }
        .navigationTitle("Shared Collections")
        .refreshable { await vault.syncNow() }
        .sheet(isPresented: $joining) { NavigationStack { JoinSharedView() } }
        .sheet(isPresented: $showCard) { NavigationStack { SharingCardView() } }
        .confirmationDialog(
            leaving.map { $0.owner ? "\($0.name) is yours" : "Leave \($0.name)?" } ?? "",
            isPresented: Binding(get: { leaving != nil }, set: { if !$0 { leaving = nil } }),
            titleVisibility: .visible
        ) {
            if let c = leaving, !c.owner {
                Button("Leave", role: .destructive) {
                    Task {
                        do { try await vault.leaveShared(c.id) } catch { self.error = describe(error) }
                    }
                }
            }
        } message: {
            Text(leaving?.owner == true
                 ? "Leaving a collection you made deletes it for everyone. Do that in the desktop app."
                 : "This device's access is removed and the collection's items disappear from this device. The others keep theirs.")
        }
    }

    static func line(_ c: SharedInfo) -> String {
        if let e = c.error { return e }
        let people = c.members.count
        return "\(c.owner ? "You made it" : "Member") · \(people) \(people == 1 ? "person" : "people") · \(c.items) item\(c.items == 1 ? "" : "s")"
    }

    static func liveLabel(_ s: Int) -> String {
        switch s {
        case 0: "Only When I Sync"
        case 1..<60: "\(s) Seconds"
        default: "\(s / 60) Minute\(s / 60 == 1 ? "" : "s")"
        }
    }
}

/// The items of one collection.
struct SharedItemsView: View {
    @Environment(VaultModel.self) private var vault
    let collection: SharedInfo
    @State private var newKind: Kind?

    var body: some View {
        let _ = vault.revision
        let items = vault.sharedItems[collection.id] ?? []
        List {
            if let e = vault.shared.first(where: { $0.id == collection.id })?.error {
                Section { Text(e).foregroundStyle(Palette.warn) }
            }
            ForEach(items, id: \.id) { item in
                NavigationLink {
                    ItemDetailView(id: item.id, collection: collection.id)
                } label: {
                    VStack(alignment: .leading) {
                        Text(item.title)
                        if !item.subtitle.isEmpty { Text(item.subtitle).font(.caption).foregroundStyle(.secondary) }
                    }
                }
            }
        }
        .overlay {
            if items.isEmpty && collection.error == nil {
                ContentUnavailableView("No Items Yet", systemImage: "person.2", description: Text("Items added here are shared with everyone in \(collection.name)."))
            }
        }
        .navigationTitle(collection.name)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    ForEach([Kind.login, .note, .card, .identity], id: \.self) { k in
                        Button { newKind = k } label: { Label(k.label, systemImage: k.symbol) }
                    }
                } label: { Label("New Item", systemImage: "plus") }
            }
        }
        .sheet(item: $newKind) { k in
            NavigationStack {
                ItemEditorView(id: nil, kind: k, existing: nil, collection: collection.id) { _ in newKind = nil }
            }
        }
    }
}

private struct JoinSharedView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss
    @State private var link = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                TextField("Invite link", text: $link, axis: .vertical)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .lineLimit(1...4)
            } footer: {
                Text("The owner adds your sharing card first, then sends an invite link (valid 10 minutes). Paste it here.")
            }
            Section {
                Button {
                    busy = true
                    error = nil
                    let l = link.trimmingCharacters(in: .whitespacesAndNewlines)
                    Task {
                        do { try await vault.joinShared(link: l); dismiss() } catch { self.error = describe(error) }
                        busy = false
                    }
                } label: {
                    HStack { Text("Join"); if busy { Spacer(); ProgressView() } }
                }
                .disabled(busy || link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            if let error { Section { Text(error).foregroundStyle(.red) } }
        }
        .navigationTitle("Join")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
    }
}

private struct SharingCardView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var card: SharingCard?
    @State private var error: String?

    var body: some View {
        Form {
            if vault.sharingName == nil && card == nil {
                Section {
                    TextField("Your name, as the others see it", text: $name)
                }
            }
            if let card {
                Section("Safety Code") {
                    Text(card.safety).font(.system(.title3, design: .monospaced))
                    Text("Read it to the owner, in person or by phone, so they know the card is yours.").font(.footnote).foregroundStyle(.secondary)
                }
                Section("Card") {
                    Text(card.card).font(.footnote).textSelection(.enabled)
                    Button("Copy") { SecureClipboard.copy(card.card, sensitive: false) }
                }
            } else {
                Section {
                    Button(vault.sharingName == nil ? "Make Card" : "Show Card") {
                        do { card = try vault.sharingCard(name: name.isEmpty ? nil : name) } catch { self.error = describe(error) }
                    }
                    .disabled(vault.sharingName == nil && name.trimmingCharacters(in: .whitespaces).isEmpty)
                } footer: {
                    Text("Send the card to the person who made the collection. They add you with it, then send you an invite link.")
                }
            }
            if let error { Section { Text(error).foregroundStyle(.red) } }
        }
        .navigationTitle("Sharing Card")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
    }
}
