import SwiftUI

/// Weak, reused and old passwords, and sites with two-step sign-in to add.
struct HealthView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(\.openURL) private var openURL
    @State private var report: HealthSummary?
    @State private var error: String?

    var body: some View {
        List {
            if let error {
                Text(error).foregroundStyle(Palette.warn)
            }
            if let r = report {
                Text("Checked \(r.checked) logins on this device. Nothing about your passwords is sent anywhere. Breached passwords are not checked on phones yet.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                ForEach(Array(r.reused.enumerated()), id: \.offset) { n, group in
                    section("Reused password \(n + 1)", group.items, .reused)
                }
                section("Weak", r.weak, .weak)
                section("Old", r.old, .old)
                section("Two-step available", r.twoStep, .twoStep)
            } else {
                ProgressView("Checking your logins…")
            }
        }
        .navigationTitle("Password Health")
        // Checked again whenever the items change (a dismissal saves one).
        .task(id: vault.items.map(\.id)) { report = await vault.health() }
    }

    @ViewBuilder
    private func section(_ name: String, _ entries: [HealthEntry], _ reason: HealthReason) -> some View {
        if !entries.isEmpty {
            Section(name) {
                ForEach(entries, id: \.id) { entry in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(entry.title).font(.headline)
                        HStack(spacing: 16) {
                            if let url = entry.changeUrl.flatMap(URL.init(string:)) {
                                Button("Change password") { openURL(url) }
                            }
                            if let url = entry.site.flatMap(URL.init(string:)) {
                                Button("Open site") { openURL(url) }
                            }
                            Button("Dismiss") { dismiss(entry.id, reason) }
                        }
                        // Each button takes only its own taps in a list row.
                        .buttonStyle(.borderless)
                        .font(.subheadline)
                    }
                }
            }
        }
    }

    private func dismiss(_ id: String, _ reason: HealthReason) {
        do {
            try vault.dismissHealth(id, reason: reason)
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
        Task { report = await vault.health() }
    }
}
