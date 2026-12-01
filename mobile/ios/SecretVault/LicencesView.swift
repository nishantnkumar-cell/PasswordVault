import SwiftUI

/// Secret Vault's licence and the notices for the libraries in the app,
/// written at build time by contrib/release/notices.py.
struct LicencesView: View {
    @State private var paragraphs: [String] = []

    var body: some View {
        ScrollView {
            // Lazy: the notices run to thousands of lines.
            LazyVStack(alignment: .leading, spacing: 12) {
                ForEach(Array(paragraphs.enumerated()), id: \.offset) { _, text in
                    Text(verbatim: text)
                        .font(.footnote)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
            }
            .padding()
        }
        .navigationTitle("Licences")
        .task { paragraphs = Self.load() }
    }

    static func load() -> [String] {
        let files = [("LICENSE", "md"), ("THIRD-PARTY-NOTICES", "txt")]
        let parts = files.flatMap { name, type -> [String] in
            guard let url = Bundle.main.url(forResource: name, withExtension: type),
                  let text = try? String(contentsOf: url, encoding: .utf8)
            else { return [] }
            return text.components(separatedBy: "\n\n").filter { !$0.isEmpty }
        }
        return parts.isEmpty ? ["The licence notices are missing from this build."] : parts
    }
}
