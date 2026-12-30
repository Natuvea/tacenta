import SwiftUI

/// The licences of the software in the app, as they ask to be shown. In
/// pieces, so a long text opens at once.
struct LicencesView: View {
    nonisolated static let files = ["NOTICE", "LICENSE", "THIRD_PARTY_NOTICES", "MPL-SOURCE-OFFER.txt"]
    @State private var parts: [String] = []

    /// Every text there is, cut at the empty lines.
    nonisolated static func read(from bundle: Bundle = .main) -> [String] {
        files.compactMap { name in
            bundle.url(forResource: name, withExtension: nil).flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        }
        .flatMap { $0.components(separatedBy: "\n\n") }
        .filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                ForEach(parts.indices, id: \.self) { Text(parts[$0]).font(.caption) }
            }
            .padding()
        }
        .navigationTitle("Licences")
        .task { parts = await Task.detached { Self.read() }.value }
    }
}
