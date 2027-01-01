import SwiftUI
import Tacenta

/// Before anything else, once, and again when the terms change.
struct AgreeView: View {
    @EnvironmentObject var model: AppModel
    private let policy = Policy.shared

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text(policy.agree.title).font(.largeTitle.bold())
                ForEach(policy.agree.lines, id: \.self) { Text($0) }
                Link(policy.links.terms, destination: policy.terms)
                Link(policy.links.privacy, destination: policy.privacy)
                Button(policy.agree.button) { model.agree() }
                    .buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
        }
    }
}

/// A report about a friend. The app sends nothing itself: the person sees all
/// of it, and sends it from their own email.
struct ReportView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openURL) private var openURL
    let user: String
    @State private var reason: Int?
    @State private var picked: Set<String> = []
    @State private var said: String?
    private let policy = Policy.shared

    /// Their latest messages, the newest first, as they were when this
    /// opened: one that arrives now must not push out one that is picked.
    @State private var theirs: [ChatLine] = []

    private func text(_ reason: Int) -> String {
        policy.reportText(about: user, by: model.address, reason: reason,
                          messages: theirs.reversed().filter { picked.contains($0.id) }.map { ($0.at, $0.text) })
    }

    var body: some View {
        List {
            Section(policy.report.why) {
                ForEach(policy.report.reasons.indices, id: \.self) { i in
                    row(policy.report.reasons[i], on: reason == i) { reason = i }
                }
            }
            if !theirs.isEmpty {
                Section {
                    ForEach(theirs) { line in
                        row(line.text, on: picked.contains(line.id)) { picked.formSymmetricDifference([line.id]) }
                    }
                } header: {
                    Text(policy.report.messages)
                } footer: {
                    Text(policy.report.messagesNote)
                }
            }
            if let reason {
                Section(policy.report.preview) { Text(text(reason)).font(.footnote).textSelection(.enabled) }
                Section {
                    Button(policy.report.send) {
                        openURL(policy.reportLink(about: user, text: text(reason))) { opened in
                            said = opened ? nil : policy.say(policy.report.noMail)
                        }
                    }
                    Button(policy.report.copy) {
                        UIPasteboard.general.string = text(reason)
                        said = policy.say(policy.report.copied)
                    }
                } footer: {
                    VStack(alignment: .leading, spacing: 8) {
                        if let said { Text(said).foregroundStyle(.primary) }
                        Text(policy.report.note)
                    }
                }
            }
        }
        .navigationTitle(policy.report.title)
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            guard theirs.isEmpty else { return }
            theirs = (model.chats[user]?.lines ?? []).filter { $0.kind == .theirs }.suffix(20).reversed()
        }
    }

    private func row(_ text: String, on: Bool, _ tap: @escaping () -> Void) -> some View {
        Button(action: tap) {
            HStack {
                Text(text).lineLimit(3).foregroundStyle(Color.primary)
                Spacer()
                if on { Image(systemName: "checkmark").foregroundStyle(.tint) }
            }
        }
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}
