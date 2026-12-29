import SwiftUI

/// One chat: who it is with, how they were checked, and what to do with it.
struct DetailsView: View {
    @EnvironmentObject var model: AppModel
    let user: String
    /// Opens the chat at a message the search found.
    let open: (String) -> Void
    @State private var checking = false
    @State private var clearing = false
    @State private var notKept = false

    private var friend: String { displayName(user) }

    var body: some View {
        List {
            Section {
                HStack(spacing: 14) {
                    Avatar(name: friend, size: 60)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(friend).font(.title3.bold())
                        Text(model.friends.first { $0.user == user }.map(checkedLine) ?? "Not checked yet")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 6)
                Button("Scan codes again") { checking = true }
            }
            Section {
                NavigationLink("Search this chat") { ChatSearchView(user: user, open: open) }
            }
            Section {
                Toggle("Mute notifications", isOn: Binding(
                    get: { model.muted.contains(user) }, set: { notKept = !model.setMuted(user, $0) }))
                Toggle("Pin to top", isOn: Binding(
                    get: { model.chats[user]?.pinned == true }, set: { notKept = !model.setPinned(user, $0) }))
            }
            Section {
                NavigationLink("Background") { BackgroundView(user: user) }
            }
            Section {
                Button("Clear chat", role: .destructive) { clearing = true }
            } footer: {
                if notKept {
                    Text("Your phone is full, so nothing changed. Make some room first.").foregroundStyle(.red)
                }
            }
        }
        .navigationTitle("Details")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.hidden, for: .tabBar)
        .sheet(isPresented: $checking) { AddFriendView(name: friend) }
        .alert("Clear this chat?", isPresented: $clearing) {
            Button("Clear", role: .destructive) { notKept = !model.clearChat(user) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Its messages go from this phone. \(friend) still has theirs.")
        }
    }
}

/// Finding a message in one chat; a tap opens the chat there.
struct ChatSearchView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let user: String
    let open: (String) -> Void
    @State private var query = ""
    @FocusState private var typing: Bool

    private var found: [ChatLine] {
        guard !isBlank(query), let chat = model.chats[user] else { return [] }
        return findLines(chat, query)
    }

    var body: some View {
        let found = found
        List(found) { line in
            Button { open(line.id) } label: { row(line) }.foregroundStyle(.primary)
        }
        .overlay {
            if found.isEmpty, !isBlank(query) {
                Text("No messages with “\(query.trimmingCharacters(in: .whitespaces))”").foregroundStyle(.secondary)
            }
        }
        .safeAreaInset(edge: .top, spacing: 0) { field }
        .toolbar(.hidden, for: .navigationBar, .tabBar)
        .background(SwipesBack())
        .onAppear {
            // Once the screen is in place: before, the keyboard stays away.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { typing = true }
        }
    }

    private var field: some View {
        HStack(spacing: 12) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
                TextField("Search this chat", text: $query)
                    .focused($typing).autocorrectionDisabled().submitLabel(.search)
                if !query.isEmpty {
                    Button { query = "" } label: {
                        Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary).accessibilityLabel("Clear")
                    }
                }
            }
            .padding(10)
            .background(RoundedRectangle(cornerRadius: 10).fill(Color(.secondarySystemGroupedBackground)))
            Button("Cancel") { dismiss() }
        }
        .padding(.horizontal).padding(.vertical, 8)
        .background(Color(.systemGroupedBackground))
    }

    /// Who wrote it and when, small; what they wrote, with the words found
    /// in colour.
    private func row(_ line: ChatLine) -> some View {
        let who = line.kind == .mine ? model.username : displayName(user)
        return HStack(spacing: 12) {
            Avatar(name: who, size: 40)
            VStack(alignment: .leading, spacing: 3) {
                HStack {
                    Text(who)
                    Spacer()
                    Text(day(line.at))
                }
                .font(.footnote).foregroundStyle(.secondary)
                coloured(around(line.text, query), query).lineLimit(1)
            }
        }
    }
}

/// Without the bar at the top, the swipe from the left edge stops working;
/// this keeps it for the screen it is on.
private struct SwipesBack: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> Holder { Holder() }
    func updateUIViewController(_ holder: Holder, context: Context) {}

    final class Holder: UIViewController {
        private weak var before: UIGestureRecognizerDelegate?
        private weak var swipe: UIGestureRecognizer?

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            guard swipe == nil, let found = navigationController?.interactivePopGestureRecognizer else { return }
            swipe = found
            before = found.delegate
            found.delegate = nil
            found.isEnabled = true
        }

        override func viewDidDisappear(_ animated: Bool) {
            super.viewDidDisappear(animated)
            swipe?.delegate = before
            swipe = nil
        }
    }
}
