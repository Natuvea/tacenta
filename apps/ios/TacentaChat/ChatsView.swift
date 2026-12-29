import SwiftUI

/// The chat list: picture, name, last message, time, unread badge.
struct ChatsView: View {
    @EnvironmentObject var model: AppModel
    /// Shows the friends, to start a chat with one.
    let pickFriend: () -> Void
    @State private var adding = false
    @State private var query = ""

    private var found: [Found] {
        isBlank(query) ? model.sortedChats.map { Found(chat: $0, line: nil) }
            : findChats(model.sortedChats, query)
    }

    var body: some View {
        List(found) { hit in
            let chat = hit.chat
            let line = hit.line ?? chat.last
            let muted = model.muted.contains(chat.user)
            NavigationLink(value: Place(user: chat.user, line: hit.line?.id)) {
                HStack(spacing: 12) {
                    Avatar(name: chat.name)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(chat.name).font(.headline)
                                .accessibilityLabel(chat.pinned ? "\(chat.name), pinned" : chat.name)
                            Spacer()
                            if muted {
                                Image(systemName: "bell.slash").font(.caption).foregroundStyle(.secondary)
                                    .accessibilityLabel("Muted")
                            }
                            if let at = line?.at {
                                Text(day(at)).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        (hit.line.map { coloured(around($0.text, query), query) } ?? Text(line?.preview ?? "")).lineLimit(1).foregroundStyle(.secondary)
                    }
                    if chat.unread > 0 {
                        Text("\(chat.unread)").font(.caption.bold()).foregroundStyle(.white)
                            .padding(6).background(Circle().fill(muted ? .gray : .red))
                    }
                }
            }
            .listRowBackground(Color(chat.pinned ? .tertiarySystemGroupedBackground : .secondarySystemGroupedBackground))
        }
        .overlay {
            if model.sortedChats.isEmpty {
                Text(model.friends.isEmpty ? "No chats yet. Tap + to add a friend." : "No messages. Tap + to start a chat.")
                    .foregroundStyle(.secondary)
            } else if found.isEmpty {
                Text("No chats with “\(query.trimmingCharacters(in: .whitespaces))”").foregroundStyle(.secondary)
            }
        }
        .searchable(text: $query, prompt: "Search")
        .autocorrectionDisabled()
        .navigationTitle("Chats")
        .navigationDestination(for: Place.self) { ChatView(user: $0.user, found: $0.line) }
        .toolbar {
            Menu {
                Button(action: pickFriend) { Label("New chat", systemImage: "message") }
                Button { adding = true } label: { Label("Add a friend", systemImage: "person.badge.plus") }
            } label: { Image(systemName: "plus.circle").accessibilityLabel("New chat or friend") }
        }
        .sheet(isPresented: $adding) { AddFriendView() }
    }
}

/// `text` with the words found in colour.
func coloured(_ text: String, _ query: String) -> Text {
    var shown = Text(""), from = text.startIndex
    for found in matches(text, query) {
        shown = shown + Text(text[from..<found.lowerBound]) + Text(text[found]).foregroundColor(.accentColor)
        from = found.upperBound
    }
    return shown + Text(text[from...])
}

/// A chat to open, at its end or at the message a search found.
struct Place: Hashable {
    let user: String
    let line: String?
}

/// A round picture with the first letter of the name.
struct Avatar: View {
    let name: String
    var size: CGFloat = 44
    var body: some View {
        Text(String(name.prefix(1)).uppercased())
            .font(.headline).foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(RoundedRectangle(cornerRadius: 7).fill(Color(red: 0, green: 0.5, blue: 0.57)))
    }
}
