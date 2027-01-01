import SwiftUI
import Tacenta

/// The checked friends, A to Z, with a search and the letters down the side.
struct FriendsView: View {
    @EnvironmentObject var model: AppModel
    @State private var adding = false
    @State private var query = ""

    private var sections: [(letter: String, friends: [Checked])] {
        byLetter(model.friends.filter { isBlank(query) || nameMatches(displayName($0.user), query) }) {
            displayName($0.user)
        }
    }

    var body: some View {
        let sections = sections
        ScrollViewReader { scroll in
            List {
                if sections.isEmpty {
                    Text(model.friends.isEmpty ? "Add a friend by scanning each other's codes."
                        : "No friends with that name").foregroundStyle(.secondary)
                    Button { adding = true } label: { Label("Add a friend", systemImage: "qrcode.viewfinder") }
                }
                ForEach(sections, id: \.letter) { section in
                    Section(section.letter) {
                        ForEach(section.friends, id: \.user) { row($0) }
                    }
                    .id(section.letter)
                }
            }
            .overlay(alignment: .trailing) {
                // With a few friends, the whole list is in view already.
                if isBlank(query), model.friends.count >= 10 {
                    LettersBar(letters: sections.map(\.letter)) { scroll.scrollTo($0, anchor: .top) }
                }
            }
        }
        .searchable(text: $query, prompt: "Search")
        .autocorrectionDisabled()
        .navigationTitle("Friends")
        .navigationDestination(for: String.self) { ProfileView(user: $0) }
        .toolbar {
            Button { adding = true } label: {
                Image(systemName: "person.badge.plus").accessibilityLabel("Add a friend")
            }
        }
        .sheet(isPresented: $adding) { AddFriendView() }
        .refreshable { await model.refresh() }
    }

    private func row(_ friend: Checked) -> some View {
        NavigationLink(value: friend.user) {
            HStack(spacing: 12) {
                Avatar(name: displayName(friend.user))
                VStack(alignment: .leading) {
                    Text(displayName(friend.user)).font(.headline)
                    Text(checkedLine(friend)).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

}

/// How a friend was checked, in one line.
func checkedLine(_ friend: Checked) -> String {
    if friend.blocked { return Policy.shared.block.status }
    if friend.held { return "Has a new phone: check again" }
    let how = friend.by == .call ? "Checked by a call" : "Checked by scanning"
    return friend.on.map { "\(how), \($0)" } ?? how
}

/// The letters down the side: touch or slide to go to one. They sit closer
/// together when there is little room, so that each can always be touched.
struct LettersBar: View {
    let letters: [String]
    let go: (String) -> Void

    var body: some View {
        GeometryReader { room in
            let height = min(18, room.size.height / CGFloat(max(letters.count, 1)))
            VStack(spacing: 0) {
                ForEach(letters, id: \.self) {
                    Text($0).font(.system(size: min(11, height), weight: .bold)).foregroundStyle(.tint)
                        .frame(width: 28, height: height)
                }
            }
            .contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: 0).onChanged { touch in
                guard !letters.isEmpty else { return }
                let i = Int(touch.location.y / height)
                go(letters[min(max(i, 0), letters.count - 1)])
            })
            .frame(maxHeight: .infinity)
        }
        .frame(width: 28)
        // A screen reader goes by the headings instead.
        .accessibilityHidden(true)
    }
}

/// Checking a friend: both people show their code and scan the other's.
struct AddFriendView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var pending: PendingCheck?
    @State private var scanned = false
    @State private var pasted = ""
    @State private var scanning = false
    @State private var problem: String?
    @State private var done = false

    init(name: String = "") { _name = State(initialValue: name) }

    var body: some View {
        NavigationStack {
            Form {
                if pending == nil {
                    Section {
                        TextField("Your friend's name", text: $name)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                        Button("Next") { Task { await begin() } }.disabled(name.isEmpty)
                    } footer: {
                        Text("Do this together, or on a video call.")
                    }
                } else if let pending {
                    Section("1. Let \(name) scan your code") {
                        QRCode(text: pending.code())
                            .frame(maxWidth: .infinity).padding(.vertical)
                        #if targetEnvironment(simulator)
                        Button("Copy my code") { UIPasteboard.general.string = pending.code() }
                        #endif
                    }
                    Section("2. Scan \(name)'s code") {
                        if scanned {
                            Label("Scanned", systemImage: "checkmark.circle")
                        } else {
                            Button("Scan with the camera") { scanning = true }
                            #if targetEnvironment(simulator)
                            TextField("Or paste their code", text: $pasted)
                            Button("Use the pasted code") { Task { await scan(pasted) } }
                                .disabled(pasted.isEmpty)
                            #endif
                        }
                    }
                    if scanned {
                        Section("3. Where are you?") {
                            Button("We're together") { Task { await confirm(.inPerson) } }
                            Button("We're on a video call") { Task { await confirm(.video) } }
                        }
                    }
                }
                if let problem { Text(problem).foregroundStyle(.red) }
            }
            .navigationTitle("Add a friend")
            .toolbar { Button("Close") { dismiss() } }
            .sheet(isPresented: $scanning) {
                QRScanner { text in
                    scanning = false
                    Task { await scan(text) }
                }
            }
            .alert("\(name) is your friend now", isPresented: $done) {
                Button("OK") { dismiss() }
            }
        }
    }

    private func begin() async {
        // They are a friend already, and a check would be refused at its end.
        guard !model.isBlocked("\(model.organisation)/\(name.trimmingCharacters(in: .whitespaces).lowercased())") else {
            problem = Policy.shared.say(Policy.shared.block.chat, name)
            return
        }
        do {
            pending = try await model.client?.contacts().check(username: name)
            problem = nil
        } catch {
            problem = "Couldn't find \(name). \(AppModel.say(error))"
        }
    }

    private func scan(_ text: String) async {
        if organisationCode(text) != nil {
            problem = "\(organisationsCode) Ask your friend to show theirs."
            return
        }
        do {
            try await pending?.scan(text: text.trimmingCharacters(in: .whitespacesAndNewlines))
            scanned = true
            problem = nil
        } catch let ClientError.InvalidArgument(reason) {
            AppModel.log("scan", reason)
            problem = "That code isn't right."
        } catch {
            problem = AppModel.say(error)
        }
    }

    private func confirm(_ met: Met) async {
        do {
            try await pending?.confirm(met: met)
            await model.refresh()
            done = true
        } catch ClientError.InvalidArgument(let why) {
            // This code can't be used, so tapping again can't help.
            AppModel.log("check", why)
            scanned = false
            problem = "That didn't work. Scan their code again."
        } catch {
            problem = AppModel.say(error)
        }
    }
}
