import Foundation

/// Where a message of ours stands.
enum Sending: String, Codable {
    /// The SDK has not answered yet.
    case underway
    /// The SDK took it, and tries to deliver it.
    case sent
    /// The SDK refused it, and will not send it.
    case failed
    /// The app stopped before the SDK answered: it may arrive, or never.
    case unknown
}

/// The beginning of a text too long to draw whole in a chat, or nil for any
/// other: at most 2,000 characters and 40 lines. Counted in the parts a
/// character can be made of, since one can have thousands.
func beginning(of text: String) -> String? {
    var left = 2_000, lines = 40
    let parts = text.unicodeScalars
    guard let cut = parts.indices.first(where: { at in
        left -= 1
        if CharacterSet.newlines.contains(parts[at]) { lines -= 1 }
        return left < 0 || lines == 0
    }) else { return nil }
    return String(parts[..<cut]) + "…"
}

/// One line in a chat: a message, or a grey notice in the middle.
struct ChatLine: Codable, Identifiable, Equatable {
    enum Kind: String, Codable { case mine, theirs, notice }
    /// The SDK's id; a message of ours has one of the app's until it is sent.
    var id: String
    var kind: Kind
    var text: String
    var at: Date
    var delivered = false
    var sending = Sending.sent
    /// Why the last try did not send it, or why one that came is not saved
    /// yet, for the person.
    var why: String?

    /// What to say under the message, if anything.
    var status: String? {
        let said: String
        switch sending {
        case .underway: said = "Sending…"
        case .sent: return why
        case .failed: said = "Not sent. Tap to try again."
        case .unknown: said = "We don't know if this was sent. Tap to send it again."
        }
        return why.map { "\(said)\n\($0)" } ?? said
    }

    /// The line in the list of chats, where only the text shows.
    var preview: String {
        switch sending {
        case .failed: return "Not sent: \(text)"
        case .unknown: return "Maybe not sent: \(text)"
        case .underway, .sent: return text
        }
    }

    /// Whether it is new to the person: they wrote ours themselves, here or
    /// on their computer, so only a friend's gets an alert and is counted.
    var isNews: Bool { kind == .theirs }

    /// Whether the person can choose to send it again.
    var canSendAgain: Bool { sending == .failed || sending == .unknown }
}

/// How many messages from the friend come after the first `seen` of `lines`.
func newAfter(_ seen: Int, in lines: [ChatLine]) -> Int {
    lines.dropFirst(seen).filter { $0.kind == .theirs }.count
}

extension ChatLine {
    init(from decoder: Decoder) throws {
        let kept = try decoder.container(keyedBy: CodingKeys.self)
        id = try kept.decode(String.self, forKey: .id)
        kind = try kept.decode(Kind.self, forKey: .kind)
        text = try kept.decode(String.self, forKey: .text)
        at = try kept.decode(Date.self, forKey: .at)
        delivered = try kept.decode(Bool.self, forKey: .delivered)
        // Files from before this was kept hold sent messages only.
        sending = try kept.decodeIfPresent(Sending.self, forKey: .sending) ?? .sent
        why = try kept.decodeIfPresent(String.self, forKey: .why)
        // Nobody waits for the SDK's answer any more.
        if sending == .underway { sending = .unknown }
    }
}

/// A chat with one friend, `tenant/username`.
struct Chat: Codable, Identifiable, Equatable {
    var id: String { user }
    var user: String
    var lines: [ChatLine] = []
    var unread = 0
    /// Above the others in the list.
    var pinned = false
    /// Behind the messages: a wallpaper's key, a photo's file name, or nothing.
    var background: String?
    /// Delivered receipts that came before their message had its id; not kept.
    private var early: Set<String> = []

    private enum CodingKeys: String, CodingKey { case user, lines, unread, pinned, background }

    init(user: String) { self.user = user }

    init(from decoder: Decoder) throws {
        let kept = try decoder.container(keyedBy: CodingKeys.self)
        user = try kept.decode(String.self, forKey: .user)
        lines = try kept.decode([ChatLine].self, forKey: .lines)
        unread = try kept.decode(Int.self, forKey: .unread)
        // Not in files from before these were kept.
        pinned = try kept.decodeIfPresent(Bool.self, forKey: .pinned) ?? false
        background = try kept.decodeIfPresent(String.self, forKey: .background)
    }

    /// A line that came. One that is there already is not added again.
    mutating func add(_ line: ChatLine, open: Bool) {
        if lines.contains(where: { $0.id == line.id }) { return unsaved(line.id, why: nil) }
        lines.append(line)
        if line.isNews && !open { unread += 1 }
    }

    /// Every message goes from this phone.
    mutating func clear() {
        lines = []
        unread = 0
        early = []
    }

    var name: String { displayName(user) }
    var last: ChatLine? { lines.last }

    /// The message `line` is being sent, again or for the first time.
    mutating func underway(_ line: String) {
        guard let i = lines.firstIndex(where: { $0.id == line }) else { return }
        lines[i].sending = .underway
        lines[i].why = nil
    }

    /// The SDK has the message `line`, under `id`.
    mutating func sent(_ line: String, as id: String) {
        guard let i = lines.firstIndex(where: { $0.id == line }) else { return }
        lines[i].id = id
        lines[i].sending = .sent
        if early.remove(id) != nil { lines[i].delivered = true }
        forgetEarly()
    }

    /// The message `line` was not sent for the reason `why`, and now stands
    /// at `sending`.
    mutating func notSent(_ line: String, _ sending: Sending, why: String) {
        guard let i = lines.firstIndex(where: { $0.id == line }) else { return }
        lines[i].sending = sending
        lines[i].why = why
        forgetEarly()
    }

    /// Whether the message `line`, which came, waits for room on the phone.
    mutating func unsaved(_ line: String, why: String?) {
        guard let i = lines.firstIndex(where: { $0.id == line }) else { return }
        lines[i].why = why
    }

    /// A receipt for the message `id`.
    mutating func delivered(_ id: String) {
        if let i = lines.firstIndex(where: { $0.id == id }) {
            lines[i].delivered = true
        } else if lines.contains(where: { $0.sending == .underway }) {
            early.insert(id)
        }
    }

    private mutating func forgetEarly() {
        if !lines.contains(where: { $0.sending == .underway }) { early = [] }
    }
}

/// Above every screen while nothing new is taken for want of room.
let makeRoom = "Your phone is full. Make some room, or nothing new can arrive."

/// Above every screen until the person closes it.
let copiesMissingNote = "Some messages you sent from your computer may be missing here."

/// For a message that could not be kept: one typed here is then not sent.
let phoneFull = "Your phone is full, so this message isn't saved. Make some room first."

/// `tenant/username` as a person reads it: the username.
func displayName(_ user: String) -> String {
    user.split(separator: "/").last.map(String.init) ?? user
}

/// The chats, kept as one file in the app's documents. The messages
/// themselves are this app's to keep: the SDK hands each over once.
///
/// The file is sealed while the phone is locked (complete protection), so
/// a phone woken by push while locked can neither read nor write it. What
/// arrives then goes to an inbox file of its own, which can be written
/// while locked but read only after the next unlock, and is merged in then.
struct ChatStore {
    private let file: URL
    private let quiet: URL
    private let docs: URL
    private let username: String

    init(username: String, docs: URL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]) {
        self.docs = docs
        self.username = username
        file = docs.appendingPathComponent("chats-\(username).json")
        quiet = docs.appendingPathComponent("muted-\(username).json")
    }

    /// What is kept, with any inbox merged in. Nil while the phone is
    /// locked: the file cannot be read then.
    func load(unlocked: Bool) -> [String: Chat]? {
        guard unlocked else { return nil }
        // Also what an earlier version of the app wrote.
        for name in names() where name.hasPrefix(Self.photo) || name == file.lastPathComponent {
            keepHere(docs.appendingPathComponent(name))
        }
        var chats: [String: Chat] = [:]
        if let data = try? Data(contentsOf: file),
           let kept = try? JSONDecoder().decode([String: Chat].self, from: data) {
            chats = kept
            // What an app that stopped in the middle left. Not if the chats
            // can't be read: then nobody knows which are in use.
            keepPhotos(Set(kept.values.compactMap(\.background)))
        }
        let inboxes = self.inboxes()
        guard !inboxes.isEmpty else { return chats }
        for url in inboxes {
            guard let data = try? Data(contentsOf: url),
                  let items = try? JSONDecoder().decode([InboxItem].self, from: data)
            else { continue }
            for item in items { Self.merge(item, into: &chats) }
        }
        // Not kept on a full phone; merging them again adds nothing twice.
        save(chats)
        return chats
    }

    /// Whose messages come without an alert. A file of its own: a phone woken
    /// while locked must read it. Nil if there is none.
    func muted() -> Set<String>? {
        (try? Data(contentsOf: quiet)).flatMap { try? JSONDecoder().decode(Set<String>.self, from: $0) }
    }

    /// Whether it could be written.
    func save(muted: Set<String>) -> Bool {
        guard let data = try? JSONEncoder().encode(muted.sorted()) else { return false }
        return write(data, to: quiet, .completeFileProtectionUntilFirstUserAuthentication)
    }

    /// Gone with the account, when it moves to another phone.
    func delete() {
        try? FileManager.default.removeItem(at: file)
        try? FileManager.default.removeItem(at: quiet)
        for url in inboxes() { try? FileManager.default.removeItem(at: url) }
        keepPhotos([])
    }

    /// A new chat background, beside the chats and sealed like them: its
    /// name. Nil on a full phone.
    func savePhoto(_ jpeg: Data) -> String? {
        let name = "\(Self.photo)\(UUID().uuidString).jpg"
        let to = docs.appendingPathComponent(name)
        return write(jpeg, to: to, .completeFileProtection) ? name : nil
    }

    /// The file of a background, if it is a photo.
    func photo(_ name: String) -> URL? {
        name.hasPrefix(Self.photo) ? docs.appendingPathComponent(name) : nil
    }

    /// Backgrounds no chat has any more go.
    func keepPhotos(_ names: Set<String>) {
        for name in self.names() where name.hasPrefix(Self.photo) && !names.contains(name) {
            try? FileManager.default.removeItem(at: docs.appendingPathComponent(name))
        }
    }

    private static let photo = "background-"

    /// Whether the chats could be written: not on a full phone. `chats` holds
    /// what the inboxes brought, so those go: a chat cleared since must not
    /// come back from one.
    @discardableResult
    func save(_ chats: [String: Chat]) -> Bool {
        guard let data = try? JSONEncoder().encode(chats) else { return false }
        guard write(data, to: file, .completeFileProtection) else { return false }
        for url in inboxes() { try? FileManager.default.removeItem(at: url) }
        return true
    }

    /// What arrived while locked, for one wake: written whole each time,
    /// as a new file (an existing one cannot be read while locked). Whether
    /// it could be written.
    func saveInbox(_ items: [InboxItem], wake: String) -> Bool {
        guard let data = try? JSONEncoder().encode(items) else { return false }
        let url = docs.appendingPathComponent("inbox-\(username)-\(wake).json")
        return write(data, to: url, .completeFileProtectionUnlessOpen)
    }

    private func write(_ data: Data, to: URL, _ sealed: Data.WritingOptions) -> Bool {
        guard (try? data.write(to: to, options: [.atomic, sealed])) != nil else { return false }
        keepHere(to)
        return true
    }

    /// Not into the phone's backups, which others can hold the key to:
    /// moving to a new phone is done in the app.
    private func keepHere(_ file: URL) {
        var file = file, values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? file.setResourceValues(values)
    }

    private func names() -> [String] {
        (try? FileManager.default.contentsOfDirectory(atPath: docs.path)) ?? []
    }

    private func inboxes() -> [URL] {
        names().filter { $0.hasPrefix("inbox-\(username)-") }.sorted().map { docs.appendingPathComponent($0) }
    }

    static func merge(_ item: InboxItem, into chats: inout [String: Chat]) {
        var chat = chats[item.user] ?? Chat(user: item.user)
        if let i = chat.lines.firstIndex(where: { $0.id == item.line.id }) {
            if item.line.delivered { chat.lines[i].delivered = true }
        } else if !item.receipt {
            chat.lines.append(item.line)
            if item.unread { chat.unread += 1 }
        }
        chats[item.user] = chat
    }
}

/// One line that arrived while the phone was locked, for one chat.
struct InboxItem: Codable {
    var user: String
    var line: ChatLine
    var unread: Bool
    /// Only a "delivered" for a line already kept: never added as a line.
    var receipt = false
}

/// A folder that stays out of the phone's backups: the folder and not the
/// files, because each save puts a new file in its place.
func keptFolder(in docs: URL) -> URL {
    var folder = docs.appendingPathComponent("kept", isDirectory: true)
    try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try? folder.setResourceValues(values)
    return folder
}

/// Where the SDK keeps an account's state: out of the backups, since a copy
/// put back is an older state. A file from before moves in; if it can't, it
/// is used where it is.
func stateFile(_ name: String, in docs: URL) -> URL {
    let files = FileManager.default
    let old = docs.appendingPathComponent("state-\(name)")
    let new = keptFolder(in: docs).appendingPathComponent("state-\(name)")
    if files.fileExists(atPath: old.path), !files.fileExists(atPath: new.path) {
        guard (try? files.moveItem(at: old, to: new)) != nil else { return old }
    }
    return new
}

/// What the SDK keeps goes, for every name: only while there is no account.
func dropStates(in docs: URL) {
    let files = FileManager.default
    for folder in [docs, keptFolder(in: docs)] {
        for name in (try? files.contentsOfDirectory(atPath: folder.path)) ?? [] where name.hasPrefix("state-") {
            try? files.removeItem(at: folder.appendingPathComponent(name))
        }
    }
}
