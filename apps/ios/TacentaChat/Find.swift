import Foundation

// Searching what is on this phone. Nothing typed here is sent anywhere, and
// it finds only friends and chats the person already has.

/// A chat the search found: by its name, or by `line`, its newest message
/// with the words.
struct Found: Identifiable {
    let chat: Chat
    let line: ChatLine?
    var id: String { chat.user }
}

func isBlank(_ text: String) -> Bool { text.allSatisfy(\.isWhitespace) }

/// Capitals and accents don't matter: "jose" finds "José".
private func plainText(_ text: String) -> String {
    text.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
}

private func has(_ text: String, _ query: String) -> Bool {
    plainText(text).contains(plainText(query.trimmingCharacters(in: .whitespacesAndNewlines)))
}

/// `chats` in their order; a chat whose name matches is not looked through.
func findChats(_ chats: [Chat], _ query: String) -> [Found] {
    chats.compactMap { chat in
        if has(chat.name, query) { return Found(chat: chat, line: nil) }
        return chat.lines.last { $0.kind != .notice && has($0.text, query) }
            .map { Found(chat: chat, line: $0) }
    }
}

/// The messages in `chat` with the words, newest first.
func findLines(_ chat: Chat, _ query: String) -> [ChatLine] {
    chat.lines.filter { $0.kind != .notice && has($0.text, query) }.reversed()
}

/// Pinned first, then the newest. One with nothing in it does not show; its
/// pin waits for the next message.
func inOrder(_ chats: [Chat]) -> [Chat] {
    chats.filter { !$0.lines.isEmpty }.sorted {
        if $0.pinned != $1.pinned { return $0.pinned }
        return ($0.last?.at ?? .distantPast) > ($1.last?.at ?? .distantPast)
    }
}

func nameMatches(_ name: String, _ query: String) -> Bool { has(name, query) }

/// The heading a name goes under: A to Z, or # for anything else.
func letterOf(_ name: String) -> String {
    guard let first = plainText(name).first, ("a"..."z").contains(first) else { return "#" }
    return first.uppercased()
}

/// `all` under their letters, A to Z, then #.
func byLetter<T>(_ all: [T], _ name: (T) -> String) -> [(letter: String, friends: [T])] {
    Dictionary(grouping: all) { letterOf(name($0)) }
        .map { (letter: $0.key, friends: $0.value) }
        .sorted { ($0.letter == "#" ? "~" : $0.letter) < ($1.letter == "#" ? "~" : $1.letter) }
}

/// Where in `text` the words are, to show them in colour.
func matches(_ text: String, _ query: String) -> [Range<String.Index>] {
    let words = query.trimmingCharacters(in: .whitespacesAndNewlines)
    var found: [Range<String.Index>] = [], from = text.startIndex
    while !words.isEmpty, let next = text.range(
        of: words, options: [.caseInsensitive, .diacriticInsensitive], range: from..<text.endIndex) {
        found.append(next)
        from = next.upperBound
    }
    return found
}

/// The part of `text` to show in one line of the results, with the words
/// found in view. No more than the line can hold: thousands of coloured words
/// in one long text crash the app.
func around(_ text: String, _ query: String) -> String {
    let line = text.replacingOccurrences(of: "\n", with: " ")
    guard let at = matches(line, query).first,
          line.distance(from: line.startIndex, to: at.lowerBound) > 24 else { return String(line.unicodeScalars.prefix(200)) }
    return "…" + String(line[line.index(at.lowerBound, offsetBy: -12)...].unicodeScalars.prefix(200))
}

/// When, in one short word: the time today, then the day, then the date.
func day(_ at: Date, now: Date = Date(), calendar: Calendar = .current) -> String {
    let days = calendar.dateComponents(
        [.day], from: calendar.startOfDay(for: at), to: calendar.startOfDay(for: now)).day ?? 0
    switch days {
    case ...0: return at.formatted(date: .omitted, time: .shortened)
    case 1: return "Yesterday"
    case 2...6: return at.formatted(.dateTime.weekday(.wide))
    default: return at.formatted(date: .numeric, time: .omitted)
    }
}

func dayAndTime(_ at: Date) -> String {
    let time = at.formatted(date: .omitted, time: .shortened)
    let day = day(at)
    return day == time ? time : "\(day) \(time)"
}
