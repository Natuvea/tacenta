import Foundation

/// The rules of the app and the words for them: the terms, blocking, reports
/// and deleting the account. Every app reads the same file, `apps/policy.json`, so they can't
/// come to say different things.
struct Policy: Decodable {
    struct Agree: Decodable { let title: String, lines: [String], button: String }
    struct Links: Decodable { let terms: String, privacy: String }
    struct Block: Decodable { let block, ask, what, status, chat: String }
    struct Remove: Decodable { let remove, ask, button, what: String }
    struct Delete: Decodable {
        let open, title: String
        let lines: [String]
        let computer, other, otherUnknown, button, ask, confirm, cancel, working, password, words: String
        let done, refused, tooMany, unsure, notDone, gone, goneWhat, clear: String
        let notice, noticeWhat, change, later, alert, friendGone: String
    }
    struct Report: Decodable {
        let open, title, why: String
        let reasons: [String]
        let messages, messagesNote, preview, send, copy, copied, noMail, note: String
    }
    struct Email: Decodable { let subject, body, messages: String }

    /// Higher when the terms change: everyone is asked to agree again.
    let version: Int
    let terms, privacy: URL
    let reportTo: String
    let agree: Agree
    let links: Links
    let block: Block
    let remove: Remove
    let delete: Delete
    let report: Report
    let email: Email

    static let shared: Policy = {
        let file = Bundle.main.url(forResource: "policy", withExtension: "json")!
        return try! JSONDecoder().decode(Policy.self, from: Data(contentsOf: file))
    }()

    /// `text` about the friend `name`, the person `me`, or their `other` account.
    func say(_ text: String, _ name: String = "", me: String = "", other: String = "") -> String {
        text.replacingOccurrences(of: "{name}", with: name).replacingOccurrences(of: "{to}", with: reportTo)
            .replacingOccurrences(of: "{me}", with: me).replacingOccurrences(of: "{other}", with: other)
    }

    /// What a report about `user` says: the reason, and only the messages
    /// the person picked, each cut at 500 characters.
    func reportText(about user: String, by me: String, reason: Int, messages: [(at: Date, text: String)]) -> String {
        let parts = [email.body
            .replacingOccurrences(of: "{user}", with: user)
            .replacingOccurrences(of: "{reason}", with: report.reasons[reason])
            .replacingOccurrences(of: "{me}", with: me)]
        if messages.isEmpty { return parts[0] }
        let time = DateFormatter()
        time.locale = Locale(identifier: "en_US_POSIX")
        time.timeZone = TimeZone(identifier: "UTC")
        time.dateFormat = "yyyy-MM-dd HH:mm 'UTC'"
        let said = messages.map { message -> String in
            let text = message.text.replacingOccurrences(of: "\r\n", with: "\n")
            let letters = text.unicodeScalars
            let short = letters.count > 500 ? String(String.UnicodeScalarView(letters.prefix(500))) + "…" : text
            return time.string(from: message.at) + "\n" + short
        }
        return (parts + [email.messages.replacingOccurrences(of: "{user}", with: user)] + said).joined(separator: "\n\n")
    }

    /// Opens the person's own email app with the report in it.
    func reportLink(about user: String, text: String) -> URL {
        func part(_ text: String) -> String {
            // By letters and digits of ASCII only: `CharacterSet.alphanumerics` has every alphabet's.
            let plain = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
            return text.replacingOccurrences(of: "\n", with: "\r\n").addingPercentEncoding(withAllowedCharacters: plain)!
        }
        let subject = email.subject.replacingOccurrences(of: "{user}", with: user)
        return URL(string: "mailto:\(reportTo)?subject=\(part(subject))&body=\(part(text))")!
    }
}
