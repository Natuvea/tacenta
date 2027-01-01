import Foundation
import Tacenta

// The organisation a person joins with its code, in place of the app's own.
// The same rule and words as in Organisation.kt.

private let around = CharacterSet(charactersIn: " \t\r\n")

/// The organisation's code in what was scanned or pasted, or nil: its API key
/// and nothing else. So a code can never choose the server.
func organisationCode(_ text: String) -> String? {
    let code = text.trimmingCharacters(in: around)
    // By bytes: a letter with a mark on it is no plain letter.
    let bytes = Array(code.utf8), start = Array("tct_".utf8)
    guard bytes.count == start.count + 64, bytes.starts(with: start),
          bytes.dropFirst(start.count).allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
    else { return nil }
    return code
}

/// What to say about `text`, which is not an organisation's code.
func notACode(_ text: String) -> String {
    text.trimmingCharacters(in: around).hasPrefix("TACENTA-")
        ? "That code is for adding a friend or a computer. Ask your organisation for its own code."
        : "That isn't an organisation's code. Check it and try again."
}

/// The server knows no such code.
let codeRefused = "This code doesn't work. Ask your organisation for a new one."

/// The same, for a person whose account is open: they can't give another code.
let passwordNeedsCode = "Your organisation's code doesn't work any more, so you can't change your password now."

/// An organisation's code where another is asked for; each place adds what to do instead.
let organisationsCode = "That's your organisation's code."

/// Where one account is kept on this phone: its files and its settings. There
/// are two places, for an account in an organisation beside the one with
/// Tacenta. The first is where the only account always was.
struct AccountPlace {
    let second: Bool
    let docs: URL
    let settings: UserDefaults
    /// Before the name, where the keychain has the account's secrets.
    let service: String

    init(second: Bool) {
        self.second = second
        let first = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        docs = second ? first.appendingPathComponent("second", isDirectory: true) : first
        settings = second ? UserDefaults(suiteName: "com.natuvea.tacenta.chat.second")! : .standard
        service = second ? "com.natuvea.tacenta.chat-second" : "com.natuvea.tacenta.chat"
        if second { try? FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true) }
    }

    /// The one in use.
    static func current() -> AccountPlace { AccountPlace(second: UserDefaults.standard.bool(forKey: "second")) }
    func use() { UserDefaults.standard.set(second, forKey: "second") }
    var other: AccountPlace { AccountPlace(second: !second) }

    /// It is for another organisation than the app's own, whose code comes first.
    var asks: Bool { settings.bool(forKey: "asks") }
}

/// Where the code is kept: beside the SDK's own files, private to the app and
/// never in a backup, which the app's settings would be.
struct CodeFile {
    private let file: URL

    init(docs: URL) { file = keptFolder(in: docs).appendingPathComponent("organisation-code") }

    func load() -> String? {
        (try? String(contentsOf: file, encoding: .utf8)).flatMap(organisationCode)
    }

    /// Throws if it could not be written, as on a full phone; the one before stays.
    func save(_ code: String) throws {
        do {
            // Readable while locked: a push may start the app then.
            try Data(code.utf8).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch { throw NotKept() }
    }

    /// Throws if it is still there.
    func remove() throws {
        try? FileManager.default.removeItem(at: file)
        if FileManager.default.fileExists(atPath: file.path) { throw NotKept() }
    }

    struct NotKept: Error {}
}

extension Tenant {
    /// Throws if the server does not know the code this was connected with,
    /// which connecting alone does not ask. It asks for an account with no
    /// name: the server looks at the code first, then refuses the name, so
    /// none is made.
    func checkCode() async throws {
        do {
            _ = try await signUp(username: "", password: "", keep: nil, accountKey: NoKey())
        } catch ClientError.InvalidUsername {
            // The code is known.
        }
    }
}

/// For `checkCode`, which never gets as far as a key.
private final class NoKey: AccountSigner, @unchecked Sendable {
    func publicKey() -> Data { Data(count: 33) }
    func sign(message: Data) throws -> Data { throw ClientError.State(reason: "no key") }
}
