// The Swift head's driver for the cross-language delivery harness
// (harness/PROTOCOL.md): one JSON command per line on standard input, one
// JSON reply per line on standard output, in order. `awaitingReceipt` and the
// phone ops need the xcframework built with the harness feature and the
// TACENTA_HARNESS flag:
//
//   bash bindings/swift/build-xcframework.sh harness
//   swift build --product harness-driver -Xswiftc -DTACENTA_HARNESS
import Foundation
import Tacenta

setvbuf(stdout, nil, _IOLBF, 0)

struct Failure: Error {
    let kind: String
    let message: String
}

func bad(_ message: String) -> Failure { Failure(kind: "invalidArgument", message: message) }
/// A command the driver cannot read: told apart from the SDK's own
/// `invalidArgument`, so a refusal the harness expects is the SDK's.
func malformed(_ message: String) -> Failure { Failure(kind: "badCommand", message: message) }

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

func unhex(_ s: String) throws -> Data {
    guard s.count % 2 == 0 else { throw malformed("data is hex") }
    var out = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        guard let b = UInt8(s[i ..< j], radix: 16) else { throw malformed("data is hex") }
        out.append(b)
        i = j
    }
    return out
}

/// The protocol's content (PROTOCOL.md), passed on unchecked: every rule is
/// the SDK's to apply.
func contentIn(_ cmd: [String: Any]) throws -> Content {
    if let text = cmd["text"] as? String { return .text(text: text) }
    guard let c = cmd["content"] as? [String: Any] else { throw malformed("send takes text or content") }
    func string(_ name: String) throws -> String {
        guard let v = c[name] as? String else { throw malformed("\(name) is a string") }
        return v
    }
    func optional(_ name: String) -> String? { c[name] as? String }
    func number(_ name: String) throws -> NSNumber {
        guard let v = c[name] as? NSNumber else { throw malformed("\(name) is a number") }
        return v
    }
    switch c["kind"] as? String {
    case "text": return .text(text: try string("text"))
    case "location":
        return .location(
            latitude: try number("latitude").doubleValue,
            longitude: try number("longitude").doubleValue,
            accuracyMeters: (c["accuracyMeters"] as? NSNumber)?.uint32Value,
            label: optional("label"))
    case "paymentRequest":
        return .paymentRequest(
            amount: try number("amount").uint64Value, currency: try string("currency"),
            memo: optional("memo"), reference: optional("reference"))
    case "custom": return .custom(name: try string("name"), data: try unhex(try string("data")))
    case "unsupported": return .unsupported
    default: throw malformed("send takes text or content")
    }
}

func contentOut(_ content: Content) -> [String: Any] {
    switch content {
    case let .text(text): return ["kind": "text", "text": text]
    case let .location(latitude, longitude, accuracyMeters, label):
        return ["kind": "location", "latitude": latitude, "longitude": longitude,
                "accuracyMeters": accuracyMeters.map { $0 as Any } ?? NSNull(), "label": label ?? NSNull()]
    case let .paymentRequest(amount, currency, memo, reference):
        return ["kind": "paymentRequest", "amount": amount, "currency": currency,
                "memo": memo ?? NSNull(), "reference": reference ?? NSNull()]
    case let .custom(name, data): return ["kind": "custom", "name": name, "data": hex(data)]
    case .unsupported: return ["kind": "unsupported"]
    }
}

/// The error's kind as the other heads spell it: `NotFound(reason:)` -> notFound.
func kind(of error: Error) -> Failure {
    if let f = error as? Failure { return f }
    if let e = error as? ClientError {
        let name = String(String(describing: e).split(separator: "(")[0])
        return Failure(kind: name.prefix(1).lowercased() + name.dropFirst(), message: "\(e)")
    }
    return Failure(kind: "internal", message: "\(error)")
}

/// The protocol's test store: the key and the counter in one file, which
/// outlives the driver as a keychain outlives an app.
final class FileStore: SecureStore, @unchecked Sendable {
    private let lock = NSLock()
    private let url: URL

    init(path: String) throws {
        url = URL(fileURLWithPath: path)
        if !FileManager.default.fileExists(atPath: path) {
            try write(key: Data((0 ..< 32).map { _ in UInt8.random(in: 0 ... 255) }), counter: 0)
        }
    }

    private func read() throws -> (Data, UInt64) {
        let bytes = try Data(contentsOf: url)
        guard bytes.count >= 40 else { throw ClientError.State(reason: "the store file is short") }
        let counter = bytes[32 ..< 40].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        return (bytes.prefix(32), counter)
    }

    private func write(key: Data, counter: UInt64) throws {
        var bytes = key
        for shift in stride(from: 56, through: 0, by: -8) { bytes.append(UInt8((counter >> UInt64(shift)) & 0xff)) }
        let tmp = url.appendingPathExtension("tmp")
        try bytes.write(to: tmp)
        _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
    }

    func wrapKey() throws -> Data { try read().0 }
    func rollbackCounter() throws -> UInt64 { try read().1 }
    func bumpRollbackCounter() throws -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        let (key, counter) = try read()
        try write(key: key, counter: counter + 1)
        return counter + 1
    }
}

/// The text of a text message, for a scenario to compare.
func textOf(_ content: Content) -> Any {
    if case let .text(text) = content { return text }
    return NSNull()
}

func show(_ a: Address) -> String { "\(a.user)/\(a.device)" }

/// The call's result, or nil if `timeoutMs` passes first. The call is left
/// running either way (a task group would wait for it).
func firstOf(_ task: Task<Incoming?, Error>, timeoutMs: Int) async -> Result<Incoming?, Error>? {
    final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
    }
    let once = Once()
    return await withCheckedContinuation { (k: CheckedContinuation<Result<Incoming?, Error>?, Never>) in
        Task {
            let r = await task.result
            if once.claim() { k.resume(returning: r) }
        }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(timeoutMs) * 1_000_000)
            if once.claim() { k.resume(returning: nil) }
        }
    }
}

var tenant: Tenant?
var clients: [String: Client] = [:]
var streams: [String: Messages] = [:]
var pending: [String: Task<Incoming?, Error>] = [:]
/// A phone's backup waiting for its words, and checks begun, per client id.
var backups: [String: Backup] = [:]
var checks: [String: PendingCheck] = [:]
var calls: [String: CallCheck] = [:]
/// A computer waiting for its phone, and a computer being added, per client id.
var computers: [String: ComputerLink] = [:]
var links: [String: PendingLink] = [:]
var moves: [String: PhoneMove] = [:]
var cards: [String: NewWords] = [:]

func str(_ cmd: [String: Any], _ name: String) throws -> String {
    guard let v = cmd[name] as? String else { throw bad("missing field \(name)") }
    return v
}

@MainActor func client(_ cmd: [String: Any]) throws -> Client {
    let id = try str(cmd, "id")
    guard let c = clients[id] else { throw bad("no client \(id)") }
    return c
}

@MainActor func connected() throws -> Tenant {
    guard let t = tenant else { throw bad("not connected") }
    return t
}

@MainActor func forget(_ id: String) async {
    pending.removeValue(forKey: id)
    streams.removeValue(forKey: id)
    backups.removeValue(forKey: id)
    checks = checks.filter { !$0.key.hasPrefix("\(id)\n") }
    calls = calls.filter { !$0.key.hasPrefix("\(id)\n") }
    computers.removeValue(forKey: id)
    links.removeValue(forKey: id)
    moves.removeValue(forKey: id)
    cards.removeValue(forKey: id)
    if let c = clients.removeValue(forKey: id) { await c.shutdown() }
}

/// The optional `keep` of `signIn` and `signUpPhone`.
func keepFrom(_ cmd: [String: Any]) throws -> KeepState? {
    guard let k = cmd["keep"] as? [String: Any] else { return nil }
    return KeepState(sink: fileStateSink(path: try str(k, "path")), store: try FileStore(path: try str(k, "store")))
}

@MainActor func adopt(_ id: String, _ c: Client) -> [String: Any] {
    clients[id] = c
    streams[id] = c.messages()
    return ["address": show(c.address())]
}

#if TACENTA_HARNESS
/// `newLinkCode`, `linkNumbers` and `finishLink` on a computer waiting for
/// its phone.
@MainActor func computerLinkOp(_ cmd: [String: Any], _ id: String) async throws -> [String: Any] {
    guard let link = computers[id] else { throw malformed("signInComputer first") }
    switch try str(cmd, "op") {
    case "newLinkCode":
        return ["code": try await link.newCode()]
    case "linkNumbers":
        return ["numbers": try await link.numbers() as Any? ?? NSNull()]
    default:
        guard let c = try await link.finish() else { return ["address": NSNull()] }
        computers.removeValue(forKey: id)
        return adopt(id, c)
    }
}

/// The phone ops (decision 0162), over an account key held in memory, which
/// only a harness build has.
@MainActor func phone(_ cmd: [String: Any]) async throws -> [String: Any] {
    let id = try str(cmd, "id")
    switch try str(cmd, "op") {
    case "signIn":
        await forget(id)
        return adopt(id, try await connected().signInWithoutPhone(
            username: try str(cmd, "user"), password: try str(cmd, "password"), keep: try keepFrom(cmd)))
    case "find":
        let found = try await client(cmd).find(username: try str(cmd, "user"))
        return ["person": found ?? NSNull()]
    case "signUpPhone":
        await forget(id)
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        return adopt(id, try await connected().signUp(
            username: try str(cmd, "user"), password: try str(cmd, "password"),
            keep: try keepFrom(cmd), accountKey: key))
    case "resumePhone":
        await forget(id)
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        return adopt(id, try await connected().resumeSignUp(
            username: try str(cmd, "user"), password: try str(cmd, "password"),
            keep: try keepFrom(cmd), accountKey: key))
    case "backupState":
        let state: String
        switch try await client(cmd).devices().profile().backup {
        case .due: state = "due"
        case .ready: state = "ready"
        case .backedUp: state = "backedUp"
        }
        return ["state": state]
    case "backUp":
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        let backup = try await client(cmd).devices().backUp(accountKey: key)
        backups[id] = backup
        return ["words": backup.words()]
    case "confirmBackup":
        guard let backup = backups[id] else { throw malformed("no backup \(id)") }
        guard let typed = cmd["words"] as? [String] else { throw malformed("words is a list of strings") }
        try await backup.confirm(typed: typed)
        backups.removeValue(forKey: id)
        return [:]
    case "changePassword":
        try await client(cmd).changePassword(current: try str(cmd, "current"), new: try str(cmd, "new"))
        return [:]
    case "setPush":
        if let platform = cmd["platform"] as? String {
            let p: PushPlatform
            switch platform {
            case "apple": p = .apple
            case "google": p = .google
            default: throw malformed("platform is apple or google")
            }
            try await client(cmd).setPush(push: PushToken(platform: p, token: try str(cmd, "token")))
        } else {
            try await client(cmd).setPush(push: nil)
        }
        return [:]
    case "changePasswordByPhone":
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        _ = try await client(cmd).devices().changePassword(
            accountKey: key, with: .current(password: try str(cmd, "current")), new: try str(cmd, "new"))
        return [:]
    case "resetPassword":
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        guard let words = cmd["words"] as? [String] else { throw malformed("words is a list of strings") }
        _ = try await client(cmd).devices().changePassword(accountKey: key, with: .words(words: words), new: try str(cmd, "new"))
        return [:]
    case "deleteAccount":
        let with: DeleteWith
        if let password = cmd["password"] as? String {
            with = .current(password: password)
        } else if let words = cmd["words"] as? [String] {
            with = .words(words: words)
        } else {
            with = .accountKey(key: try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar"))))
        }
        try await client(cmd).devices().deleteAccount(with: with)
        return [:]
    case "appOpened":
        guard let keep = try keepFrom(cmd) else {
            return ["notice": try await client(cmd).devices().appOpened()]
        }
        return ["notice": try await connected().appOpened(username: try str(cmd, "user"), keep: keep)]
    case "deletionNoticeShown":
        guard let keep = try keepFrom(cmd) else {
            try await client(cmd).devices().deletionNoticeShown()
            return [:]
        }
        try await connected().deletionNoticeShown(username: try str(cmd, "user"), keep: keep)
        return [:]
    case "deletionState":
        switch try await client(cmd).devices().deletionState() {
        case .none: return ["state": "none"]
        case let .waiting(due): return ["state": "waiting", "due": due]
        case .stopped: return ["state": "stopped"]
        }
    case "isWiped":
        guard let keep = try keepFrom(cmd) else { throw malformed("isWiped takes keep") }
        return ["wiped": try keep.isWiped()]
    case "verifyCode":
        let user = try str(cmd, "user")
        let check = try await client(cmd).contacts().check(username: user)
        checks["\(id)\n\(user)"] = check
        return ["code": check.code()]
    case "checked":
        let all = try await client(cmd).contacts().list()
        return ["checked": all.map { c -> [String: Any] in
            let by: Any = c.by.map { $0 == .call ? "call" : "scan" } ?? NSNull()
            let met: Any = c.met.map { $0 == .video ? "video" : "inPerson" } ?? NSNull()
            return ["user": c.user, "by": by, "met": met, "on": c.on as Any? ?? NSNull(), "held": c.held]
        }]
    case "signInComputer":
        await forget(id)
        switch try await connected().signInComputer(
            username: try str(cmd, "user"), password: try str(cmd, "password"), keep: try keepFrom(cmd))
        {
        case let .ready(c):
            return adopt(id, c)
        case let .link(link):
            computers[id] = link
            return ["code": link.code()]
        }
    case "moveToThisPhone":
        await forget(id)
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        guard let typed = cmd["words"] as? [String] else { throw malformed("words is a list of strings") }
        let m = try await connected().moveToThisPhone(
            username: try str(cmd, "user"), words: typed, keep: try keepFrom(cmd), accountKey: key)
        moves[id] = m
        return ["code": m.code()]
    case "moveToPhone":
        links[id] = try await client(cmd).devices().moveTo(code: try str(cmd, "code"))
        return [:]
    case "movedAway":
        return ["moved": try await client(cmd).devices().profile().moved]
    case "newWords":
        guard let old = cmd["words"] as? [String] else { throw malformed("words is a list of strings") }
        let card = try await client(cmd).devices().newWords(old: old)
        cards[id] = card
        return ["words": card.words()]
    case "confirmNewWords":
        guard let card = cards[id] else { throw malformed("no new card \(id)") }
        guard let typed = cmd["words"] as? [String] else { throw malformed("words is a list of strings") }
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        try await card.confirm(typed: typed, accountKey: key)
        cards.removeValue(forKey: id)
        return [:]
    case "signInPhone":
        await forget(id)
        guard let keep = try keepFrom(cmd) else { throw malformed("signInPhone takes keep") }
        return adopt(id, try await connected().signIn(username: try str(cmd, "user"), keep: keep))
    case "recoverOnThisPhone":
        await forget(id)
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        guard let typed = cmd["words"] as? [String] else { throw malformed("words is a list of strings") }
        return adopt(id, try await connected().recoverOnThisPhone(
            username: try str(cmd, "user"), words: typed, keep: try keepFrom(cmd), accountKey: key))
    case "newLinkCode", "linkNumbers", "finishLink":
        guard let m = moves[id] else { return try await computerLinkOp(cmd, id) }
        switch try str(cmd, "op") {
        case "newLinkCode":
            return ["code": try await m.newCode()]
        case "linkNumbers":
            return ["numbers": try await m.numbers() as Any? ?? NSNull()]
        default:
            guard let c = try await m.finish() else { return ["address": NSNull()] }
            moves.removeValue(forKey: id)
            return adopt(id, c)
        }
    case "addComputer":
        links[id] = try await client(cmd).devices().add(code: try str(cmd, "code"))
        return [:]
    case "computerState":
        let state: Any
        switch try await client(cmd).devices().profile().computerState {
        case .some(.endingSoon): state = "endingSoon"
        case .some(.signedOut): state = "signedOut"
        case .some(.signedIn): state = "signedIn"
        case .some(.removed): state = "removed"
        case .some(.signedOutHere): state = "signedOutHere"
        case .none: state = NSNull()
        }
        return ["state": state]
    case "renewalDue":
        return ["due": try await client(cmd).devices().profile().renewalDue]
    case "keepSignedIn", "removeComputer":
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        if try str(cmd, "op") == "keepSignedIn" {
            try await client(cmd).devices().keepSignedIn(accountKey: key)
        } else {
            try await client(cmd).devices().remove(accountKey: key)
        }
        return [:]
    case "signOutComputer":
        try await client(cmd).devices().signOut()
        return [:]
    case "advanceClock":
        guard let minutes = cmd["minutes"] as? Int, minutes >= 0 else { throw malformed("minutes is a whole number") }
        try await client(cmd).advanceClock(minutes: UInt64(minutes))
        return [:]
    case "linkedComputer":
        let found = try await client(cmd).devices().profile().computer
        return ["address": found.map(show) ?? NSNull()]
    case "linkReady", "confirmLink":
        guard let link = links[id] else { throw malformed("addComputer first") }
        if try str(cmd, "op") == "linkReady" {
            return ["ready": try await link.ready()]
        }
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        switch try await link.confirm(typed: try str(cmd, "numbers"), accountKey: key) {
        case .linked: return ["outcome": "linked"]
        case .tryAgain: return ["outcome": "tryAgain"]
        case .stopped: return ["outcome": "stopped"]
        }
    case "checkByCall":
        let user = try str(cmd, "user")
        calls["\(id)\n\(user)"] = try await client(cmd).contacts().checkByCall(username: user)
        return [:]
    case "callNumbers", "confirmCall":
        guard let call = calls["\(id)\n\(try str(cmd, "user"))"] else { throw malformed("checkByCall first") }
        if try str(cmd, "op") == "callNumbers" {
            return ["numbers": try await call.numbers() as Any? ?? NSNull()]
        }
        switch try await call.confirm(typed: try str(cmd, "numbers")) {
        case .checked: return ["outcome": "checked"]
        case .tryAgain: return ["outcome": "tryAgain"]
        case .noMatch: return ["outcome": "noMatch"]
        }
    case "alerts":
        let alerts = try await client(cmd).alerts()
        return ["alerts": alerts.map { ["id": $0.id, "kind": $0.kind, "user": $0.user] }]
    case "publishNextList":
        let key = try softwareAccountSigner(scalar: try unhex(try str(cmd, "scalar")))
        try await client(cmd).publishNextList(accountKey: key)
        return [:]
    case "acknowledgeAlert":
        try await client(cmd).acknowledgeAlert(id: try str(cmd, "alert"))
        return [:]
    default:
        let key = "\(id)\n\(try str(cmd, "user"))"
        guard let check = checks[key] else { throw malformed("verifyCode first") }
        try await check.scan(text: try str(cmd, "code"))
        let met: Met
        switch try str(cmd, "met") {
        case "inPerson": met = .inPerson
        case "video": met = .video
        default: throw malformed("met: inPerson or video")
        }
        try await check.confirm(met: met)
        checks.removeValue(forKey: key)
        return [:]
    }
}
#endif

@MainActor func run(_ cmd: [String: Any]) async throws -> [String: Any] {
    switch try str(cmd, "op") {
    case "connect":
        tenant = try await Tenant.connect(apiKey: try str(cmd, "apiKey"), server: try str(cmd, "server"))
        return [:]
    case "signUp":
        // No `id`: it makes the user and signs nothing in.
        #if TACENTA_HARNESS
        try await connected().signUpWithoutPhone(username: try str(cmd, "user"), password: try str(cmd, "password"))
        return [:]
        #else
        throw malformed("the accounts without a phone need a harness build (-Xswiftc -DTACENTA_HARNESS)")
        #endif
    case "signIn", "find", "signUpPhone", "resumePhone", "backupState", "backUp", "confirmBackup", "setPush", "changePassword",
         "changePasswordByPhone", "resetPassword", "verifyCode", "check", "alerts", "acknowledgeAlert", "publishNextList",
         "checkByCall", "callNumbers", "confirmCall", "checked", "signInComputer", "newLinkCode", "linkNumbers",
         "finishLink", "addComputer", "linkedComputer", "linkReady", "confirmLink", "computerState", "advanceClock",
         "renewalDue", "keepSignedIn", "removeComputer", "signOutComputer", "moveToThisPhone", "moveToPhone",
         "movedAway", "signInPhone", "recoverOnThisPhone", "newWords", "confirmNewWords", "deleteAccount",
         "appOpened", "deletionNoticeShown", "deletionState", "isWiped":
        #if TACENTA_HARNESS
        return try await phone(cmd)
        #else
        throw malformed("the phone ops and the accounts without a phone need a harness build (-Xswiftc -DTACENTA_HARNESS)")
        #endif
    case "send":
        // Passed on unchecked, so a refusal is the SDK's own.
        let sent = try await client(cmd).send(to: try str(cmd, "to"), content: try contentIn(cmd))
        return ["sent": sent]
    case "next":
        let id = try str(cmd, "id")
        _ = try client(cmd)
        guard let stream = streams[id] else { throw bad("no stream \(id)") }
        let ms = (cmd["timeoutMs"] as? Int) ?? 1000
        // One call in flight per client, kept across timeouts so what it
        // takes is handed to the next call rather than lost.
        let task = pending[id] ?? Task { try await stream.next() }
        pending[id] = task
        guard let result = await firstOf(task, timeoutMs: ms) else { return ["item": NSNull()] }
        pending.removeValue(forKey: id)
        switch try result.get() {
        case nil:
            return ["item": NSNull()]
        case let .message(from, content, messageId):
            return ["item": ["kind": "message", "from": from, "id": messageId,
                             "content": contentOut(content), "text": textOf(content)]]
        case let .sent(to, content, sentId):
            return ["item": ["kind": "sent", "to": to, "id": sentId,
                             "content": contentOut(content), "text": textOf(content)]]
        case let .unreadable(from):
            return ["item": ["kind": "unreadable", "from": from]]
        case let .delivered(to, sentId):
            return ["item": ["kind": "delivered", "to": to, "id": sentId]]
        case .sessionsReset:
            return ["item": ["kind": "sessionsReset"]]
        }
    case "awaitingReceipt":
        #if TACENTA_HARNESS
        return ["count": Int(try await client(cmd).awaitingReceipt())]
        #else
        throw malformed("awaitingReceipt needs a harness build (-Xswiftc -DTACENTA_HARNESS)")
        #endif
    case "shutdown":
        await forget(try str(cmd, "id"))
        return [:]
    case let other:
        throw bad("unknown op \(other)")
    }
}

func reply(_ object: [String: Any]) {
    let data = (try? JSONSerialization.data(withJSONObject: object)) ?? Data("{\"ok\":false,\"kind\":\"internal\"}".utf8)
    FileHandle.standardOutput.write(data + Data("\n".utf8))
}

for try await line in FileHandle.standardInput.bytes.lines {
    guard let data = line.data(using: .utf8),
          let cmd = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
        reply(["ok": false, "kind": "invalidArgument", "message": "not a JSON object"])
        continue
    }
    do {
        var out = try await run(cmd)
        out["ok"] = true
        reply(out)
    } catch {
        let f = kind(of: error)
        reply(["ok": false, "kind": f.kind, "message": f.message])
    }
}
