// The conversation every check of the Swift head runs: two users sign up and
// in, find each other, message both ways, send while a receive waits, resume
// from kept state, recover from an older copy of it, and stop. The same
// steps, line for line, as the TypeScript head's
// sdk/typescript/conformance/conversation.mjs and the Kotlin head's
// bindings/android/conformance Conversation.kt; tooling/check-conformance-lines.sh
// keeps the three saying the same thing.
import Foundation
import Tacenta

struct Mismatch: Error, CustomStringConvertible { let description: String }

private func suffix() -> String { String(UInt32.random(in: 0 ..< 0xFFFF_FFFF), radix: 16) }

func show(_ address: Address) -> String { "\(address.user)/\(address.device)" }

private func expect(_ ok: Bool, _ message: @autoclosure () -> String) throws {
    if !ok { throw Mismatch(description: message()) }
}

/// The kind a call fails with, as the other heads spell it, or "accepted"
/// if it did not fail.
private func kindOf(_ call: () async throws -> Void) async -> String {
    do {
        try await call()
        return "accepted"
    } catch let error as ClientError {
        // The case name, lowerCamel: `SignInRefused(reason: ...)` -> signInRefused.
        let name = String(describing: error).split(separator: "(")[0]
        return name.prefix(1).lowercased() + name.dropFirst()
    } catch {
        return "an untyped error: \(error)"
    }
}

/// A message as the conversation reads it.
private struct Got {
    let from: Address
    let content: Content
}

/// The ids of the messages taken so far, as an app that stores by id keeps
/// them: the last message a client was handed before it stopped comes again
/// to the next sign-in, with the same id, and is skipped as already stored.
private actor Stored {
    var ids = Set<String>()
    func add(_ id: String) -> Bool { ids.insert(id).inserted }
}
private let stored = Stored()

/// The ids of delivered notices each run was given (decision 0166).
private actor Notices {
    var ids = Set<String>()
    func add(_ id: String) { ids.insert(id) }
    func has(_ id: String) -> Bool { ids.contains(id) }
}
private let notices = Notices()

/// One `next` in flight per client, kept when a short wait gives up on it,
/// as the TypeScript head keeps its promise: a wait abandoned but still
/// running would take the item it was waiting for, so the next ask reuses
/// it rather than starting another.
private actor Inflight {
    var steps: [ObjectIdentifier: Task<Incoming?, Error>] = [:]
    func step(_ client: Client) -> Task<Incoming?, Error> {
        let key = ObjectIdentifier(client)
        if let step = steps[key] { return step }
        let messages = client.messages()
        let step = Task { try await messages.next() }
        steps[key] = step
        return step
    }
    func taken(_ client: Client) { steps[ObjectIdentifier(client)] = nil }
}
private let inflight = Inflight()

/// Set once, from whichever side finishes first.
private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
}

/// The next item at `client`, or nil after `nanoseconds`. A task group
/// would wait for its cancelled child, and a waiting `next` does not end on
/// cancellation, so the two sides race through a continuation instead; the
/// step that loses stays in flight for the next ask.
private func step(_ client: Client, within nanoseconds: UInt64) async throws -> Incoming?? {
    let step = await inflight.step(client)
    let got: Incoming?? = try await withCheckedThrowingContinuation { continuation in
        let once = Once()
        Task {
            do {
                let item = try await step.value
                if once.claim() { continuation.resume(returning: .some(item)) }
            } catch {
                if once.claim() { continuation.resume(throwing: error) }
            }
        }
        Task {
            try? await Task.sleep(nanoseconds: nanoseconds)
            if once.claim() { continuation.resume(returning: .none) }
        }
    }
    if got != nil { await inflight.taken(client) }
    return got
}

/// The next item to arrive at `client` that is not already stored, within
/// thirty seconds.
private func next(_ client: Client, _ what: String) async throws -> Incoming {
    for _ in 0 ..< 1000 {
        guard let got = try await step(client, within: 30_000_000_000) else {
            throw Mismatch(description: "\(what): nothing within 30 s")
        }
        guard let item = got else { throw Mismatch(description: "\(what): the client was shut down") }
        if case let .message(_, _, id) = item, !(await stored.add(id)) { continue }
        if case let .delivered(_, id) = item { await notices.add(id); continue }
        return item
    }
    throw Mismatch(description: "\(what): only copies arrived")
}

/// One short ask at `client`: the item, or nothing after half a second. A
/// delivered notice is recorded; anything else here is a fault.
private func pollOnce(_ client: Client, _ what: String) async throws {
    switch try await step(client, within: 500_000_000) {
    case .none, .some(.none):
        return
    case let .some(.some(.delivered(_, id))):
        await notices.add(id)
    case let .some(.some(other)):
        throw Mismatch(description: "\(what): \(other) while waiting for a receipt")
    }
}

/// Decision 0166: the message `sent` (the id `send` returned) comes back to
/// the sender as a delivered notice, once the recipient has asked again.
private func expectDelivered(_ sender: Client, _ recipient: Client, _ sent: String, _ what: String) async throws {
    try expect(sent.count == 32 && sent.allSatisfy { $0.isHexDigit && !$0.isUppercase }, "\(what): send returned \(sent)")
    for _ in 0 ..< 60 {
        if await notices.has(sent) { return }
        try await pollOnce(recipient, what)
        try await pollOnce(sender, what)
    }
    throw Mismatch(description: "\(what): no delivered notice for \(sent)")
}

private func nextMessage(_ client: Client, _ what: String) async throws -> Got {
    let item = try await next(client, what)
    guard case let .message(from, content, _) = item else { throw Mismatch(description: "\(what): \(item), expected a message") }
    return Got(from: from, content: content)
}

private func expectText(_ message: Got, _ text: String, _ what: String) throws {
    guard case let .text(got) = message.content else {
        throw Mismatch(description: "\(what) \(message.content), expected \"\(text)\"")
    }
    try expect(got == text, "\(what) \"\(got)\", expected \"\(text)\"")
}

/// A secure store held in memory: a stand-in for the keychain an app uses.
final class MemoryStore: SecureStore, @unchecked Sendable {
    private let lock = NSLock()
    private let key = Data((0 ..< 32).map { _ in UInt8.random(in: 0 ... 255) })
    private var counter: UInt64 = 0
    func wrapKey() throws -> Data { key }
    func rollbackCounter() throws -> UInt64 { lock.lock(); defer { lock.unlock() }; return counter }
    func bumpRollbackCounter() throws -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        counter += 1
        return counter
    }
}

/// Run the conversation on `tenant`, reporting each step through `log`.
/// Throws on the first mismatch.
func conversation(_ tenant: Tenant, _ log: (String) -> Void) async throws {
    let a = "conform-a-\(suffix())"
    let b = "conform-b-\(suffix())"
    let password = "p-\(suffix())-\(suffix())"
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("tacenta-conformance-\(suffix())")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let statePath = dir.appendingPathComponent("alice.state").path
    let keep = KeepState(sink: fileStateSink(path: statePath), store: MemoryStore())

    try await tenant.signUp(username: a, password: password)
    try await tenant.signUp(username: b, password: password)
    log("signed up \(a) and \(b)")

    var alice = try await tenant.signIn(username: a, password: password, keep: keep)
    let bob = try await tenant.signIn(username: b, password: password)
    log("signed in as \(show(alice.address())) and \(show(bob.address()))")

    let refused = await kindOf { _ = try await tenant.signIn(username: a, password: "\(password)-wrong") }
    try expect(refused == "signInRefused", "a wrong password was refused as \(refused)")
    log("a wrong password was refused as \(refused)")
    let taken = await kindOf { try await tenant.signUp(username: a, password: password) }
    try expect(taken == "usernameTaken", "a second sign-up was refused as \(taken)")
    log("a second sign-up was refused as \(taken)")

    guard let toBob = try await alice.find(username: b) else {
        throw Mismatch(description: "find(\(b)) gave nil, expected \(show(bob.address()))")
    }
    try expect(toBob == bob.address(), "find(\(b)) gave \(show(toBob)), expected \(show(bob.address()))")
    try expect(try await alice.find(username: "nobody-\(suffix())") == nil, "find of a stranger was not nil")
    log("found \(b) at \(show(toBob))")

    let tenantName = toBob.user.split(separator: "/")[0]
    let nobody = await kindOf {
        _ = try await alice.send(to: Address(user: "\(tenantName)/nobody-\(suffix())", device: 1), content: .text(text: "to no one"))
    }
    try expect(nobody == "notFound", "a send to an unregistered address was refused as \(nobody)")
    log("a send to an unregistered address was refused as \(nobody)")

    let firstId = try await alice.send(to: toBob, content: .text(text: "conformance: first contact"))
    let first = try await nextMessage(bob, "\(b) received")
    try expectText(first, "conformance: first contact", "\(b) received")
    try expect(first.from == alice.address(), "from was \(show(first.from))")
    log("\(b) received the first message from \(show(first.from))")

    _ = try await bob.send(to: alice.address(), content: .text(text: "conformance: reply"))
    try expectText(try await nextMessage(alice, "\(a) received"), "conformance: reply", "\(a) received")
    try await expectDelivered(alice, bob, firstId, "\(a) told of delivery")
    log("\(a) was told the first message was delivered (\(firstId))")
    log("\(a) received the reply")

    // Content other than text arrives as sent, and content that breaks a
    // rule is refused before anything goes out (decision 0159).
    let place = Content.location(latitude: 51.5007292, longitude: -0.1246254, accuracyMeters: 12, label: "conformance")
    let request = Content.paymentRequest(amount: 1250, currency: "EUR", memo: "conformance", reference: nil)
    let outOfRange = await kindOf {
        _ = try await bob.send(to: alice.address(), content: .location(latitude: 91, longitude: -0.1246254, accuracyMeters: 12, label: "conformance"))
    }
    try expect(outOfRange == "invalidArgument", "a location out of range was refused as \(outOfRange)")
    log("a location out of range was refused as \(outOfRange)")
    _ = try await bob.send(to: alice.address(), content: place)
    _ = try await bob.send(to: alice.address(), content: request)
    for want in [place, request] {
        let got = try await nextMessage(alice, "\(a) received").content
        try expect(got == want, "\(a) received \(got), expected \(want)")
    }
    log("\(a) received a location and a payment request as sent")

    // A receive left waiting does not hold the client: a send goes through
    // meanwhile, and the waiting receive gets the reply it provokes.
    let current = alice
    let waiting = Task { try await nextMessage(current, "the waiting receive of \(a)") }
    _ = try await alice.send(to: toBob, content: .text(text: "conformance: while receiving"))
    try expectText(try await nextMessage(bob, "\(b) received while \(a) was receiving"), "conformance: while receiving",
                   "\(b) received while \(a) was receiving")
    _ = try await bob.send(to: alice.address(), content: .text(text: "conformance: to the waiting receive"))
    try expectText(try await waiting.value, "conformance: to the waiting receive", "the waiting receive of \(a)")
    log("\(a) sent while its own receive was waiting, and that receive got the reply")

    // Kept state: a new sign-in resumes the same device and its sessions.
    await alice.shutdown()
    alice = try await tenant.signIn(username: a, password: password, keep: keep)
    _ = try await bob.send(to: alice.address(), content: .text(text: "conformance: after resume"))
    try expectText(try await nextMessage(alice, "resumed \(a) received"), "conformance: after resume", "resumed \(a) received")
    let kept = try Data(contentsOf: URL(fileURLWithPath: statePath)).count
    log("\(a) resumed from \(kept) bytes of state and received again")

    // An older copy of the state put back is caught by the store's counter:
    // the client recovers by itself, and what it can no longer read is
    // reported once.
    let older = try Data(contentsOf: URL(fileURLWithPath: statePath))
    _ = try await alice.send(to: toBob, content: .text(text: "conformance: kept"))
    try expectText(try await nextMessage(bob, "\(b) received from \(a)"), "conformance: kept", "\(b) received from \(a)")
    await alice.shutdown()
    try older.write(to: URL(fileURLWithPath: statePath))
    alice = try await tenant.signIn(username: a, password: password, keep: keep)
    _ = try await bob.send(to: alice.address(), content: .text(text: "conformance: to the older copy"))
    let reset = try await next(alice, "\(a) after the older copy")
    guard case .sessionsReset = reset else {
        throw Mismatch(description: "\(a) after the older copy took \(reset) first")
    }
    log("an older copy reported its sessions reset before anything else")
    let notice = try await next(alice, "\(a) after the older copy")
    guard case let .unreadable(from) = notice, from == bob.address() else {
        throw Mismatch(description: "\(a) after the older copy took \(notice)")
    }
    log("an older copy was recovered from, and the message lost with it was reported as unreadable from \(show(from))")
    _ = try await alice.send(to: toBob, content: .text(text: "conformance: after recovery"))
    try expectText(try await nextMessage(bob, "\(b) after recovery"), "conformance: after recovery", "\(b) after recovery")
    _ = try await bob.send(to: alice.address(), content: .text(text: "conformance: healed"))
    try expectText(try await nextMessage(alice, "\(a) after recovery"), "conformance: healed", "\(a) after recovery")
    log("the conversation continued both ways after recovery")

    // A password change needs the current password, and the old one then
    // stops signing in; the client carries on (decision 0169).
    let wrongCurrent = await kindOf { try await bob.changePassword(current: "\(password)-wrong", new: "\(password)-new") }
    try expect(wrongCurrent == "signInRefused", "a password change with a wrong current one was refused as \(wrongCurrent)")
    let weakNew = await kindOf { try await bob.changePassword(current: password, new: "short") }
    try expect(weakNew == "weakPassword", "a password change to a weak one was refused as \(weakNew)")
    try await bob.changePassword(current: password, new: "\(password)-new")
    let oldPassword = await kindOf { _ = try await tenant.signIn(username: b, password: password) }
    try expect(oldPassword == "signInRefused", "the old password after a change was refused as \(oldPassword)")
    _ = try await bob.send(to: alice.address(), content: .text(text: "conformance: after a password change"))
    try expectText(try await nextMessage(alice, "\(a) after the password change"), "conformance: after a password change", "\(a) after the password change")
    log("a password change with a wrong current one was refused as \(wrongCurrent), to a weak one as \(weakNew), and after the change the old one was refused as \(oldPassword)")

    // Stopping ends a waiting loop, and later calls are refused.
    let messages = alice.messages()
    let loop = Task { try await messages.next() }
    await alice.shutdown()
    let ended = try await loop.value
    try expect(ended == nil, "the loop of \(a) went on after shutdown")
    let stopped = alice
    let after = await kindOf { _ = try await stopped.send(to: toBob, content: .text(text: "never")) }
    try expect(after == "invalidArgument", "a send after shutdown was refused as \(after)")
    log("after shutdown the loop ended and a send was refused as \(after)")
    await bob.shutdown()
}
