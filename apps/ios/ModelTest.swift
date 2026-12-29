import Foundation
import Tacenta
import UIKit
import UserNotifications

// The model on the Mac, with a made-up SDK client, no network, and a phone
// that is full or locked when a test says so: `bash apps/ios/test.sh`.

/// The SDK's client, answering from memory.
final class FakeClient: Client, @unchecked Sendable {
    let me: String
    let items = FakeMessages(noPointer: .init())
    let phone = FakeDevices(noPointer: .init())
    /// Who each message went to.
    var sentTo: [String] = []

    init(_ me: String) {
        self.me = me
        super.init(noPointer: .init())
    }
    required init(unsafeFromRawPointer pointer: UnsafeMutableRawPointer) { fatalError("not in tests") }

    override func address() -> Address { Address(user: me, device: 1) }
    override func messages() -> Messages { items }
    override func devices() -> Devices { phone }
    override func contacts() -> ContactChecks { FakeContacts(noPointer: .init()) }
    override func alerts() async throws -> [Tacenta.Alert] { [] }
    override func setPush(push: PushToken?) async throws {}
    override func pause() async {}
    override func resume() async {}
    override func shutdown() async {}
    override func send(to: String, content: Content) async throws -> String {
        sentTo.append(to)
        return "sdk-\(sentTo.count)"
    }
}

final class FakeMessages: Messages, @unchecked Sendable {
    private let lock = NSLock()
    private var waiting: [Incoming] = []
    private var count = 0
    /// How often the loop asked: that tells the SDK that the last one is stored.
    var asked: Int { lock.withLock { count } }
    func give(_ item: Incoming) { lock.withLock { waiting.append(item) } }
    override func next() async throws -> Incoming? {
        lock.withLock { count += 1 }
        while true {
            if let item = lock.withLock({ waiting.isEmpty ? nil : waiting.removeFirst() }) { return item }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
    }
}

final class FakeContacts: ContactChecks, @unchecked Sendable {
    override func list() async throws -> [Checked] { [] }
}

final class FakeDevices: Devices, @unchecked Sendable {
    var moved = false
    override func profile() async throws -> Profile {
        Profile(moved: moved, computer: nil, computerState: nil, renewalDue: false, backup: .backedUp, push: false)
    }
}

/// As the real one: connecting asks nothing about the code, and a sign-up
/// looks at it first.
final class FakeServer: @unchecked Sendable {
    static let one = "tct_" + String(repeating: "0", count: 64), two = "tct_" + String(repeating: "1", count: 64)
    /// Of the right form, but nobody's.
    static let none = "tct_" + String(repeating: "2", count: 64)
    var log: [String] = []
    var offline = false
    var silent = false
    /// The account this phone's own key opens, if any.
    var phoneOf: Client?
    var slow = false

    func connect(_ key: String, _ server: String) async throws -> Tenant {
        log.append("connect \(key)")
        if offline || server != "tacenta.com" { throw ClientError.Discovery(reason: "no network") }
        let tenant = FakeTenant(noPointer: .init())
        (tenant.key, tenant.server) = (key, self)
        return tenant
    }
}

final class FakeTenant: Tenant, @unchecked Sendable {
    var key = ""
    var server: FakeServer!
    override func signUp(username: String, password: String, keep: KeepState?, accountKey: AccountSigner) async throws -> Client {
        server.log.append("signUp \(key)")
        while server.slow { try await Task.sleep(nanoseconds: 2_000_000) }
        if server.silent { throw ClientError.Network(reason: "no answer") }
        if key != FakeServer.one && key != FakeServer.two { throw ClientError.UnknownTenant(reason: "no tenant") }
        if username.isEmpty { throw ClientError.InvalidUsername(reason: "no name") }
        throw ClientError.UsernameTaken(reason: "taken")
    }
    /// Signs, as a sign-up that stopped before its first list does.
    override func resumeSignUp(username: String, password: String, keep: KeepState?, accountKey: AccountSigner) async throws -> Client {
        server.log.append("resume \(key)")
        _ = try accountKey.sign(message: Data())
        return FakeClient("t/anna")
    }
    override func signIn(username: String, keep: KeepState) async throws -> Client {
        server.log.append("signIn \(key)")
        while server.slow { try await Task.sleep(nanoseconds: 2_000_000) }
        guard let phoneOf = server.phoneOf else { throw ClientError.SignInRefused(reason: "no") }
        return phoneOf
    }
}

final class FakeKey: AccountSigner, @unchecked Sendable {
    let ended: Bool
    init(ended: Bool) { self.ended = ended }
    func publicKey() -> Data { Data() }
    func sign(message: Data) throws -> Data {
        if ended { throw ClientError.DeviceLockChanged(reason: "x") }
        return Data()
    }
}

/// Told at once of every change to one setting: whether it was ever on.
final class Marks: NSObject {
    var seen = false
    override func observeValue(forKeyPath: String?, of: Any?, change: [NSKeyValueChangeKey: Any]?, context: UnsafeMutableRawPointer?) {
        if change?[.newKey] as? Bool == true { seen = true }
    }
}

@main @MainActor struct ModelTest {
    static let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    static let settings = UserDefaults.standard
    static var file: URL { docs.appendingPathComponent("chats-anna.json") }
    static var phone: UIApplication { .shared }
    static var alerts: [String] { UNUserNotificationCenter.current().shown }

    static func check(_ what: String, _ holds: Bool) {
        if holds { return print("ok: \(what)") }
        print("FAILED: \(what)")
        exit(1)
    }

    static func until(_ what: String, within seconds: Double = 5, _ met: () -> Bool) async {
        let end = Date(timeIntervalSinceNow: seconds)
        while !met() && Date() < end { try? await Task.sleep(nanoseconds: 5_000_000) }
        check(what, met())
    }

    /// The app, just started, with anna's account on this phone.
    static func open(_ client: FakeClient) async -> AppModel {
        let model = AppModel(buildKey: one)
        model.moved(here: "anna", keyName: "key", client)
        await until("the loop runs") { client.items.asked == 1 }
        return model
    }

    /// Everything given so far is dealt with: the loop asks for more.
    static func done(_ client: FakeClient, _ items: Incoming...) async {
        let before = client.items.asked
        items.forEach(client.items.give)
        await until("dealt with", within: 3) { client.items.asked == before + items.count }
    }

    static func kept() -> Chat? { ChatStore(username: "anna").load(unlocked: true)?["t/sam"] }

    static func copy(_ id: String, _ text: String) -> Incoming { .sent(to: "t/sam", content: .text(text: text), id: id) }

    static func main() async throws {
        // test.sh gives it a home of its own; never write in the real one.
        guard docs.path.hasPrefix(ProcessInfo.processInfo.environment["TEST_HOME"] ?? "none") else {
            check("the test has its own folder, not \(docs.path)", false)
            return
        }
        try FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true)
        for key in settings.dictionaryRepresentation().keys { settings.removeObject(forKey: key) }

        var anna = FakeClient("t/anna")
        var model = await open(anna)

        // Written on the computer.
        phone.applicationState = .background
        await done(anna, copy("a", "from my computer"), copy("a", "from my computer"))
        check("what I sent from my computer is mine, once, under its id",
              model.chats["t/sam"]?.lines.map { [$0.id, $0.text, $0.kind.rawValue] } == [["a", "from my computer", "mine"]])
        check("and kept", kept()?.lines.map(\.id) == ["a"] && kept()?.last?.status == nil)
        check("with no alert and no count", alerts.isEmpty && model.unread() == 0)
        await done(anna, .message(from: "t/sam", content: .text(text: "hi"), id: "b"))
        check("a friend's has both", alerts == ["sam sent you a message."] && model.unread() == 1)
        phone.applicationState = .active

        model.send("hello", to: "t/sam")
        await until("a message goes to a person") { anna.sentTo == ["t/sam"] && model.chats["t/sam"]?.last?.id == "sdk-1" }
        await done(anna, .delivered(to: "t/sam", id: "sdk-1"), .delivered(to: "t/sam", id: "sdk-1"))
        check("told twice that it arrived", model.chats["t/sam"]?.lines.map(\.delivered) == [false, false, true])

        // Locked: the chats' file can't be read or written.
        phone.isProtectedDataAvailable = false
        phone.applicationState = .background
        await done(anna, copy("c", "while locked"), copy("c", "while locked"))
        // The app starts again, still locked, and gets the last one again.
        anna = FakeClient("t/anna")
        model = await open(anna)
        await done(anna, copy("c", "while locked"), copy("d", "after a start"))
        check("a start while locked shows what came", model.chats["t/sam"]?.lines.map(\.id) == ["c", "d"])
        phone.isProtectedDataAvailable = true
        phone.applicationState = .active
        model.cameToForeground()
        check("unlocked, each is there once, and mine",
              model.chats["t/sam"]?.lines.map { [$0.id, $0.kind.rawValue] }
                  == [["a", "mine"], ["b", "theirs"], ["sdk-1", "mine"], ["c", "mine"], ["d", "mine"]])
        check("not counted, and with no alert", model.unread() == 1 && kept()?.unread == 1 && alerts.count == 1)
        check("and in the chats' own file", kept()?.lines.map(\.id) == ["a", "b", "sdk-1", "c", "d"])
        model.openChat("t/sam")

        // Full: a folder is in the way of the file.
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file.appendingPathComponent("x"), withIntermediateDirectories: true)
        let asked = anna.items.asked
        anna.items.give(copy("e", "on a full phone"))
        await until("on a full phone it waits, and says why") { model.waitsForRoom && model.chats["t/sam"]?.last?.status == phoneFull }
        try await Task.sleep(nanoseconds: 200_000_000)
        check("the SDK is not told that it is stored", anna.items.asked == asked)
        try FileManager.default.removeItem(at: file)
        await until("with room, it is kept", within: 7) { !model.waitsForRoom && anna.items.asked == asked + 1 }
        check("once, and not counted", kept()?.lines.map(\.id) == ["a", "b", "sdk-1", "c", "d", "e"] && kept()?.unread == 0
            && kept()?.last?.status == nil && model.unread() == 0)

        // Some never came.
        await done(anna, .unreadable(from: "t/sam"))
        check("a friend's lost message is told in the chat", model.chats["t/sam"]?.last?.kind == .notice && !model.copiesMissing)
        await done(anna, .unreadable(from: "t/anna"), .unreadable(from: "t/anna"))
        check("my own is told above, with no chat with myself", model.copiesMissing && Array(model.chats.keys) == ["t/sam"])
        anna = FakeClient("t/anna")
        model = await open(anna)
        check("and still after a restart", model.copiesMissing)
        model.setCopiesMissing(false)
        let again = await open(FakeClient("t/anna"))
        check("until it is closed", !model.copiesMissing && !again.copiesMissing)
        phone.applicationState = .background
        let before = (alerts.count, model.unread())
        await done(anna, .message(from: "t/anna", content: .text(text: "to myself"), id: "own"))
        check("a message from myself opens no chat with myself, and is told above",
              Array(model.chats.keys) == ["t/sam"] && model.copiesMissing && (alerts.count, model.unread()) == before)
        phone.applicationState = .active
        model.setCopiesMissing(false)
        await done(anna, .unreadable(from: "other/anna"), .message(from: "other/anna", content: .text(text: "hi"), id: "o"))
        check("somebody else's anna is a friend", !model.copiesMissing && model.chats["other/anna"]?.last?.text == "hi")

        // The account leaves.
        model.setCopiesMissing(true)
        anna.phone.moved = true
        await model.refresh()
        check("the account left", model.phase == .signedOut && !model.copiesMissing)
        let next = await open(FakeClient("t/anna"))
        check("and the next one is told nothing of it", !next.copiesMissing)

        try await organisation()
    }

    // MARK: - The organisation. The same cases as in Android's OrganisationTest.

    static let one = FakeServer.one, two = FakeServer.two
    static var codeAt: URL { docs.appendingPathComponent("kept/organisation-code") }
    static var keptCode: String? { try? String(contentsOf: codeAt, encoding: .utf8) }

    static func started(_ server: FakeServer, buildKey: String = "") async -> AppModel {
        let model = AppModel(buildKey: buildKey, connect: server.connect)
        await model.start()
        return model
    }

    static func refusal(_ work: () async throws -> Void) async -> Error? {
        do { try await work(); return nil } catch { return error }
    }

    static func clean() {
        try? FileManager.default.removeItem(at: docs.appendingPathComponent("kept"))
        dropStates(in: docs)
        for key in ["username", "signingUp", "moving", "movingKey", "changing"] { settings.removeObject(forKey: key) }
    }

    static func organisation() async throws {
        check("the bare key is a code", organisationCode(one) == one && organisationCode(" \t\r\n\(one)\r\n \n") == one)
        let short = String(one.dropLast()), first = String(one.prefix(34)), rest = String(one.dropFirst(34))
        let wrongs: [String] = [
            "", " ", "tct_", short, one + "0", short + "g", short + "A", one.uppercased(),
            one.replacingOccurrences(of: "tct_", with: "tct-"), "x" + one, "\(first) \(rest)", "\(first)\n\(rest)",
            "\(one) \(one)", "https://tacenta.com/\(one)", "tacenta.com \(one)", "{\"key\":\"\(one)\"}", "\"\(one)\"",
            // Digits and spaces of other alphabets, and a mark on a digit.
            short + "\u{660}", "\u{a0}\(one)", "\(one)\0", "\(one)\u{301}",
        ]
        for wrong in wrongs where organisationCode(wrong) != nil { check("not a code: \(wrong)", false) }
        check("nothing else is", true)
        let friends = "That code is for adding a friend or a computer. Ask your organisation for its own code."
        let other = "That isn't an organisation's code. Check it and try again."
        check("another code says what it is", notACode("TACENTA-VERIFY:ABC") == friends && notACode("\n TACENTA-LINK:ABC") == friends
            && notACode("https://tacenta.com") == other && notACode("tacenta-verify:abc") == other
            && notACode(short) == other)

        clean()
        try CodeFile(docs: docs).save(two)
        var server = FakeServer()
        var model = await started(server, buildKey: one)
        model.useAnotherCode()
        check("a build with a key never asks, and does only what it did before",
              model.phase == .signedOut && server.log == ["connect \(one)"] && !model.asksForCode)

        clean()
        server = FakeServer()
        model = await started(server)
        model.keepCode()
        check("a build with no key asks first, and tells nobody", model.phase == .needsCode && !model.hasCode && server.log.isEmpty)
        let unknown = await refusal { try await model.join(FakeServer.none) }
        if case ClientError.UnknownTenant? = unknown {} else { check("the server does not know it", false) }
        check("a code the server does not know is not kept", keptCode == nil && model.phase == .needsCode && !model.hasCode)
        server.offline = true
        let offline = await refusal { try await model.join(one) }
        check("with no network it says so", offline.map(AppModel.say) == "Check your internet and try again.")
        (server.offline, server.silent) = (false, true)
        let silent = await refusal { try await model.join(one) }
        check("not kept without the server's word", silent != nil && keptCode == nil && model.phase == .needsCode)
        server.silent = false

        try await model.join(one)
        check("a known code is kept", model.phase == .signedOut && keptCode == one)
        check("in no backup, and not among the settings",
              try codeAt.deletingLastPathComponent().resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
              && !settings.dictionaryRepresentation().values.contains { "\($0)".contains("tct_") })
        server.log = []
        model = await started(server)
        check("and not asked for again", model.phase == .signedOut && server.log == ["connect \(one)"])

        // Another code.
        model.useAnotherCode()
        check("before an account it can be changed", model.phase == .needsCode && keptCode == one)
        model.keepCode()
        check("or not", model.phase == .signedOut && keptCode == one)
        model.useAnotherCode()
        server.slow = true
        let joining = Task { [model] in try await model.join(two) }
        await until("a code is being asked about") { server.log.last == "signUp \(two)" }
        model.keepCode()
        server.slow = false
        try await joining.value
        check("going back while joining keeps the code", model.phase == .signedOut && keptCode == one)
        let state = stateFile("anna", in: docs)
        func begin() throws {
            try Data("x".utf8).write(to: state)
            for key in ["signingUp", "moving", "movingKey"] { settings.set("anna", forKey: key) }
        }
        func begun() -> [Bool] {
            [FileManager.default.fileExists(atPath: state.path)]
                + ["signingUp", "moving", "movingKey"].map { settings.string(forKey: $0) != nil }
        }
        try begin()
        model.useAnotherCode()
        try await model.join(one)
        check("the same code goes on with what was begun", begun() == [true, true, true, true])
        // Full: nothing new can be written beside the code.
        let folder = codeAt.deletingLastPathComponent().path
        func writable(_ yes: Bool) throws {
            try FileManager.default.setAttributes([.posixPermissions: yes ? 0o700 : 0o500], ofItemAtPath: folder)
        }
        try writable(false)
        model.useAnotherCode()
        let marks = Marks()
        settings.addObserver(marks, forKeyPath: "changing", options: .new, context: nil)
        let full = await refusal { try await model.join(two) }
        check("on a full phone nothing changes", full is CodeFile.NotKept && keptCode == one && begun() == [true, true, true, true]
            && model.phase == .needsCode && !settings.bool(forKey: "changing"))
        check("the change was marked before the code was written", marks.seen)
        settings.removeObserver(marks, forKeyPath: "changing")
        try writable(true)
        try await model.join(two)
        check("with another it is forgotten", keptCode == two && begun() == [false, false, false, false] && !settings.bool(forKey: "changing"))
        server.log = []
        for key in ["moving", "movingKey"] { settings.set("anna", forKey: key) }
        _ = await refusal { _ = try await model.moveHere(name: "anna", words: []) }
        check("and the new one is used", server.log.first == "signIn \(two)" && !server.log.contains { $0.contains(one) })

        // A recovery first asks whether an earlier move was done.
        for key in ["moving", "movingKey"] { settings.set("anna", forKey: key) }
        (server.log, server.slow) = ([], true)
        let recovery = Task { [model] in try? await model.recover(name: "anna", words: []) }
        await until("a recovery is under way") { server.log == ["signIn \(two)"] }
        model.useAnotherCode()
        check("the code stays while an account is being made", model.phase == .signedOut)
        server.phoneOf = FakeClient("t/anna")
        server.slow = false
        await recovery.value
        check("which then opens", model.phase == .signedIn && model.organisation == "t")
        model.useAnotherCode()
        _ = await refusal { try await model.join(one) }
        check("an account stays in its organisation", model.phase == .signedIn && keptCode == two)

        clean()
        server = FakeServer()
        model = await started(server)
        try await model.join(one)
        for key in ["moving", "movingKey"] { settings.set("anna", forKey: key) }
        model.useAnotherCode()
        server.phoneOf = FakeClient("t/anna")
        try await model.join(two)
        check("a move that was done keeps its own code", model.phase == .signedIn && keptCode == one)

        clean()
        settings.set("anna", forKey: "username")
        model = await started(server)
        check("an account opens without its code: the phone's own key signs in", model.phase == .signedIn && !model.hasCode)
        let wrongPassword = "That isn't your password now."
        var said = await model.sayPasswordRefused("no", forgot: false)
        check("with no code it does not blame the password", said == passwordNeedsCode)
        // It leaves for another phone: this one has no code to go on with.
        (server.phoneOf as? FakeClient)?.phone.moved = true
        await model.refresh()
        check("then the code is asked for", model.phase == .needsCode && model.startNote != nil)
        model.keepCode()
        check("with nothing to go back to", model.phase == .needsCode)

        // A build with no key takes the place of one that had it, or the code is lost.
        clean()
        server = FakeServer()
        try begin()
        server.offline = true
        model = await started(server)
        if case .failed = model.phase {} else { check("a move that can't be asked about now waits", false) }
        server.offline = false
        model = await started(server)
        check("a move that is not done: the code is asked for, and all is kept",
              model.phase == .needsCode && begun() == [true, true, true, true] && server.log.contains("signIn "))
        try await model.join(one)
        check("the first code goes on with what was begun", model.phase == .signedOut && keptCode == one && begun() == [true, true, true, true])
        clean()
        try begin()
        server.phoneOf = FakeClient("t/anna")
        model = await started(server)
        check("a move that is done opens with no code", model.phase == .signedIn && FileManager.default.fileExists(atPath: state.path))
        // Done only after the app asked.
        clean()
        try begin()
        server.phoneOf = nil
        model = await started(server)
        server.phoneOf = FakeClient("t/anna")
        try await model.join(one)
        check("also just before a code is given", model.phase == .signedIn && FileManager.default.fileExists(atPath: state.path) && keptCode == nil)

        // Stopped between the new code and the end of what the old one began.
        clean()
        try begin()
        try CodeFile(docs: docs).save(two)
        settings.set(true, forKey: "changing")
        model = await started(server)
        check("a change of code that was cut short is finished", model.phase == .signedOut && begun() == [false, false, false, false]
            && !settings.bool(forKey: "changing"))

        // The server refuses a dead code and wrong words in the same way.
        clean()
        server = FakeServer()
        let refused = ClientError.SignInRefused(reason: "no"), unread = ClientError.InvalidArgument(reason: "no")
        let words = "Check your name and your words, and try again."
        let orCode = "Check your name, your words and your organisation's code, and try again."
        try CodeFile(docs: docs).save(one)
        model = await started(server)
        said = await model.sayNotOpened(refused)
        check("a live code: the name, the words or the code", said == orCode)
        said = await model.sayNotOpened(unread)
        check("words that can't be read are only that", said == words)
        said = await model.sayPasswordRefused("no", forgot: false)
        check("a live code: the password", said == wrongPassword)
        server.silent = true
        said = await model.sayNotOpened(refused)
        check("with no answer about the code it is not called dead", said == orCode)
        server.silent = false
        try CodeFile(docs: docs).save(FakeServer.none)
        model = await started(server)
        said = await model.sayNotOpened(refused)
        check("a dead code is said to be dead", said == codeRefused)
        said = await model.sayPasswordRefused("no", forgot: true)
        check("and for the password", said == passwordNeedsCode)
        server.log = []
        model = await started(server, buildKey: FakeServer.none)
        said = await model.sayNotOpened(refused)
        let password = await model.sayPasswordRefused("no", forgot: false)
        check("a build with a key says what it did before", said == words && password == wrongPassword && server.log == ["connect \(FakeServer.none)"])

        // A sign-up that stopped, then a new face: the key loads, but is over.
        clean()
        settings.set("anna", forKey: "signingUp")
        settings.set("anna-1", forKey: "accountKey.anna")
        server = FakeServer()
        var keysMade: [String] = []
        let resumed = AppModel(buildKey: one, connect: server.connect,
                               keys: ({ keysMade.append($0); return FakeKey(ended: false) }, { _ in FakeKey(ended: true) }))
        await resumed.start()
        server.log = []
        said = await refusal { try await resumed.signUp(name: "anna", password: "p") }.map(AppModel.say) ?? "done"
        check("a sign-up whose key ended goes on with a new one", said == "done" && keysMade.count == 1
            && settings.string(forKey: "accountKey.anna") == keysMade[0] && server.log == ["resume \(one)", "resume \(one)"])
        settings.removeObject(forKey: "accountKey.anna")

        // Each says what is wrong and what to do about it.
        said = AppModel.say(ClientError.DeviceNotSecureEnough(reason: DeviceNotSecureEnoughReason.noStrongBiometrics))
        check("no face or finger: the settings", said.contains("Settings") && said.contains("passcode") && !said.contains("words"))
        said = AppModel.say(ClientError.DeviceNotSecureEnough(reason: DeviceNotSecureEnoughReason.noSecureHardware))
        check("no chip: another phone", said.contains("another phone") && !said.contains("Settings"))
        said = AppModel.say(ClientError.DeviceLockChanged(reason: "x"))
        check("a changed lock: the words, and the way to them", said.contains("changed") && said.contains("13 secret words")
            && said.contains("I lost my phone") && said.contains("If you don't have the words, keep the app."))

        // The account may be on a new phone: only the person can say so.
        clean()
        server = FakeServer()
        settings.set("anna", forKey: "username")
        let chats = docs.appendingPathComponent("chats-anna.json")
        for file in [docs.appendingPathComponent("state-anna"), chats] { try Data("{}".utf8).write(to: file) }
        func there(_ file: URL) -> Bool { FileManager.default.fileExists(atPath: file.path) }
        server.offline = true
        model = await started(server, buildKey: one)
        model.startAgain()
        check("no network says nothing about the account", !model.refused && settings.string(forKey: "username") == "anna")
        server.offline = false
        await model.start()
        check("refused, the account stays until the person gives it up: the server may be wrong",
              model.phase == .failed(AppModel.notOpened) && model.refused && there(state) && there(chats))
        model.startAgain()
        check("then the phone starts again, with nothing of it left",
              model.phase == .signedOut && !there(state) && !there(chats) && settings.string(forKey: "username") == nil)
        model = await started(server, buildKey: one)
        check("also at the next start", model.phase == .signedOut && !model.refused)

        check("a name has at least three letters", ["jo", " jo ", "joe"].map(AppModel.canBeName) == [false, false, true]
            && AppModel.say(ClientError.InvalidUsername(reason: "x")).contains("3 to 32"))
        let plain = AppModel.say(ClientError.Internal(reason: "x"))
        check("what the person can mend is said", [
            ClientError.ServerFailure(reason: "x"), .SignInRefused(reason: "x"), .NotChecked(reason: "x"), .RateLimited(reason: "x"),
        ].allSatisfy { AppModel.say($0) != plain })

        clean()
        phone.isProtectedDataAvailable = false
        model = await started(FakeServer())
        phone.isProtectedDataAvailable = true
        check("before the first unlock nobody is asked", model.phase == .failed("Unlock your phone, then try again."))
    }
}
