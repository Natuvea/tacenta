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
    let friends = FakeContacts(noPointer: .init())
    override func contacts() -> ContactChecks { friends }
    var alertsNow: [Tacenta.Alert] = []
    var onAlerts: () async -> Void = {}
    override func alerts() async throws -> [Tacenta.Alert] {
        await onAlerts()
        return alertsNow
    }
    override func acknowledgeAlert(id: String) async throws { alertsNow.removeAll { $0.id == id } }
    /// Every token the server was given, and "off", also with no connection.
    var pushes: [String] = []
    var pushFails: ClientError?
    /// The one that is slow to reach the server, and what reached it last.
    var pushHeld: String?, pushNow: String?
    private let pushLock = NSLock()
    override func setPush(push: PushToken?) async throws {
        let push = push?.token ?? "off"
        pushLock.withLock { pushes.append(push) }
        while pushHeld == push { try await Task.sleep(nanoseconds: 2_000_000) }
        if let pushFails { throw pushFails }
        pushNow = push
    }
    var log: [String] = []
    override func pause() async { log.append("pause") }
    override func resume() async {}
    var onShutdown: () -> Void = {}
    override func shutdown() async {
        onShutdown()
        log.append("shutdown")
    }
    var slowSend = false
    var sendFails: ClientError?
    override func send(to: String, content: Content) async throws -> String {
        if let sendFails { throw sendFails }
        while slowSend { try await Task.sleep(nanoseconds: 2_000_000) }
        sentTo.append(to)
        return "sdk-\(sentTo.count)"
    }
}

final class FakeMessages: Messages, @unchecked Sendable {
    private let lock = NSLock()
    private var waiting: [Incoming] = []
    private var ended: ClientError?
    /// From now on every look says this.
    func end(_ error: ClientError) { lock.withLock { ended = error } }
    private var count = 0
    /// How often the loop asked: that tells the SDK that the last one is stored.
    var asked: Int { lock.withLock { count } }
    func give(_ item: Incoming) { lock.withLock { waiting.append(item) } }
    override func next() async throws -> Incoming? {
        lock.withLock { count += 1 }
        while true {
            if let error = lock.withLock({ ended }) { throw error }
            if let item = lock.withLock({ waiting.isEmpty ? nil : waiting.removeFirst() }) { return item }
            try await Task.sleep(nanoseconds: 2_000_000)
        }
    }
}

final class FakeContacts: ContactChecks, @unchecked Sendable {
    /// Everyone checked, and whether blocked.
    var all: [String: Bool] = [:]
    var fails = false
    /// The next list is read now, and given once it is not `held`.
    var late = false, held = false
    override func list() async throws -> [Checked] {
        let now = all
        if late {
            (late, held) = (false, true)
            while held { try await Task.sleep(nanoseconds: 2_000_000) }
        }
        return now.map { Checked(user: $0.key, by: .scan, met: nil, on: nil, held: false, blocked: $0.value) }
    }
    override func block(username: String) async throws { try set(username, true) }
    override func unblock(username: String) async throws { try set(username, false) }
    /// As the real one: forgotten also when the save fails.
    override func remove(username: String) async throws {
        all[username] = nil
        if fails { throw ClientError.State(reason: "full") }
    }
    private func set(_ user: String, _ on: Bool) throws {
        if fails { throw ClientError.State(reason: "full") }
        all[user] = on
    }
}

final class FakeDevices: Devices, @unchecked Sendable {
    var moved = false
    override func profile() async throws -> Profile {
        Profile(moved: moved, computer: nil, computerState: nil, renewalDue: false, backup: .backedUp, push: false)
    }
    /// What the SDK and the server do when the person deletes the account.
    var delete: (DeleteWith) throws -> Void = { _ in throw ClientError.Internal(reason: "not expected") }
    override func deleteAccount(with: DeleteWith) async throws { try delete(with) }
    let asked = FakeAsked()
    override func appOpened() async throws -> Bool {
        let owed = try asked.open()
        while asked.answerHeld { try await Task.sleep(nanoseconds: 2_000_000) }
        return owed
    }
    override func deletionNoticeShown() async throws {
        while asked.shownHeld { try await Task.sleep(nanoseconds: 2_000_000) }
        try asked.shown()
    }
    override func deletionState() async throws -> DeletionState { try asked.look() }
}

/// What the server keeps of a request to delete an account, made on the web page.
final class FakeAsked: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    /// How often the app said that a person opened it.
    var opened: Int { lock.withLock { count } }
    /// How many of those are lost.
    var lost = 0
    var waiting = false, silent = false
    var seen = 0
    /// "Read" is slow to reach the server; its answer to an opening is slow to
    /// come back.
    var shownHeld = false, answerHeld = false
    /// How often the app said that the person has read the notice, and what
    /// it gets for that, after the server has it or not.
    var saidSeen = 0
    var seenFails: (ClientError, stored: Bool)?
    func shown() throws {
        saidSeen += 1
        if seenFails?.stored != false { seen += 1 }
        if let seenFails { throw seenFails.0 }
    }
    func open() throws -> Bool {
        let now = lock.withLock { count += 1; return count }
        if now <= lost { throw ClientError.Network(reason: "closed") }
        return waiting && seen == 0
    }
    func look() throws -> DeletionState {
        if silent { throw ClientError.Network(reason: "closed") }
        return waiting ? .waiting(due: "2027-01-29") : .none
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
    /// What a sign-in gets instead, after what the SDK does first.
    var refuses: (() -> ClientError)?
    /// The account that is not open.
    let other = FakeAsked()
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
        if let refuses = server.refuses { throw refuses() }
        guard let phoneOf = server.phoneOf else { throw ClientError.SignInRefused(reason: "no") }
        return phoneOf
    }
    override func appOpened(username: String, keep: KeepState) async throws -> Bool {
        server.log.append("opened \(username) \(key)")
        return try server.other.open()
    }
    override func deletionNoticeShown(username: String, keep: KeepState) async throws {
        server.log.append("seen \(username) \(key)")
        try server.other.shown()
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
        // What it said stays said, should it crash.
        setvbuf(stdout, nil, _IOLBF, 0)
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

        // Blocked.
        anna.friends.all = ["t/sam": false]
        try await model.setBlocked("t/sam", true)
        check("a blocked friend shows as blocked", model.isBlocked("t/sam") && model.friends.map(\.blocked) == [true])
        try await model.setBlocked("t/sam", false)
        check("and can be unblocked", !model.isBlocked("t/sam") && model.friends.count == 1)
        anna.friends.late = true
        let look = Task { await model.refresh() }
        while !anna.friends.held { try await Task.sleep(nanoseconds: 2_000_000) }
        try await model.setBlocked("t/sam", true)
        anna.friends.held = false
        await look.value
        check("a look from before a block does not undo it", model.isBlocked("t/sam"))
        try await model.setBlocked("t/sam", false)
        anna.friends.fails = true
        let unkept = await refusal { try await model.setBlocked("t/sam", true) }
        check("one that failed is told", unkept != nil && !model.isBlocked("t/sam"))
        check("a friend has a chat, muted", kept() != nil && model.setMuted("t/sam", true))
        try await model.deleteFriend("t/sam")
        check("a deleted friend is gone, with the chat, though the phone was full",
              model.deletions == 1 && model.friends.isEmpty && model.chats["t/sam"] == nil && kept() == nil && !model.muted.contains("t/sam"))

        // The terms.
        check("the terms are asked first", model.mustAgree)
        model.agree()
        check("and once", !model.mustAgree && !AppModel().mustAgree)

        // The account leaves.
        model.setCopiesMissing(true)
        anna.phone.moved = true
        await model.refresh()
        check("the account left", model.phase == .signedOut && !model.copiesMissing)
        let next = await open(FakeClient("t/anna"))
        check("and the next one is told nothing of it", !next.copiesMissing)
        check("and agrees to the terms anew", next.mustAgree && AppModel().mustAgree)

        try await organisation()
        try await twoAccounts()
        try await deleting()
        try await stoppedWhileDeleting()
        try await gone()
        try await askedOnTheWeb()
        await alertsOff()
        await alertsOffAndOn()
        try await wokenWithAlertsOff()
    }

    /// Alerts turned off with no connection: the server is told at each
    /// connect after, and no token goes to it.
    static func alertsOff() async {
        clean()
        let client = FakeClient("t/anna")
        var model = await open(client)
        model.gotPushToken("a1")
        await until("the server has the token") { client.pushes == ["a1"] }
        client.pushFails = .Network(reason: "x")
        await model.setPush(false)
        check("off with no connection is tried", client.pushes == ["a1", "off"])
        awayAndBack(model)
        await until("and again at the next connect") { client.pushes == ["a1", "off", "off"] }
        check("and nothing is said of it", model.pushProblem == nil)
        client.pushFails = nil
        awayAndBack(model)
        await until("and at the one after") { client.pushes == ["a1", "off", "off", "off"] }
        model.gotPushToken("a2")
        try? await Task.sleep(nanoseconds: 50_000_000)
        check("a token from Apple after off is not sent", client.pushes == ["a1", "off", "off", "off"])

        // Off stays off when the app starts again.
        let again = FakeClient("t/anna")
        model = await open(again)
        await until("told at the first connect too") { again.pushes == ["off"] }
        model.gotPushToken("a3")
        try? await Task.sleep(nanoseconds: 50_000_000)
        await model.setPush(true)
        await until("turned on, the token goes") { again.pushes == ["off", "a3"] }
        clean()
    }

    /// Alerts turned off and on again, or on and off, before the server has
    /// heard the first: what the person chose last holds, there and at Apple.
    static func alertsOffAndOn() async {
        clean()
        let client = FakeClient("t/anna")
        let model = await open(client)
        model.gotPushToken("a1")
        await until("the server has it") { client.pushNow == "a1" }

        client.pushHeld = "off"
        let off = Task { await model.setPush(false) }
        await until("off is slow to arrive") { client.pushes.last == "off" }
        check("Apple is told at once", phone.registrations.last == false)
        await model.setPush(true)
        try? await Task.sleep(nanoseconds: 50_000_000)
        client.pushHeld = nil
        await off.value
        await until("off and on: the server ends with the token") { client.pushNow == "a1" }
        check("and Apple with on", model.pushOn && phone.registrations.last == true)

        let before = client.pushes.count
        client.pushHeld = "a1"
        await model.setPush(true)
        await until("on is slow to arrive") { client.pushes.count == before + 1 }
        let last = Task { await model.setPush(false) }
        try? await Task.sleep(nanoseconds: 50_000_000)
        client.pushHeld = nil
        await last.value
        try? await Task.sleep(nanoseconds: 50_000_000)
        check("on and off: the server ends with off", client.pushNow == "off")
        check("and Apple too", !model.pushOn && phone.registrations.last == false)

        // The server can't wake this phone, and says so after alerts are off.
        client.pushHeld = "a1"
        client.pushFails = .InvalidArgument(reason: "x")
        await model.setPush(true)
        await until("on is slow again") { client.pushes.last == "a1" }
        let quiet = Task { await model.setPush(false) }
        try? await Task.sleep(nanoseconds: 50_000_000)
        client.pushHeld = nil
        await quiet.value
        check("a refusal that comes after off is not shown", model.pushProblem == nil)
        await model.setPush(true)
        await until("with alerts on it is") { model.pushProblem != nil }
        await model.setPush(false)
        check("until they go off", model.pushProblem == nil)
        clean()
    }

    /// A wake that was on its way when alerts went off: a new message stays
    /// quiet, and the warning that somebody asked to delete the account does not.
    static func wokenWithAlertsOff() async throws {
        let (model, client) = try await two(open: first, FakeServer())
        await model.setPush(false)
        phone.applicationState = .background
        model.wentToBackground()
        let shown = alerts.count
        await done(client, .message(from: "t/bob", content: .text(text: "hi"), id: "late"))
        check("with alerts off a message comes with no alert", model.chats["t/bob"]?.last?.id == "late" && alerts.count == shown)
        client.phone.asked.waiting = true
        let wake = Task { await model.wake() }
        await until("the warning is still given") { alerts.count == shown + 1 && alerts.last == say.alert }
        _ = wake
        await model.setPush(true)
        await done(client, .message(from: "t/bob", content: .text(text: "hi"), id: "on"))
        check("with alerts on a message has one", alerts.count == shown + 2 && alerts.last == "bob sent you a message.")
        phone.applicationState = .active
        clean()
    }

    // MARK: - The organisation. The same cases as in Android's OrganisationTest.

    static let one = FakeServer.one, two = FakeServer.two
    static var codeAt: URL { docs.appendingPathComponent("kept/organisation-code") }
    static var keptCode: String? { try? String(contentsOf: codeAt, encoding: .utf8) }

    /// The app, started. Without `opens` it tells the server of no opening,
    /// which would stand in the log.
    static func started(_ server: FakeServer, buildKey: String = "", opens: Bool = false) async -> AppModel {
        let model = AppModel(buildKey: buildKey, connect: server.connect)
        if !opens { model.openingWaits = [] }
        await model.start()
        return model
    }

    static func refusal(_ work: () async throws -> Void) async -> Error? {
        do { try await work(); return nil } catch { return error }
    }

    static func clean() {
        try? FileManager.default.removeItem(at: docs.appendingPathComponent("kept"))
        dropStates(in: docs)
        ChatStore(username: "anna").delete()
        let second = AccountPlace(second: true)
        try? FileManager.default.removeItem(at: second.docs)
        for key in ["username", "signingUp", "moving", "movingKey", "changing", "organisation", "asks", "agreed",
                    "deleting", "told", "alerted", "copiesMissing", "push", "accountKey.anna"] {
            settings.removeObject(forKey: key)
            second.settings.removeObject(forKey: key)
        }
        // Each makes its folder.
        for place in [AccountPlace(second: true), AccountPlace(second: false)] { place.use() }
    }

    /// One account with Tacenta and one in an organisation, under one name.
    static func twoAccounts() async throws {
        clean()
        let second = AccountPlace(second: true)
        func chats(_ place: AccountPlace) -> [String] {
            (ChatStore(username: "anna", docs: place.docs).load(unlocked: true) ?? [:]).keys.sorted()
        }
        settings.set("anna", forKey: "username")
        settings.set(1, forKey: "agreed")
        let server = FakeServer()
        server.phoneOf = FakeClient("tacenta/anna")
        var model = await started(server, buildKey: one)
        model.openChat("tacenta/sam")
        check("they can still join from Me", model.phase == .signedIn && model.switchRow == "Join your organisation" && model.otherAccount == nil)

        await model.switchAccount()
        check("the code is asked for, and the account stays", model.phase == .needsCode && model.otherAccount == "Tacenta" && !model.hasCode
            && settings.string(forKey: "username") == "anna" && chats(AccountPlace(second: false)) == ["tacenta/sam"] && !model.mustAgree)
        check("nothing of it shows there", model.chats.isEmpty && model.client == nil && !model.canLeaveOrganisation)
        await model.switchAccount()
        check("they can go back without joining", model.phase == .signedIn && model.organisation == "tacenta" && Array(model.chats.keys) == ["tacenta/sam"])

        await model.switchAccount()
        try await model.join(one)
        check("Tacenta's own code goes back too", model.phase == .signedIn && model.organisation == "tacenta")

        await model.switchAccount()
        try await model.join(two)
        check("the organisation's code", model.phase == .signedOut && model.inOrganisation && model.otherAccount == "Tacenta" && keptCode == nil)
        model.moved(here: "anna", keyName: "other", FakeClient("acme/anna"))
        model.openChat("acme/kim")
        check("the same name there is another account", model.organisation == "acme" && model.switchRow == "Switch to Tacenta"
            && Array(model.chats.keys) == ["acme/kim"] && chats(second) == ["acme/kim"])

        server.log = []
        await model.switchAccount()
        check("back to Tacenta, as it was", model.organisation == "tacenta" && server.log == ["connect \(one)", "signIn \(one)"]
            && Array(model.chats.keys) == ["tacenta/sam"] && model.switchRow == "Switch to acme" && chats(second) == ["acme/kim"])

        let acme = FakeClient("acme/anna")
        server.phoneOf = acme
        await model.switchAccount()
        server.log = []
        model = await started(server, buildKey: one)
        check("a restart opens the one used last", model.organisation == "acme" && server.log == ["connect \(two)", "signIn \(two)"])

        acme.phone.moved = true
        await model.refresh()
        check("one that leaves takes nothing of the other", model.phase == .signedOut && model.otherAccount == "Tacenta"
            && chats(second) == [] && chats(AccountPlace(second: false)) == ["tacenta/sam"])
        server.phoneOf = FakeClient("tacenta/anna")
        await model.switchAccount()
        check("which still opens", model.phase == .signedIn && model.organisation == "tacenta")

        // The SDK keeps a notice only while it is open, and what was typed must go.
        clean()
        settings.set("anna", forKey: "username")
        let anna = FakeClient("tacenta/anna")
        server.phoneOf = anna
        model = await started(server, buildKey: one)
        await until("the first look is over") { model.phase == .signedIn }
        try? await Task.sleep(nanoseconds: 50_000_000)
        anna.slowSend = true
        model.send("one", to: "tacenta/sam")
        model.send("two", to: "tacenta/sam")
        anna.alertsNow = [Tacenta.Alert(id: "1", kind: "computerAdded", user: "tacenta/sam")]
        let switching = Task { [model] in await model.switchAccount() }
        try? await Task.sleep(nanoseconds: 50_000_000)
        anna.slowSend = false
        await switching.value
        check("switching loses no message", anna.sentTo == ["tacenta/sam", "tacenta/sam"])
        check("and no notice", ChatStore(username: "anna", docs: docs).load(unlocked: true)?["tacenta/sam"]?.lines.count == 3
            && anna.log.suffix(2) == ["pause", "shutdown"])

        // An earlier move is taken up in the place it was begun in, or not at all.
        try await model.join(two)
        second.settings.set("bob", forKey: "moving")
        second.settings.set("key", forKey: "movingKey")
        model.useAnotherCode()
        server.phoneOf = FakeClient("acme/bob")
        server.slow = true
        server.log = []
        let joining = Task { [model] in try await model.join(two) }
        await until("the move is asked about") { server.log == ["signIn \(two)"] }
        model.keepCode()
        let tried = Task { [model] in await model.switchAccount() }
        try? await Task.sleep(nanoseconds: 50_000_000)
        check("no switching meanwhile", model.phase == .signedOut)
        server.slow = false
        await tried.value
        try await joining.value
        check("each account in its own place", settings.string(forKey: "username") == "anna"
            && second.settings.string(forKey: "username") == "bob" && model.organisation == "acme")

        // Joined in a build that carried no code: now Tacenta is the other one.
        clean()
        try CodeFile(docs: docs).save(two)
        settings.set("anna", forKey: "username")
        server.phoneOf = FakeClient("acme/anna")
        model = await started(server, buildKey: one)
        check("an account in an organisation can get one with Tacenta", model.switchRow == "Switch to Tacenta")
        server.log = []
        await model.switchAccount()
        check("with Tacenta's code", model.phase == .signedOut && !model.inOrganisation && model.otherAccount == "acme"
            && server.log == ["connect \(one)"] && keptCode == two)
        await model.switchAccount()
        check("and back", model.phase == .signedIn && model.organisation == "acme")
        // An account with Tacenta is there now, and the organisation's leaves.
        second.settings.set("anna", forKey: "username")
        let leaves = FakeClient("acme/anna")
        server.phoneOf = leaves
        model = await started(server, buildKey: one)
        leaves.phone.moved = true
        await model.refresh()
        model.useAnotherCode()
        server.phoneOf = FakeClient("tacenta/anna")
        try await model.join(one)
        check("Tacenta's code makes no second account with Tacenta", model.phase == .signedIn && model.organisation == "tacenta"
            && AccountPlace.current().second && keptCode == two)

        clean()
        settings.set("anna", forKey: "username")
        model = await started(server)
        check("a build with no code of its own has one account", model.switchRow == nil)
        clean()
    }

    // MARK: - Deleting the account. The same cases as in Android's.

    static let first = AccountPlace(second: false), second = AccountPlace(second: true)
    static let say = Policy.shared.delete
    static let network = ClientError.Network(reason: "x"), deleted = ClientError.AccountDeleted(reason: "x")

    /// Everything the app keeps for an account called anna in `place`, as it
    /// is in use: the state is not one the SDK would open.
    static func fill(_ place: AccountPlace, code: String?) throws {
        let store = ChatStore(username: "anna", docs: place.docs)
        let photo = store.savePhoto(Data("photo".utf8))
        var chat = Chat(user: "t/sam")
        chat.background = photo
        chat.add(ChatLine(id: "1", kind: .theirs, text: "hi", at: Date(timeIntervalSince1970: 0)), open: false)
        guard photo != nil, store.save(["t/sam": chat]), store.save(muted: ["t/sam"]),
              store.saveInbox([InboxItem(user: "t/sam", line: chat.lines[0], unread: true)], wake: "w")
        else { return check("a filled place", false) }
        try Data("state".utf8).write(to: stateFile("anna", in: place.docs))
        if let code { try CodeFile(docs: place.docs).save(code) }
        for (key, value) in ["username": "anna", "organisation": place.second ? "acme" : "tacenta", "accountKey.anna": "anna-1",
                             "agreed": 1, "copiesMissing": true, "asks": place.second, "alerted": "2026-12-01"] as [String: Any] {
            place.settings.set(value, forKey: key)
        }
    }

    /// The SDK has wiped what it kept in `place`: its real mark.
    static func wipe(_ place: AccountPlace) { try! Data([0xff, 0x42]).write(to: stateFile("anna", in: place.docs)) }

    /// Every file and setting of `place`, but for what belongs to the whole app.
    static func all(_ place: AccountPlace) -> [String: String] {
        var all: [String: String] = [:]
        for case let file as String in FileManager.default.enumerator(atPath: place.docs.path)! {
            if !place.second && file.hasPrefix("second") { continue }
            guard let data = FileManager.default.contents(atPath: place.docs.appendingPathComponent(file).path) else { continue }
            all[file] = data.base64EncodedString()
        }
        let domain = place.second ? "com.natuvea.tacenta.chat.second" : "model-test"
        for (key, value) in settings.persistentDomain(forName: domain) ?? [:] where !["second", "push", "told"].contains(key) {
            all["setting \(key)"] = "\(value)"
        }
        return all
    }

    /// Anna's two accounts, the one in `place` open and settled, which the
    /// SDK and the server delete when asked.
    static func two(open place: AccountPlace, _ server: FakeServer) async throws -> (AppModel, FakeClient) {
        clean()
        try fill(first, code: nil)
        try fill(second, code: two)
        place.use()
        let client = FakeClient(place.second ? "acme/anna" : "tacenta/anna")
        server.phoneOf = client
        let model = await started(server, buildKey: one, opens: true)
        await until("open") { model.phase == .signedIn && client.items.asked == 1 && client.phone.asked.opened == 1 && server.other.opened == 1 }
        client.phone.delete = { _ in wipe(place) }
        return (model, client)
    }

    static func deleting() async throws {
        let key = DeleteWith.accountKey(key: FakeKey(ended: false))
        settings.set(true, forKey: "push")

        for place in [first, second] {
            let other = place.other, which = place.second ? "the organisation's" : "Tacenta's"
            let server = FakeServer()
            let (model, client) = try await two(open: place, server)
            settings.set(true, forKey: "push")
            let before = all(other), alertsGone = UNUserNotificationCenter.current().removedAll
            check("\(which) is full before", all(place).count > 10 && before.count > 10)
            var noted: String?, shutdownFirst = false
            client.phone.delete = { with in
                guard case .accountKey = with else { return check("the key", false) }
                noted = place.settings.string(forKey: "deleting")
                check("it can't be left while it runs", DispatchQueue.main.sync { model.deleting && !model.canSwitch })
                wipe(place)
            }
            client.onShutdown = { shutdownFirst = all(place).keys.contains("kept/state-anna") }
            let survivor = FakeClient(other.second ? "acme/anna" : "tacenta/anna")
            server.phoneOf = survivor
            try await model.deleteAccount(with: key)
            check("\(which) account is deleted: the note was there before the server was asked", noted == "anna")
            check("nothing of it is left on this phone", all(place) == [:])
            check("the state went only after the client had stopped", shutdownFirst && client.log.last == "shutdown")
            check("its alerts went", UNUserNotificationCenter.current().removedAll > alertsGone)
            check("the other one opens", model.phase == .signedIn && model.organisation == (other.second ? "acme" : "tacenta")
                && settings.bool(forKey: "second") == other.second && model.otherAccount == nil && !model.deleting)
            check("it is said, once", model.told == say.done)
            await until("the other one is open") { survivor.items.asked == 1 }
            // The open account's own inbox is merged as it opens; nothing else may change.
            check("the other one's files and settings are as they were", unmerged(all(other)) == unmerged(before)
                && model.chats["t/sam"]?.lines.map(\.text) == ["hi"] && model.muted == ["t/sam"])
            check("what belongs to the whole app stays", settings.object(forKey: "push") as? Bool == true)
            model.toldSeen()
            let next = await started(server, buildKey: one)
            check("and not again", next.told == nil && next.phase == .signedIn)
            check("there is a way to another account again", next.switchRow == (other.second ? "Switch to Tacenta" : "Join your organisation"))
        }

        // The only account, in a build with a key and in one without.
        for home in [one, ""] {
            clean()
            try fill(first, code: home.isEmpty ? two : nil)
            let server = FakeServer()
            let client = FakeClient("tacenta/anna")
            server.phoneOf = client
            let model = await started(server, buildKey: home)
            client.phone.delete = { _ in wipe(first) }
            try await model.deleteAccount(with: .current(password: "p"))
            check("the only account: the first screen, with the terms", model.phase == (home.isEmpty ? .needsCode : .signedOut)
                && model.mustAgree && all(first) == [:] && model.told == say.done && !settings.bool(forKey: "second"))
        }

        // Refused, or cancelled.
        let refusals: [(ClientError, says: String)] = [
            (.SignInRefused(reason: "x"), Policy.shared.say(say.refused)),
            (.InvalidArgument(reason: "x"), Policy.shared.say(say.refused)),
            (.RateLimited(reason: "x"), say.tooMany),
            (.StoreUnavailable(reason: "x"), "Try again when you're ready."),
            (.DeviceLockChanged(reason: "x"), AppModel.lockChanged),
            (.DeviceNotSecureEnough(reason: "x"), AppModel.say(ClientError.DeviceNotSecureEnough(reason: "x"))),
            (.NeedsPhone(reason: "x"), "Something went wrong."),
        ]
        let (model, client) = try await two(open: first, FakeServer())
        for (error, says) in refusals {
            let before = all(first)
            client.phone.delete = { _ in throw error }
            let got = await refusal { try await model.deleteAccount(with: key) }
            check("\(error): it says so", got.map(AppModel.sayNotDeleted) == says && !model.deleting && model.phase == .signedIn
                && model.client === client && model.told == nil)
            check("and the note goes, and nothing else changes", all(first) == before)
        }
        check("the refusal names whom to write to", Policy.shared.say(say.refused).contains(Policy.shared.reportTo))

        // The other account, as the screen names it.
        check("the other account is named", model.otherStays == "Your acme account stays.")
        second.settings.removeObject(forKey: "organisation")
        check("or not, if its name is not known", model.otherStays == say.otherUnknown && model.otherAccount == "your organisation")
        settings.set("anna", forKey: "username")
        second.use()
        let organised = await started(FakeServer(), buildKey: one)
        check("Tacenta by its own", organised.otherStays == "Your Tacenta account stays.")
        settings.removeObject(forKey: "username")
        check("and there may be none", organised.otherStays == nil)

        try await unanswered(key)

        // A friend's account is gone.
        let (friendly, mine) = try await two(open: first, FakeServer())
        mine.friends.all = ["t/sam": false]
        await friendly.refresh()
        mine.sendFails = .NotFound(reason: "x")
        friendly.send("are you there", to: "t/sam")
        await until("a friend who deleted their account: it says so") {
            friendly.chats["t/sam"]?.last?.why == "We can't reach sam's account. It may have been deleted."
        }
        check("the friend and the chat stay", friendly.friends.count == 1 && friendly.chats["t/sam"]?.lines.count == 2)
        clean()
    }

    /// The deletion was sent, and no answer came: the app signs in again at once.
    static func unanswered(_ key: DeleteWith) async throws {
        for place in [first, second] {
            let other = place.other, mine = place.second ? "acme/anna" : "tacenta/anna"
            for lost in [network, .ServerFailure(reason: "x"), .State(reason: "x")] {
                // The account is there.
                var server = FakeServer()
                var (model, client) = try await two(open: place, server)
                var before = all(place), others = all(other)
                client.phone.delete = { _ in throw lost }
                client.alertsNow = [Tacenta.Alert(id: "1", kind: "newPhone", user: "t/sam")]
                // Another call has no answer: as in the SDK, they wait for it, and only a pause ends it.
                client.onAlerts = { [client] in await until("a call that hangs does not hold it up") { client.log.contains("pause") } }
                server.phoneOf = FakeClient(mine)
                var got = await refusal { try await model.deleteAccount(with: key) }
                check("\(lost): it signs in again, and says that nothing was deleted", got == nil && model.phase == .signedIn
                    && model.client === server.phoneOf && model.told == say.notDone && !model.deleting)
                check("the first client is let go of", client.log == ["pause", "shutdown"])
                check("the note goes, and all else stays", unmerged(all(place)) == unmerged(before) && all(place)["setting deleting"] == nil
                    && all(other) == others)
                check("with the notice that only the client had", model.chats["t/sam"]?.lines.map(\.kind) == [.theirs, .notice])

                // It is deleted.
                server = FakeServer()
                (model, client) = try await two(open: place, server)
                others = all(other)
                client.phone.delete = { _ in throw lost }
                server.phoneOf = FakeClient(other.second ? "acme/anna" : "tacenta/anna")
                server.refuses = { [server] in
                    wipe(place)
                    server.refuses = nil
                    return deleted
                }
                got = await refusal { try await model.deleteAccount(with: key) }
                check("or that it is deleted, and the other one opens", got == nil && model.told == say.done && all(place) == [:]
                    && model.phase == .signedIn && settings.bool(forKey: "second") == other.second && unmerged(all(other)) == unmerged(others))
            }

            // The sign-in gets no answer either.
            for lost in [network, .ServerFailure(reason: "x"), .State(reason: "x")] {
                let server = FakeServer()
                let (model, client) = try await two(open: place, server)
                let before = all(place)
                client.phone.delete = { _ in throw network }
                server.refuses = { lost }
                let got = await refusal { try await model.deleteAccount(with: key) }
                check("\(lost) again: it doesn't know, and all stays", got == nil && model.phase == .failed(say.unsure) && model.told == nil
                    && unmerged(all(place)) == unmerged(before) && all(place)["setting deleting"] == "anna")
                phone.applicationState = .background
                model.wentToBackground()
                server.refuses = nil
                server.phoneOf = FakeClient(mine)
                phone.applicationState = .active
                model.cameToForeground()
                await until("next on screen, it knows") { model.phase == .signedIn && model.told == say.notDone }
                check("and the note goes then", place.settings.string(forKey: "deleting") == nil)
            }

            // The sign-in is refused: for a while, maybe.
            let server = FakeServer()
            let (model, client) = try await two(open: place, server)
            client.phone.delete = { _ in throw network }
            server.refuses = { .SignInRefused(reason: "x") }
            _ = await refusal { try await model.deleteAccount(with: key) }
            check("refused: the note stays", model.refused && place.settings.string(forKey: "deleting") == "anna" && model.told == nil)

            // The open client hears the end of it first, at two moments.
            for late in [false, true] {
                let quick = FakeServer()
                let (heard, open) = try await two(open: place, quick)
                quick.phoneOf = FakeClient(other.second ? "acme/anna" : "tacenta/anna")
                func hears() async {
                    wipe(place)
                    open.items.end(deleted)
                    await until("the open client hears it") { heard.phase == .signedIn && heard.client !== open }
                    other.settings.set("anna", forKey: "deleting")
                }
                if late { open.onAlerts = { await hears() } }
                open.phone.delete = { _ in
                    if late { throw network }
                    let done = DispatchSemaphore(value: 0)
                    Task { @MainActor in
                        await hears()
                        done.signal()
                    }
                    done.wait()
                    throw ClientError.SignInRefused(reason: "x")
                }
                let got = await refusal { try await heard.deleteAccount(with: key) }
                check("told by the open client: cleared and said, once", got == nil && heard.told == say.done && all(place) == [:]
                    && heard.phase == .signedIn && open.log == (late ? ["pause", "shutdown"] : ["shutdown"]) && quick.log.filter { $0.hasPrefix("signIn") }.count == 2)
                check("and the other account's note is its own", other.settings.string(forKey: "deleting") == "anna")
            }
        }
    }

    /// Without what an opening account does: its inbox joins its chats.
    static func unmerged(_ all: [String: String]) -> [String: String] {
        all.filter { !$0.key.hasPrefix("inbox-") && !$0.key.hasPrefix("chats-") && $0.key != "setting deleting" }
    }

    /// The app stops at each step, and starts again.
    static func stoppedWhileDeleting() async throws {
        for place in [first, second] {
            let other = place.other
            // How far the clearing had come, each step with those before it.
            let steps: [(String, () throws -> Void)] = [
                ("the SDK wiped itself", { wipe(place) }),
                ("the chats went", { ChatStore(username: "anna", docs: place.docs).delete() }),
                ("the settings went", {
                    for key in all(place).keys where key.hasPrefix("setting ") && key != "setting deleting" {
                        place.settings.removeObject(forKey: String(key.dropFirst(8)))
                    }
                }),
                ("the state went", { dropStates(in: place.docs) }),
                ("the code went", { try CodeFile(docs: place.docs).remove() }),
                ("the other one was chosen", { other.use() }),
            ]
            for last in steps.indices {
                clean()
                try fill(first, code: nil)
                try fill(second, code: two)
                place.use()
                place.settings.set("anna", forKey: "deleting")
                for step in steps[...last] { try step.1() }
                let before = all(other)
                let server = FakeServer()
                server.phoneOf = FakeClient(other.second ? "acme/anna" : "tacenta/anna")
                let model = await started(server, buildKey: one)
                check("stopped after \(steps[last].0): it is finished and said", all(place) == [:] && model.told == say.done)
                check("and the other one opens, as it was", model.phase == .signedIn
                    && model.organisation == (other.second ? "acme" : "tacenta") && unmerged(all(other)) == unmerged(before)
                    && !server.log.contains("signIn \(place.second ? two : one)"))
            }

            // Only one sign of the end, each on its own.
            for (sign, act) in [("no settings", steps[2].1), ("no state", steps[3].1)] {
                clean()
                try fill(first, code: nil)
                try fill(second, code: two)
                place.use()
                place.settings.set("anna", forKey: "deleting")
                try act()
                let server = FakeServer()
                server.phoneOf = FakeClient(other.second ? "acme/anna" : "tacenta/anna")
                let model = await started(server, buildKey: one)
                check("stopped, with \(sign): it is finished and said", all(place) == [:] && model.told == say.done)
            }

            // Stopped before the end was known.
            func begun() throws -> FakeServer {
                clean()
                try fill(first, code: nil)
                try fill(second, code: two)
                place.use()
                place.settings.set("anna", forKey: "deleting")
                return FakeServer()
            }
            var server = try begun()
            server.phoneOf = FakeClient(place.second ? "acme/anna" : "tacenta/anna")
            var kept = all(place)
            var model = await started(server, buildKey: one)
            check("the account is there: it says so, and the note goes", model.told == say.notDone && model.phase == .signedIn
                && place.settings.string(forKey: "deleting") == nil && unmerged(all(place)) == unmerged(kept))
            let later = await started(server, buildKey: one)
            check("it is said until it is seen: a push may have started the app", later.told == say.notDone)
            later.toldSeen()

            server = try begun()
            let survivor = FakeClient(other.second ? "acme/anna" : "tacenta/anna")
            server.phoneOf = survivor
            server.refuses = { [server] in
                // As the SDK does: it had asked, and wipes itself first.
                wipe(place)
                server.refuses = nil
                return deleted
            }
            let before = all(other)
            model = await started(server, buildKey: one)
            check("it is deleted: cleared, said, and the other one opens", model.told == say.done && all(place) == [:]
                && model.phase == .signedIn && unmerged(all(other)) == unmerged(before))

            for offline in [true, false] {
                server = try begun()
                kept = all(place)
                server.offline = offline
                if !offline { server.refuses = { network } }
                model = await started(server, buildKey: one)
                check("no answer: it says so, and all stays", model.phase == .failed(say.unsure) && model.told == nil && all(place) == kept)
                server.offline = false
                server.refuses = nil
                server.phoneOf = FakeClient("t/anna")
                await model.start()
                check("the next try knows", model.phase == .signedIn && model.told == say.notDone)
            }

            server = try begun()
            kept = all(place)
            server.refuses = { .SignInRefused(reason: "x") }
            model = await started(server, buildKey: one)
            check("refused: nothing goes, nor the note", model.refused && all(place) == kept && model.told == nil)
            model.startAgain()
            check("until the person starts again", place.settings.string(forKey: "deleting") == nil && place.settings.string(forKey: "username") == nil)
        }
        clean()
    }

    /// The server says so, and nobody asked on this phone.
    static func gone() async throws {
        for place in [first, second] {
            let other = place.other
            var server = FakeServer()
            var (model, client) = try await two(open: place, server)
            let kept = unmerged(all(place)), before = all(other)
            let asked = client.items.asked
            client.items.end(deleted)
            await until("while the app runs: it says so", within: 8) { model.phase == .gone }
            try await Task.sleep(nanoseconds: 100_000_000)
            check("nothing goes, and the loop stops", unmerged(all(place)) == kept && all(place).keys.contains("chats-anna.json")
                && client.items.asked == asked && client.log.last == "shutdown" && model.told == nil && model.canSwitch)

            server.refuses = { deleted }
            model = await started(server, buildKey: one)
            check("at a start too", model.phase == .gone && unmerged(all(place)) == kept && model.otherAccount == (other.second ? "acme" : "Tacenta"))
            server.refuses = nil
            server.phoneOf = FakeClient(other.second ? "acme/anna" : "tacenta/anna")
            await model.switchAccount()
            check("the way to the other one is open", model.phase == .signedIn && unmerged(all(place)) == kept)
            server.refuses = { deleted }
            await model.switchAccount()
            check("and it is said again there", model.phase == .gone)
            server.refuses = nil
            await model.clearDeleted()
            check("the person clears it: all goes, and the other one opens", all(place) == [:] && model.phase == .signedIn
                && unmerged(all(other)) == unmerged(before) && settings.bool(forKey: "second") == other.second && model.told == nil)

            // Stopped as it was being cleared: the state is still one the SDK opens.
            server = FakeServer()
            clean()
            try fill(place, code: place.second ? two : nil)
            place.use()
            place.settings.set("anna", forKey: "deleting")
            ChatStore(username: "anna", docs: place.docs).delete()
            server.refuses = { deleted }
            model = await started(server, buildKey: one)
            check("stopped while clearing: it can go on", model.phase == .gone)
            await model.clearDeleted()
            check("with no other account, to the first screen", model.phase == .signedOut && all(place) == [:])

            // Writing to a friend finds out too.
            (model, client) = try await two(open: place, FakeServer())
            client.sendFails = deleted
            model.send("hi", to: "t/sam")
            await until("a message that can't go finds out") { model.phase == .gone }
        }
        clean()
    }

    /// Somebody who knows the password asked, on the web page.
    static func askedOnTheWeb() async throws {
        for place in [first, second] {
            let server = FakeServer()
            let (model, client) = try await two(open: place, server)
            let here = client.phone.asked, there = server.other
            func counts() -> [Int] { [here.opened, there.opened] }
            let otherKey = place.second ? one : two
            check("opened, the server is told for both accounts", counts() == [1, 1] && server.log.last == "opened anna \(otherKey)" && model.asked.isEmpty)
            // Only a glance at something else.
            model.cameToForeground()
            try await Task.sleep(nanoseconds: 50_000_000)
            check("a glance away is no new opening", counts() == [1, 1])

            // A push wake, with the app in the background.
            phone.applicationState = .background
            model.wentToBackground()
            (here.waiting, there.waiting) = (true, true)
            let shown = alerts.count
            let wake = Task { await model.wake() }
            await until("woken, it alerts, though the chat is muted") { alerts.count == shown + 1 && alerts.last == say.alert }
            _ = wake
            let again = Task { await model.wake() }
            try await Task.sleep(nanoseconds: 100_000_000)
            check("once a day", alerts.count == shown + 1)
            check("and stops nothing", counts() == [1, 1])
            place.settings.set("2026-12-01", forKey: "alerted")
            let third = Task { await model.wake() }
            await until("again the next day") { alerts.count == shown + 2 }
            place.settings.set("2026-12-01", forKey: "alerted")
            here.silent = true
            let fourth = Task { await model.wake() }
            try await Task.sleep(nanoseconds: 100_000_000)
            here.silent = false
            here.waiting = false
            let fifth = Task { await model.wake() }
            try await Task.sleep(nanoseconds: 100_000_000)
            check("no answer is no request, nor is none", alerts.count == shown + 2 && place.settings.string(forKey: "alerted") == "2026-12-01")
            here.waiting = true
            _ = (again, third, fourth, fifth)

            // Opened.
            phone.applicationState = .active
            model.cameToForeground()
            await until("back on screen, both are told again") { counts() == [2, 2] }
            await until("and both notices are owed") { model.asked.count == 2 }
            check("the alert goes", UNUserNotificationCenter.current().removed.contains("asked-to-delete"))
            check("not said to be seen before it is", here.seen == 0 && there.seen == 0)
            check("the open one needs no name, the other has the row's", model.otherName(place.second) == nil
                && model.switchRow == "Switch to \(model.otherName(place.other.second) ?? "")")
            await model.askedSeen(place.second, change: false)
            await until("seen, the server is told") { here.seen == 1 && there.seen == 0 }
            check("and it is not shown again", model.asked == [place.other.second] && !model.changePassword)
            await model.askedSeen(place.second, change: true)
            check("a second tap does nothing", !model.changePassword && here.seen == 1)
            let otherClient = FakeClient(place.second ? "tacenta/anna" : "acme/anna")
            server.phoneOf = otherClient
            await model.askedSeen(place.other.second, change: true)
            check("to change the other one's password it is opened first", model.changePassword && model.phase == .signedIn
                && model.organisation == (place.second ? "tacenta" : "acme"))
            await until("and seen there") { there.seen == 1 && server.log.contains("seen anna \(otherKey)") }
            await until("a switch is an opening for both") { otherClient.phone.asked.opened == 1 && there.opened == 3 }
            model.changePassword = false
        }

        // An older server never answers.
        clean()
        try fill(first, code: nil)
        try fill(second, code: two)
        let server = FakeServer(), client = FakeClient("tacenta/anna")
        server.phoneOf = client
        (client.phone.asked.lost, server.other.lost) = (2, 99)
        let model = AppModel(buildKey: one, connect: server.connect)
        model.openingWaits = [0, 0.02, 0.05]
        await model.start()
        await until("a lost answer is asked for again, and no more") { client.phone.asked.opened == 3 && server.other.opened == 3 }
        try await Task.sleep(nanoseconds: 200_000_000)
        check("an older server costs a few tries and nothing that shows", client.phone.asked.opened == 3 && server.other.opened == 3
            && server.log.filter { $0 == "connect \(two)" }.count == 1 && model.phase == .signedIn && model.asked.isEmpty)
        let fresh = AppModel().openingWaits
        check("with growing waits", fresh.count == 3 && fresh == fresh.sorted() && fresh[0] == 0 && fresh[2] > fresh[1])

        // Off screen, it stops trying.
        (client.phone.asked.lost, model.openingWaits) = (99, [0, 0.1, 0.1])
        phone.applicationState = .background
        model.wentToBackground()
        phone.applicationState = .active
        model.cameToForeground()
        await until("opened again") { client.phone.asked.opened == 4 }
        phone.applicationState = .background
        model.wentToBackground()
        try await Task.sleep(nanoseconds: 300_000_000)
        check("and tries no more off screen", client.phone.asked.opened == 4)

        // Started by a push.
        let woken = FakeClient("tacenta/anna"), quiet = FakeServer()
        quiet.phoneOf = woken
        let pushed = await started(quiet, buildKey: one, opens: true)
        try await Task.sleep(nanoseconds: 100_000_000)
        check("a push that starts the app is no opening", pushed.phase == .signedIn && woken.phone.asked.opened == 0 && quiet.other.opened == 0)
        phone.applicationState = .active
        pushed.cameToForeground()
        await until("then a person opens it") { woken.phone.asked.opened == 1 && quiet.other.opened == 1 }

        try await openedInAnyState()
        try await readOnce()
        try await readWhileOpenedAgain()
        try await readBeforeTheAnswer()
        try await goneWithItsNotice()
        clean()
    }

    /// Whatever becomes of the account in use, a request for the other one is
    /// stopped: once for each opening by a person, and never by a push.
    static func openedInAnyState() async throws {
        let states: [(String, AccountPlace, refuses: ClientError?, account: Bool, is: (AppModel.Phase) -> Bool)] = [
            ("signed in", first, nil, true, { $0 == .signedIn }),
            ("gone", first, deleted, true, { $0 == .gone }),
            ("refused", first, .SignInRefused(reason: "x"), true, { $0 == .failed(AppModel.notOpened) }),
            ("without an answer", first, network, true, { if case .failed = $0 { return true } else { return false } }),
            ("signed out", first, nil, false, { $0 == .signedOut }),
            ("without a code", second, nil, false, { $0 == .needsCode }),
        ]
        for (name, place, refuses, account, isThere) in states {
            func app() throws -> (FakeServer, FakeClient, AppModel) {
                clean()
                try fill(first, code: nil)
                try fill(second, code: two)
                if !account {
                    place.settings.removeObject(forKey: "username")
                    try CodeFile(docs: place.docs).remove()
                }
                place.use()
                let server = FakeServer(), client = FakeClient("tacenta/anna")
                server.phoneOf = client
                if let refuses { server.refuses = { refuses } }
                return (server, client, AppModel(buildKey: one, connect: server.connect))
            }
            let mine = name == "signed in" ? 1 : 0
            var (server, client, model) = try app()
            let start = Task { [model] in await model.start() }
            // The screen comes up at any moment of the start.
            while model.phase == .starting {
                model.cameToForeground()
                await Task.yield()
            }
            await start.value
            await until("\(name): the other one is told for") { server.other.opened == 1 && client.phone.asked.opened == mine }
            try await Task.sleep(nanoseconds: 50_000_000)
            check("and once", isThere(model.phase) && server.other.opened == 1 && client.phone.asked.opened == mine)

            phone.applicationState = .background
            (server, client, model) = try app()
            await model.start()
            try await Task.sleep(nanoseconds: 50_000_000)
            model.wentToBackground()
            check("\(name), after a push: nobody opened it", isThere(model.phase) && server.other.opened == 0 && client.phone.asked.opened == 0)
            phone.applicationState = .active
            model.cameToForeground()
            await until("until a person does") { server.other.opened == 1 && client.phone.asked.opened == mine }
            try await Task.sleep(nanoseconds: 50_000_000)
            check("and once then", server.other.opened == 1 && client.phone.asked.opened == mine)
        }
    }

    /// As Android's aNoticeThatWasReadIsNotShownAgain.
    static func readOnce() async throws {
        for place in [first, second] {
            let server = FakeServer()
            let (model, client) = try await two(open: place, server)
            let both = [(place.second, client.phone.asked), (place.other.second, server.other)]
            func openAgain() { awayAndBack(model) }
            for (_, asked) in both { (asked.waiting, asked.seenFails) = (true, (network, stored: false)) }
            openAgain()
            await until("both notices are owed") { model.asked.count == 2 }
            for (which, _) in both { await model.askedSeen(which, change: false) }
            await until("read, and the server doesn't hear") { both.allSatisfy { $0.1.saidSeen == 1 && $0.1.seen == 0 } }
            for (_, asked) in both { asked.seenFails = (network, stored: true) }
            openAgain()
            await until("it is told again") { both.allSatisfy { $0.1.saidSeen == 2 && $0.1.seen == 1 } }
            try await Task.sleep(nanoseconds: 50_000_000)
            check("and the person is not", model.asked.isEmpty)
            // It had heard, though its answer was lost.
            let before = both.map { $0.1.opened }
            openAgain()
            await until("opened again") { zip(both, before).allSatisfy { $0.1.opened == $1 + 1 } }
            try await Task.sleep(nanoseconds: 50_000_000)
            for (_, asked) in both { (asked.seen, asked.seenFails) = (0, nil) }
            openAgain()
            await until("a new request is told") { model.asked.count == 2 }
            for (which, _) in both { await model.askedSeen(which, change: false) }
            await until("and seen") { both.allSatisfy { $0.1.seen == 1 } }
            try await Task.sleep(nanoseconds: 50_000_000)
            for (_, asked) in both { asked.seen = 0 }
            openAgain()
            await until("and the one after it") { model.asked.count == 2 }

            // The account moves to a new phone.
            client.phone.moved = true
            await model.refresh()
            check("nothing is said of an account that left", model.phase != .signedIn && model.asked == [place.other.second])
        }
    }

    static func awayAndBack(_ model: AppModel) {
        phone.applicationState = .background
        model.wentToBackground()
        phone.applicationState = .active
        model.cameToForeground()
    }

    /// The server answers an opening from before it heard "read", and that
    /// answer comes back after.
    static func readWhileOpenedAgain() async throws {
        let (model, client) = try await two(open: first, FakeServer())
        let here = client.phone.asked
        here.waiting = true
        awayAndBack(model)
        await until("a notice is owed") { model.asked == [false] }
        (here.shownHeld, here.answerHeld) = (true, true)
        await model.askedSeen(false, change: false)
        let before = here.opened
        awayAndBack(model)
        try await Task.sleep(nanoseconds: 50_000_000)
        here.shownHeld = false
        await until("the server hears, and is told of the opening") { here.seen == 1 && here.opened == before + 1 }
        try await Task.sleep(nanoseconds: 50_000_000)
        here.answerHeld = false
        try await Task.sleep(nanoseconds: 50_000_000)
        check("a notice read as the app is opened again does not come back", model.asked.isEmpty)
    }

    /// The server is asked before the person reads the notice, and its answer
    /// comes back after it has heard that they did.
    static func readBeforeTheAnswer() async throws {
        let (model, client) = try await two(open: first, FakeServer())
        let here = client.phone.asked
        here.waiting = true
        awayAndBack(model)
        await until("a notice is owed") { model.asked == [false] }
        here.answerHeld = true
        let before = here.opened
        awayAndBack(model)
        await until("asked again") { here.opened == before + 1 }
        await model.askedSeen(false, change: false)
        await until("the server hears") { here.seen == 1 }
        try await Task.sleep(nanoseconds: 50_000_000)
        here.answerHeld = false
        try await Task.sleep(nanoseconds: 50_000_000)
        check("an answer from before it was read does not bring it back", model.asked.isEmpty)
        here.seen = 0
        awayAndBack(model)
        await until("a new request is owed at the next opening") { model.asked == [false] }
    }

    /// A deleted account takes its notice with it, not yet read or read and
    /// not heard: the next one in its place is shown its own.
    static func goneWithItsNotice() async throws {
        for place in [first, second] {
            for read in [false, true] {
                let server = FakeServer()
                let (model, client) = try await two(open: place, server)
                let here = client.phone.asked
                (here.waiting, here.seenFails) = (true, (network, stored: false))
                awayAndBack(model)
                await until("a notice is owed") { model.asked == [place.second] }
                if read {
                    await model.askedSeen(place.second, change: false)
                    await until("read, and the server doesn't hear") { here.saidSeen == 1 }
                }
                server.phoneOf = FakeClient(place.second ? "tacenta/anna" : "acme/anna")
                try await model.deleteAccount(with: .accountKey(key: FakeKey(ended: false)))
                check("no notice is left of a deleted account", model.asked.isEmpty)
                try fill(place, code: place.second ? two : nil)
                let next = FakeClient(place.second ? "acme/anna" : "tacenta/anna")
                next.phone.asked.waiting = true
                server.phoneOf = next
                await model.switchAccount()
                await until("the next account there is shown its first notice") { model.asked == [place.second] }
            }
        }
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
        var server = FakeServer()
        var model = await started(server, buildKey: one)
        check("a build with a key does not ask", model.phase == .signedOut && server.log == ["connect \(one)"]
            && !model.inOrganisation && !model.canLeaveOrganisation)
        model.useAnotherCode()
        check("but there is a place to join another", model.phase == .needsCode)
        model.keepCode()
        check("and back", model.phase == .signedOut && keptCode == nil)
        model.useAnotherCode()
        settings.set("anna", forKey: "signingUp")
        _ = await refusal { try await model.join(FakeServer.none) }
        check("one that is not known changes nothing", model.phase == .needsCode && keptCode == nil
            && !model.inOrganisation && settings.string(forKey: "signingUp") == "anna")
        try await model.join(two)
        check("a known one is used from now on, and what was begun is forgotten", keptCode == two && model.inOrganisation
            && model.phase == .signedOut && settings.string(forKey: "signingUp") == nil && !settings.bool(forKey: "changing"))
        server.log = []
        model = await started(server, buildKey: one)
        check("also after a restart, and in an app that had no key before", server.log == ["connect \(two)"] && model.inOrganisation)
        model.useAnotherCode()
        settings.set("anna", forKey: "signingUp")
        server.log = []
        try await model.leaveOrganisation()
        check("and one can go back to the build's own", keptCode == nil && !model.inOrganisation && model.phase == .signedOut
            && settings.string(forKey: "signingUp") == nil && server.log.first == "connect \(one)")
        model.useAnotherCode()
        try await model.join(one)
        check("the build's own code, given by hand, is no other organisation", keptCode == nil && !model.inOrganisation)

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
        check("a build with a key says what it did before", said == words + " If your organisation gave you a code, join it first."
              && password == wrongPassword && server.log == ["connect \(FakeServer.none)"])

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
