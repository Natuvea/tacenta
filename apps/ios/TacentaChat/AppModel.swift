import Foundation
import SwiftUI
import Tacenta
import UIKit
import UserNotifications

/// Everything the screens show, and every call to the SDK.
@MainActor
final class AppModel: ObservableObject {
    enum Phase: Equatable { case starting, needsCode, signedOut, signedIn, failed(String) }

    @Published var phase: Phase = .starting
    @Published var username = ""
    @Published var chats: [String: Chat] = [:]
    @Published var friends: [Checked] = []
    @Published var backup: BackupState = .backedUp
    /// The computer the account's list names, and whether to ask to keep it signed in.
    @Published var computer: Address?
    @Published var renewalDue = false
    /// A line for the start screen, after the account left this phone.
    @Published var startNote: String?
    /// The server would not open the account: it may be on a new phone. Only
    /// the person can know, so only they give it up (`startAgain`).
    @Published private(set) var refused = false
    /// Wake-ups for new messages while the app is closed (Settings).
    @Published var pushOn: Bool
    @Published var pushProblem: String?
    /// A message waits for room, and so does all that comes after it: a
    /// computer's or a new phone's answer too.
    @Published private(set) var waitsForRoom = false
    /// Some of what the person sent from their computer never got here. Kept
    /// until they close the line that says so.
    @Published private(set) var copiesMissing = false
    /// The chat on screen, whose messages are read as they arrive.
    var openUser: String?
    /// Whose message waits for room on the phone, until it is kept or cleared.
    private var waitsFrom: String?
    /// Cancelled, the wait ends at once: until the next item is asked for, a
    /// cleared one could come again.
    private var waiting: Task<Void, Never>?
    /// New for each account on this phone.
    private var stay = UUID()

    private var tenant: Tenant?
    private(set) var client: Client?
    private var store: ChatStore?
    private var listening: Task<Void, Never>?
    /// Runs while the client is connected: on screen, or woken by push.
    private var polling: Task<Void, Never>?
    private var starting: Task<Void, Never>?
    /// The alerts of this client that are in the chats already: two looks at
    /// once may get the same alert.
    private var noticed: Set<String> = []
    /// Going to the background and back, one at a time.
    private var lifecycle: Task<Void, Never>?
    /// The messages being sent, one after another.
    private var sending: Task<Void, Never>?
    /// Asked of iOS: a push wake can start the app with no screen at all.
    private var inBackground: Bool { UIApplication.shared.applicationState == .background }
    /// Apple's token for this app on this phone, once it gives one.
    private var pushToken: String?
    /// Something came while the phone was locked: the kept chats can't be
    /// read or written then, so it goes to an inbox file until the app is
    /// next on screen (`ChatStore`).
    private var partial = false
    /// Whether `chats` holds the kept chats too, and not only what came
    /// after a push started the app on a locked phone.
    private var whole = true
    private var inbox: [InboxItem] = []
    private var wakeId = UUID().uuidString

    private let defaults = UserDefaults.standard
    /// Friends whose messages come without an alert.
    @Published private(set) var muted: Set<String> = []

    /// Makes the account key under a name, and finds it again.
    typealias Keys = (make: (String) throws -> AccountSigner, load: (String) throws -> AccountSigner)
    private let keys: Keys
    typealias Connect = (_ key: String, _ server: String) async throws -> Tenant
    private let connect: Connect
    /// The organisation's API key, if the build carries one (Info.plist).
    private let buildKey: String
    private let codeFile = CodeFile(docs: AppModel.docs)
    private static var docs: URL { FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0] }

    init(buildKey: String = AppModel.build("TacentaAPIKey") ?? "",
         connect: @escaping Connect = { try await Tenant.connect(apiKey: $0, server: $1) },
         keys: Keys = (AccountKey.create, AccountKey.load)) {
        self.buildKey = buildKey
        self.connect = connect
        self.keys = keys
        pushOn = UserDefaults.standard.object(forKey: "push") as? Bool ?? true
    }

    private var server: String { Self.build("TacentaServer") ?? "tacenta.com" }

    /// What the build says, if it says something.
    nonisolated static func build(_ name: String) -> String? {
        (Bundle.main.infoDictionary?[name] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }

    var sortedChats: [Chat] { inOrder(Array(chats.values)) }

    /// Unread messages, but for muted chats and the one with `but`.
    func unread(but: String? = nil) -> Int {
        chats.values.reduce(0) { $0 + ($1.user == but || muted.contains($1.user) ? 0 : $1.unread) }
    }

    // MARK: - Start

    /// Once, even when the screen and a push wake both ask; again after
    /// a failure ("Try again").
    func start() async {
        if let starting { return await starting.value }
        let task = Task { await self.startOnce() }
        starting = task
        await task.value
        if case .failed = phase { starting = nil }
    }

    private func startOnce() async {
        refused = false
        let saved = defaults.string(forKey: "username")
        // The app was stopped as the person changed to another code.
        if saved == nil && defaults.bool(forKey: "changing") { forgetBegun() }
        let code = asksForCode ? codeFile.load() : buildKey
        if code == nil && saved == nil {
            // Before the first unlock nothing here can be read, as below.
            guard UIApplication.shared.isProtectedDataAvailable else {
                phase = .failed("Unlock your phone, then try again.")
                return
            }
            // A move that began in a build with a key may be done.
            if defaults.string(forKey: "moving") == nil {
                phase = .needsCode
                return
            }
        }
        do {
            // An account signs in with this phone's own key: without the
            // code it still opens.
            tenant = try await connect(code ?? "", server)
        } catch {
            phase = .failed("Can't reach the server. \(Self.say(error))")
            return
        }
        guard let saved else {
            // Before the first unlock the settings can't be read, so none
            // there says nothing. Asked again when the app is on screen.
            guard UIApplication.shared.isProtectedDataAvailable else {
                phase = .failed("Unlock your phone, then try again.")
                return
            }
            do {
                if try await takeUpMove() { return }
            } catch {
                phase = .failed("Couldn't open your account. \(Self.say(error))")
                return
            }
            phase = hasCode ? .signedOut : .needsCode
            return
        }
        do {
            let client = try await tenant!.signIn(username: saved, keep: keep(saved))
            signedIn(saved, client)
        } catch ClientError.SignInRefused(let why) {
            Self.log("refused", why)
            refused = true
            phase = .failed(Self.notOpened)
        } catch {
            phase = .failed("Couldn't open your account. \(Self.say(error))")
        }
    }

    static let notOpened = "This phone can't open your account. If you moved it to a new phone, use that one."
    static let startAgainAsk = "Your chats on this phone will be gone. To use your account here again, "
        + "you need your 13 secret words. If you don't have the words, keep the app."

    /// The account the server refuses is given up, on the person's word: a
    /// server that says no may be wrong, and the chats kept here are the
    /// only copy.
    func startAgain() {
        guard refused, case .failed = phase, let saved = defaults.string(forKey: "username") else { return }
        refused = false
        store = ChatStore(username: saved)
        forgetBegun()
        leave(nil)
    }

    // MARK: - The organisation

    /// The build carries no API key, so the person gives their organisation's code.
    var asksForCode: Bool { buildKey.isEmpty }

    /// The account's organisation, as its address names it.
    var organisation: String { client?.address().user.split(separator: "/").first.map(String.init) ?? "" }

    /// Sign-ups, moves and recoveries under way: the code stays until they end.
    @Published private var making = 0
    var canChangeCode: Bool { asksForCode && phase == .signedOut && making == 0 }

    /// Before there is an account: the code screen again.
    func useAnotherCode() {
        if canChangeCode { phase = .needsCode }
    }

    /// Whether this app holds a code: an account can be open without one.
    var hasCode: Bool { !asksForCode || codeFile.load() != nil }

    /// Back from the code screen, with the code as it was.
    func keepCode() {
        if phase == .needsCode && hasCode { phase = .signedOut }
    }

    /// Join the organisation whose `code` the person gave. It is kept only
    /// once the server knows it; if this throws, nothing changed.
    func join(_ code: String) async throws {
        // An earlier move that turns out to be done is this phone's account,
        // in the organisation it has.
        if try await movedAlready() { return }
        let next = try await connect(code, server)
        try await next.checkCode()
        guard phase == .needsCode else { return }
        let before = codeFile.load()
        if code != before {
            // What was begun with another code can't go on with this one,
            // and would stand in the way of the same name. With no code
            // before (a build that had a key), it may be this one's: it stays.
            if before != nil { defaults.set(true, forKey: "changing") }
            do { try codeFile.save(code) } catch {
                defaults.removeObject(forKey: "changing")
                throw error
            }
            if before != nil { forgetBegun() }
        }
        tenant = next
        phase = .signedOut
    }

    /// A move to this phone began and was never seen to end: if it was done,
    /// this phone is the account, and what it kept is the only copy. So this
    /// comes before anything that replaces that, and only another sign-in
    /// forgets the move: a server that says no may be wrong. False if there
    /// is nothing to take up; throws if it can't be known now.
    private func takeUpMove() async throws -> Bool {
        guard let name = defaults.string(forKey: "moving"),
              let key = defaults.string(forKey: "movingKey") else { return false }
        do {
            let client = try await tenant!.signIn(username: name, keep: keep(name))
            moved(here: name, keyName: key, client)
            return true
        } catch let error as ClientError {
            if Self.passes(error) { throw error }
            return false
        }
    }

    /// The same try may work later: nothing is known about the account.
    private static func passes(_ error: ClientError) -> Bool {
        switch error {
        case .Network, .Discovery, .RateLimited, .ServerFailure, .StoreUnavailable: return true
        default: return false
        }
    }

    /// A name as the server keeps it, whatever the person typed.
    static func nameOf(_ typed: String) -> String {
        typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// Long enough for the server: it says the rest.
    static func canBeName(_ typed: String) -> Bool { nameOf(typed).count >= 3 }

    /// The move the person left, until it has ended for certain.
    private var leaving: Task<Void, Never>?

    /// The person left `move`, or it is spent. Nothing of it may go on: it
    /// could end after they started again. If it was done just then, this
    /// phone is the account.
    func leaveMove(_ move: PhoneMove) {
        guard case .signedOut = phase else { return }
        let previous = leaving
        leaving = Task {
            await previous?.value
            await move.stop()
            // If it can't be known now, the next start or try asks again.
            if case .signedOut = phase { _ = try? await takeUpMove() }
        }
    }

    /// Before anything that replaces what this phone keeps: an earlier move
    /// was done.
    private func movedAlready() async throws -> Bool {
        await leaving?.value
        if case .signedIn = phase { return true }
        return try await takeUpMove()
    }

    /// Every sign-up and move that was begun and did not end.
    private func forgetBegun() {
        forgetMove()
        defaults.removeObject(forKey: "signingUp")
        dropStates(in: Self.docs)
        defaults.removeObject(forKey: "changing")
    }

    private func forgetMove() {
        defaults.removeObject(forKey: "moving")
        defaults.removeObject(forKey: "movingKey")
    }

    /// Sign-up: the name, the password for a computer, then a face (no
    /// words: those come later, at "Back up your account").
    func signUp(name typed: String, password: String) async throws {
        making += 1
        defer { making -= 1 }
        let name = Self.nameOf(typed)
        guard let tenant else { throw ClientError.Network(reason: "not connected") }
        if try await movedAlready() { return }
        let resuming = defaults.string(forKey: "signingUp") == name
        var found: AccountSigner?
        if resuming {
            // Only a key that is gone is made again: another failure (a
            // locked phone) must not lose the account's own key.
            do { found = try keys.load(keyName(name)) } catch ClientError.DeviceLockChanged {}
        }
        func newKey() throws -> AccountSigner {
            let made = try self.newKey(name)
            defaults.set(made.name, forKey: Self.keySlot(name))
            return made.key
        }
        let key = try found ?? newKey()
        defaults.set(name, forKey: "signingUp")
        let client: Client
        if resuming {
            do {
                do {
                    client = try await tenant.resumeSignUp(username: name, password: password, keep: keep(name), accountKey: key)
                } catch ClientError.DeviceLockChanged {
                    // The chip says so only when asked to sign. It signed
                    // nothing for this account yet, so a new key can.
                    client = try await tenant.resumeSignUp(username: name, password: password, keep: keep(name), accountKey: newKey())
                }
            } catch ClientError.SignInRefused {
                // The earlier try never made the account (the server said
                // no, or it went to another server): start again, same key.
                do {
                    client = try await tenant.signUp(username: name, password: password, keep: keep(name), accountKey: key)
                } catch ClientError.UsernameTaken {
                    // It made it under another password, or somebody else
                    // has the name: the app can't tell which.
                    throw StartedBefore()
                }
            }
        } else {
            do {
                client = try await tenant.signUp(username: name, password: password, keep: keep(name), accountKey: key)
            } catch let taken as ClientError {
                // Someone else's: a next try with it is not this one resumed.
                if case .UsernameTaken = taken { defaults.removeObject(forKey: "signingUp") }
                throw taken
            }
        }
        defaults.removeObject(forKey: "signingUp")
        defaults.set(name, forKey: "username")
        signedIn(name, client)
    }

    /// A sign-up that stopped part way is taken up again with another password.
    struct StartedBefore: Error {}

    // MARK: - The account key's name

    private static func keySlot(_ name: String) -> String { "accountKey.\(name)" }

    /// The name this phone's account key is kept under. Accounts made
    /// before each key had its own name use the account's.
    private func keyName(_ name: String) -> String {
        defaults.string(forKey: Self.keySlot(name)) ?? name
    }

    /// A new key under a name of its own, for a sign-up, a move or a
    /// recovery. The chip never makes a second key under one name, so a try
    /// that did not finish, or a key that a changed lock ended, would
    /// otherwise stop every later try. The name is kept only once the key
    /// is the account's.
    private func newKey(_ name: String) throws -> (key: AccountSigner, name: String) {
        let own = "\(name)-\(UUID().uuidString.lowercased())"
        return (try keys.make(own), own)
    }

    /// "I have a new phone", the old phone at hand: the name and the 13
    /// words bind this phone; the old phone scans the code it shows. Nil if
    /// an earlier move turns out to be done: signed in.
    func moveHere(name typed: String, words: [String]) async throws -> (move: PhoneMove, keyName: String)? {
        making += 1
        defer { making -= 1 }
        guard let tenant else { throw ClientError.Network(reason: "not connected") }
        if try await movedAlready() { return nil }
        let name = Self.nameOf(typed)
        let made = try newKey(name)
        let move = try await tenant.moveToThisPhone(
            username: name, words: words, keep: keep(name), accountKey: made.key)
        defaults.set(name, forKey: "moving")
        defaults.set(made.name, forKey: "movingKey")
        return (move, made.name)
    }

    /// The move is done: this phone holds the account now.
    func moved(here name: String, keyName: String, _ client: Client) {
        // Unless starting again has taken this move up already.
        if case .signedIn = phase { return }
        defaults.set(keyName, forKey: Self.keySlot(name))
        defaults.set(name, forKey: "username")
        signedIn(name, client)
    }

    /// "I lost my phone": the name and the 13 words move the account here
    /// at once. Friends are told, and check again. An earlier move that
    /// turns out to be done is taken instead: it has the friends.
    func recover(name typed: String, words: [String]) async throws {
        making += 1
        defer { making -= 1 }
        guard let tenant else { throw ClientError.Network(reason: "not connected") }
        if try await movedAlready() { return }
        let name = Self.nameOf(typed)
        let made = try newKey(name)
        // What is kept becomes the recovery's, which an earlier move's key
        // does not fit; words that don't read replace nothing.
        let earlier = (defaults.string(forKey: "moving"), defaults.string(forKey: "movingKey"))
        forgetMove()
        let client: Client
        do {
            client = try await tenant.recoverOnThisPhone(
                username: name, words: words, keep: keep(name), accountKey: made.key)
        } catch let ClientError.InvalidArgument(reason) {
            defaults.set(earlier.0, forKey: "moving")
            defaults.set(earlier.1, forKey: "movingKey")
            throw ClientError.InvalidArgument(reason: reason)
        }
        defaults.set(made.name, forKey: Self.keySlot(name))
        defaults.set(name, forKey: "username")
        signedIn(name, client)
    }

    private func keep(_ name: String) -> KeepState {
        KeepState(
            sink: fileStateSink(path: stateFile(name, in: Self.docs).path),
            store: KeychainSecureStore(service: "com.natuvea.tacenta.chat.\(name)")
        )
    }

    private func signedIn(_ name: String, _ client: Client) {
        // Again: something may have come just after the last account left.
        forget()
        forgetMove()
        username = name
        self.client = client
        let store = ChatStore(username: name)
        self.store = store
        muted = store.muted() ?? []
        let loaded = store.load(unlocked: UIApplication.shared.isProtectedDataAvailable)
        chats = loaded ?? [:]
        partial = loaded == nil
        whole = !partial
        copiesMissing = defaults.bool(forKey: "copiesMissing")
        phase = .signedIn
        attach(client)
    }

    private func attach(_ client: Client) {
        self.client = client
        noticed = []
        listening = Task { await self.listen(client) }
        connected()
        // The screen went dark before the account was open.
        if inBackground { wentToBackground() }
    }

    private func connected() {
        polling = Task { await self.poll() }
        startPush()
    }

    // MARK: - In the background

    /// The app went to the background: disconnect, so the server counts this
    /// phone as gone and wakes it by push for the next message. The client
    /// itself stays, because a step the person has not finished (a friend's
    /// check, the secret words, a computer or a new phone) belongs to it:
    /// the screen may only have gone dark.
    func wentToBackground() {
        inTurn { await self.pause() }
    }

    /// Back on screen: connect again, and merge what came while locked.
    func cameToForeground() {
        if partial, let store, let loaded = store.load(unlocked: true) {
            // If the phone locked while the app had them all, `chats` is
            // newer than the file: a message may have been sent meanwhile.
            if whole { store.save(chats) } else { chats = loaded }
            whole = true
            partial = false
            inbox = []
            wakeId = UUID().uuidString
        }
        if let openUser { dropAlerts(openUser) }
        // As on Android: what stopped the last start may have passed.
        if case .failed = phase { Task { await start() } }
        inTurn { await self.resume() }
    }

    @discardableResult
    private func inTurn(_ step: @escaping @MainActor () async -> Void) -> Task<Void, Never> {
        let previous = lifecycle
        let task = Task {
            await previous?.value
            await step()
        }
        lifecycle = task
        return task
    }

    /// Apple's push said something waits: connect, take it, and stop again
    /// if the app is still in the background. Apple allows about 30 seconds,
    /// and the pause at the end may take 5 of them. A start that itself takes
    /// longer than that is not cut short.
    func wake() async {
        let began = ContinuousClock.now
        await start()
        guard phase == .signedIn else { return }
        await inTurn { await self.resume() }.value
        // Long enough for what waits to arrive and be acknowledged, but the
        // pause starts within 24 seconds.
        let left = Duration.seconds(24) - began.duration(to: .now)
        try? await Task.sleep(for: max(.zero, min(.seconds(8), left)))
        await inTurn { if self.inBackground { await self.pause() } }.value
    }

    private func pause() async {
        guard let client else { return }
        let app = UIApplication.shared
        // Ended at once if the time runs out: iOS closes an app that keeps
        // it, and with the app a step the person has not finished.
        var id = UIBackgroundTaskIdentifier.invalid
        id = app.beginBackgroundTask(withName: "stop") {
            app.endBackgroundTask(id)
            id = .invalid
        }
        polling?.cancel()
        polling = nil
        await client.pause()
        app.endBackgroundTask(id)
    }

    private func resume() async {
        guard let client, polling == nil else { return }
        await client.resume()
        // Unless the account left this phone meanwhile.
        if self.client === client { connected() }
    }

    // MARK: - Push

    private func startPush() {
        guard pushOn else { return }
        // The wake needs no permission; only the alert it leads to does,
        // and that is asked for at the first chat (askToNotify).
        UIApplication.shared.registerForRemoteNotifications()
        #if targetEnvironment(simulator)
        // A simulator gets no token from Apple without the team's signing:
        // a made-up one of the right form, so the server records a wake for
        // it, and `xcrun simctl push` delivers the wake by hand.
        if pushToken == nil {
            let id = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
            let hex = id.lowercased().filter(\.isHexDigit)
            pushToken = hex + hex
        }
        #endif
        Task { await sendPushToken() }
    }

    /// The notification prompt comes when a chat first opens, not at sign-in:
    /// by then it is clear what an alert is for. iOS shows it once; later
    /// calls answer without asking.
    func askToNotify() {
        guard pushOn else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    /// From the app delegate: Apple's token, as hex.
    func gotPushToken(_ token: String) {
        pushToken = token
        Task { await sendPushToken() }
    }

    private func sendPushToken() async {
        guard pushOn, let client, let pushToken else { return }
        do {
            try await client.setPush(push: PushToken(platform: .apple, token: pushToken))
            // Not if the account left this phone meanwhile.
            if self.client === client { pushProblem = nil }
        } catch let error as ClientError where Self.passes(error) {
            // It passes: the token goes again when the app is next back on
            // screen.
            Self.log("push", error)
        } catch {
            Self.log("push", error)
            guard self.client === client else { return }
            pushProblem = "New-message alerts don't work with this server yet."
        }
    }

    func setPush(_ on: Bool) async {
        pushOn = on
        defaults.set(on, forKey: "push")
        if on {
            askToNotify()
            startPush()
        } else {
            try? await client?.setPush(push: nil)
            UIApplication.shared.unregisterForRemoteNotifications()
            pushProblem = nil
        }
    }

    /// A message came while the app was in the background: say who from,
    /// never what it says (the lock screen shows it).
    private func alertNewMessage(from user: String) {
        if muted.contains(user) { return }
        let content = UNMutableNotificationContent()
        content.body = "\(displayName(user)) sent you a message."
        content.sound = .default
        content.threadIdentifier = user
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }

    // MARK: - Messages

    /// For as long as the account is on this phone; quiet in the background.
    private func listen(_ client: Client) async {
        while !Task.isCancelled {
            do {
                for try await item in client.messages() {
                    guard self.client === client else { return }
                    switch item {
                    // From oneself: not a chat with oneself. `send` refuses
                    // it, but an older version on the computer may not.
                    case let .message(from, _, _) where from == client.address().user,
                         let .unreadable(from) where from == client.address().user:
                        setCopiesMissing(true)
                    case let .message(from, content, id):
                        await arrived(.theirs, id, content, in: from, client)
                    case let .sent(to, content, id):
                        // The person wrote it on their computer.
                        await arrived(.mine, id, content, in: to, client)
                    case let .delivered(to, id):
                        markDelivered(to, id)
                    case let .unreadable(from):
                        add(from, notice("A message from \(displayName(from)) couldn't be read on this phone."))
                    case .sessionsReset:
                        break
                    }
                    // The account left meanwhile: ask for nothing more.
                    guard self.client === client else { return }
                }
                return
            } catch {
                // No network, say: the phone may have only just woken.
                Self.log("messages", error)
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
    }

    /// A message for the chat with `user`: a friend's, or one of ours from
    /// the computer.
    private func arrived(_ kind: ChatLine.Kind, _ id: String, _ content: Content, in user: String, _ client: Client) async {
        let line = ChatLine(id: id, kind: kind, text: Self.text(content), at: Date())
        let kept = add(user, line)
        if line.isNews && inBackground { alertNewMessage(from: user) }
        if !kept { await waitForRoom(user, line, client) }
    }

    func setCopiesMissing(_ missing: Bool) {
        copiesMissing = missing
        defaults.set(missing, forKey: "copiesMissing")
    }

    /// The phone is full: a message that came is only in memory. Asking the
    /// SDK for the next item says that this one is stored, and the server
    /// drops its copy, so that waits until the message is in a file. If the
    /// app is closed first, the SDK hands the message over again at the next
    /// start. If the person clears the chat meanwhile, nobody wants it any
    /// more.
    private func waitForRoom(_ user: String, _ line: ChatLine, _ client: Client) async {
        waitsForRoom = true
        waitsFrom = user
        repeat {
            chats[user]?.unsaved(line.id, why: phoneFull)
            let wait = Task { _ = try? await Task.sleep(nanoseconds: 5_000_000_000) }
            waiting = wait
            await wait.value
            guard self.client === client else { return }
        } while waitsFrom != nil && !add(user, line)
        waitsFrom = nil
        waitsForRoom = false
    }

    /// Friends, alerts and the backup state, now and every 20 seconds.
    private func poll() async {
        while !Task.isCancelled {
            await refresh()
            try? await Task.sleep(nanoseconds: 20_000_000_000)
        }
    }

    func refresh() async {
        guard let client else { return }
        // The account may leave this phone during any of these calls: what
        // they answer then is not for the next one.
        if let list = try? await client.contacts().list(), self.client === client {
            friends = list.sorted { displayName($0.user).lowercased() < displayName($1.user).lowercased() }
        }
        if let profile = try? await client.devices().profile(), self.client === client {
            backup = profile.backup
            computer = profile.computer
            renewalDue = profile.renewalDue
            if profile.moved {
                leave("Your account is on your new phone now.")
                return
            }
        }
        if let alerts = try? await client.alerts() {
            for alert in alerts {
                guard self.client === client else { return }
                if noticed.insert(alert.id).inserted { add(alert.user, notice(Self.alertText(alert))) }
                try? await client.acknowledgeAlert(id: alert.id)
            }
        }
    }

    /// The message is in the chat, and kept, when this returns; then it is sent.
    func send(_ text: String, to user: String) {
        guard !text.isEmpty else { return }
        let line = ChatLine(id: UUID().uuidString, kind: .mine, text: text, at: Date(), sending: .underway)
        let kept = add(user, line)
        deliver(line, to: user, kept: kept, otherwise: .failed)
    }

    /// The person chose to send `line` again.
    func sendAgain(_ line: ChatLine, to user: String) {
        guard let now = chats[user]?.lines.first(where: { $0.id == line.id }), now.canSendAgain
        else { return }
        chats[user]?.underway(line.id)
        // A second try that fails says nothing about the first.
        deliver(now, to: user, kept: save(), otherwise: now.sending)
    }

    /// Send a line that is in the chat; `otherwise` is where it stands if
    /// the SDK does not take it. One that can't be kept is not sent. One at a
    /// time, so friends get them in the order typed.
    private func deliver(_ line: ChatLine, to user: String, kept: Bool, otherwise: Sending) {
        guard kept else {
            chats[user]?.notSent(line.id, otherwise, why: phoneFull)
            return
        }
        let previous = sending
        let stay = stay
        sending = Task {
            await previous?.value
            await lifecycle?.value
            // The account may have left this phone meanwhile.
            guard self.stay == stay else { return }
            do {
                guard let client else { throw ClientError.Network(reason: "not connected") }
                let id = try await client.send(to: user, content: .text(text: line.text))
                chats[user]?.sent(line.id, as: id)
            } catch ClientError.NotChecked {
                chats[user]?.notSent(line.id, otherwise, why: "Check \(displayName(user)) first: scan each other's codes.")
            } catch {
                chats[user]?.notSent(line.id, otherwise, why: Self.say(error))
            }
            // If this can't be kept, the file says the outcome is not known.
            save()
        }
    }

    func openChat(_ user: String) {
        if chats[user] == nil { chats[user] = Chat(user: user) }
        chats[user]?.unread = 0
        save()
        dropAlerts(user)
    }

    /// "sam sent you a message" goes once the chat is seen, or has nothing in it.
    private func dropAlerts(_ user: String) {
        let center = UNUserNotificationCenter.current()
        center.getDeliveredNotifications { shown in
            center.removeDeliveredNotifications(withIdentifiers: shown
                .filter { $0.request.content.threadIdentifier == user }.map(\.request.identifier))
        }
    }

    /// Whether it was kept; on a full phone nothing changes.
    func setMuted(_ user: String, _ on: Bool) -> Bool {
        let now = on ? muted.union([user]) : muted.subtracting([user])
        guard store?.save(muted: now) == true else { return false }
        muted = now
        return true
    }

    /// Whether it was kept; on a full phone nothing changes.
    func setPinned(_ user: String, _ on: Bool) -> Bool {
        keepOrUndo(user) { $0.pinned = on }
    }

    /// A wallpaper's key, a photo the store has, or nothing.
    func setBackground(_ user: String, _ name: String?) -> Bool {
        _ = choose(user)
        // Locked, `chats` may not hold them all.
        guard !locked() else { return false }
        let kept = keepOrUndo(user) { $0.background = name }
        store?.keepPhotos(Set(chats.values.compactMap(\.background)))
        return kept
    }

    /// The person chose a background, which may take a while to arrive: the
    /// number of that choice.
    func choose(_ user: String) -> Int {
        choice += 1
        choices[user] = choice
        return choice
    }

    /// Whether nothing was chosen since. The last choice counts, not the
    /// slowest picture.
    func isLast(_ choice: Int, for user: String) -> Bool { choices[user] == choice }

    private var choice = 0
    private var choices: [String: Int] = [:]

    /// The person's own picture. It stays on this phone.
    func setPhoto(_ user: String, _ jpeg: Data) -> Bool {
        guard !locked(), let name = store?.savePhoto(jpeg) else { return false }
        return setBackground(user, name)
    }

    func photo(_ name: String) -> UIImage? {
        store?.photo(name).flatMap { UIImage(contentsOfFile: $0.path) }
    }

    /// Every message in the chat goes from this phone; the friend keeps
    /// theirs. Whether that was kept; on a full phone nothing changes.
    func clearChat(_ user: String) -> Bool {
        guard keepOrUndo(user, { $0.clear() }) else { return false }
        if waitsFrom == user {
            waitsFrom = nil
            waiting?.cancel()
        }
        dropAlerts(user)
        return true
    }

    private func keepOrUndo(_ user: String, _ change: (inout Chat) -> Void) -> Bool {
        // The chats' own file can't be written then.
        if locked() { return false }
        let before = chats[user]
        var chat = before ?? Chat(user: user)
        change(&chat)
        chats[user] = chat
        if save() { return true }
        chats[user] = before
        return false
    }

    /// Whether the chats could be kept; a line that is there already is only
    /// kept again.
    @discardableResult
    private func add(_ user: String, _ line: ChatLine) -> Bool {
        if locked(), !inbox.contains(where: { $0.line.id == line.id && !$0.receipt }) {
            inbox.append(InboxItem(user: user, line: line, unread: line.isNews && openUser != user))
        }
        chats[user, default: Chat(user: user)].add(line, open: openUser == user)
        return save()
    }

    private func markDelivered(_ user: String, _ id: String) {
        if locked() {
            let line = ChatLine(id: id, kind: .mine, text: "", at: Date(), delivered: true)
            inbox.append(InboxItem(user: user, line: line, unread: false, receipt: true))
        }
        chats[user]?.delivered(id)
        save()
    }

    private func notice(_ text: String) -> ChatLine {
        ChatLine(id: UUID().uuidString, kind: .notice, text: text, at: Date())
    }

    /// The phone may have locked since the app was last on screen.
    private func locked() -> Bool {
        if !UIApplication.shared.isProtectedDataAvailable { partial = true }
        return partial
    }

    /// Whether what came is in a file. Locked, that is the inbox file: the
    /// chats' own can't be written then, and `chats` may hold only what came
    /// since.
    @discardableResult
    private func save() -> Bool {
        guard let store else { return false }
        guard locked() else { return store.save(chats) }
        return inbox.isEmpty || store.saveInbox(inbox, wake: wakeId)
    }

    // MARK: - Computer

    /// The account key, for the calls that change the account's devices.
    func accountKey() throws -> AccountSigner { try AccountKey.load(keyName(username)) }

    func keepComputerSignedIn() async throws {
        guard let client else { return }
        try await client.devices().keepSignedIn(accountKey: try accountKey())
        await refresh()
    }

    func removeComputer() async throws {
        guard let client else { return }
        try await client.devices().remove(accountKey: try accountKey())
        await refresh()
    }

    /// The account left this phone: the SDK has wiped its state; drop the
    /// chats too and go back to the start.
    private func leave(_ note: String?) {
        listening?.cancel()
        polling?.cancel()
        polling = nil
        Task { [client] in await client?.shutdown() }
        store?.delete()
        store = nil
        client = nil
        forget()
        // They name the friends who wrote.
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
        muted = []
        defaults.removeObject(forKey: "username")
        defaults.removeObject(forKey: "copiesMissing")
        startNote = note
        phase = hasCode ? .signedOut : .needsCode
    }

    /// Everything in memory about one account: the next one on this phone
    /// must see none of it.
    private func forget() {
        chats = [:]
        friends = []
        backup = .backedUp
        computer = nil
        renewalDue = false
        pushProblem = nil
        waitsForRoom = false
        copiesMissing = false
        waitsFrom = nil
        choices = [:]
        stay = UUID()
        openUser = nil
        inbox = []
        wakeId = UUID().uuidString
    }

    // MARK: - Settings

    /// The computer, if there is one, is signed out with it. Whether there
    /// was one.
    func changePassword(with: PasswordWith, to new: String) async throws -> Bool {
        guard let client else { throw ClientError.State(reason: "not signed in") }
        let had = try await client.devices().changePassword(accountKey: try accountKey(), with: with, new: new)
        // Not waited for: the answer is in.
        Task { await refresh() }
        return had
    }

    func newWords(old: [String]) async throws -> NewWords {
        guard let client else { throw ClientError.State(reason: "not signed in") }
        return try await client.devices().newWords(old: old)
    }

    /// On the old phone, "Move to a new phone": the code the new phone shows.
    func moveAway(code: String) async throws -> PendingLink {
        guard let client else { throw ClientError.State(reason: "not signed in") }
        return try await client.devices().moveTo(code: code)
    }

    // MARK: - Words

    /// Typed words, split on spaces or commas.
    static func words(_ text: String) -> [String] {
        text.lowercased().split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init)
    }

    func startBackup() async throws -> Backup {
        guard let client else { throw ClientError.State(reason: "not signed in") }
        return try await client.devices().backUp(accountKey: try AccountKey.load(keyName(username)))
    }

    // MARK: - Words for people

    static func text(_ content: Content) -> String {
        switch content {
        case let .text(text): return text
        case let .location(_, _, _, label): return "📍 " + (label ?? "A place")
        case let .paymentRequest(amount, currency, memo, _):
            return "Asks for \(amount) \(currency)" + (memo.map { ": \($0)" } ?? "")
        case .custom, .unsupported: return "Something this app can't show yet."
        }
    }

    static func alertText(_ alert: Tacenta.Alert) -> String {
        let name = displayName(alert.user)
        switch alert.kind {
        case "computerAdded": return "\(name) added a computer. Not \(name)? Tell \(name)."
        case "newPhone": return "\(name) has a new phone. Scan codes with \(name) next time you're together, or on a video call."
        default: return "We couldn't get \(name)'s latest update."
        }
    }

    /// The server knows the person's code no more. It refuses a name, words
    /// or a password then in the same way as wrong ones, so this asks.
    private func codeIsDead() async -> Bool {
        guard asksForCode, let tenant else { return false }
        do { try await tenant.checkCode() } catch ClientError.UnknownTenant { return true } catch {}
        return false
    }

    /// Why the name and the words didn't open the account.
    func sayNotOpened(_ error: Error) async -> String {
        let check = "Check your name and your words, and try again."
        switch error {
        case ClientError.InvalidArgument:
            Self.log("refused", error)
            return check
        case ClientError.SignInRefused:
            Self.log("refused", error)
            if !asksForCode { return check }
            // A code that works can still be another organisation's.
            return await codeIsDead() ? codeRefused
                : "Check your name, your words and your organisation's code, and try again."
        default:
            return Self.say(error)
        }
    }

    /// Why the password wasn't changed, when the server refused it.
    func sayPasswordRefused(_ why: String, forgot: Bool) async -> String {
        if await codeIsDead() { return passwordNeedsCode }
        return forgot ? Self.say(ClientError.SignInRefused(reason: why)) : "That isn't your password now."
    }

    /// Adding a computer, moving to a new phone and a new words card all
    /// wait until the secret words are written down.
    static let backUpFirst = "First back up your account: go to Me, then Back up your account."

    /// Under "Your computer is added": a friend's phone learns of the
    /// computer only with the first message it sends after that.
    static let firstOnlyHere = "After this, the first message from each friend may show only on your phone."

    /// The SDK's reason when something waits for the backup.
    static func waitsForBackup(_ error: Error) -> Bool {
        if case ClientError.InvalidArgument(let why) = error { return why.contains("back up your secret words first") }
        return false
    }

    /// The key to the account is gone for good; only the words make a new
    /// one, and those are typed on a phone with no account. The chats still
    /// open, so without the words nobody should delete the app.
    static let lockChanged = "The faces, fingers or passcode on this phone changed, so your account needs your 13 secret words. "
        + "If you have them on paper, delete the app, install it again and tap \"I lost my phone\". "
        + "Your chats on this phone will be gone. If you don't have the words, keep the app."

    /// For the developer's log. An error can name a friend, so an app in use
    /// says only its kind, and nothing of a text.
    static func log(_ what: String, _ detail: Any) {
        #if DEBUG
        NSLog("TacentaChat: %@: %@", what, String(describing: detail))
        #else
        let kind: String
        switch detail {
        case let error as ClientError: kind = String(String(describing: error).prefix { $0 != "(" })
        case let error as Error: kind = String(describing: type(of: error))
        default: kind = ""
        }
        NSLog("TacentaChat: %@ %@", what, kind)
        #endif
    }

    static func say(_ error: Error) -> String {
        // The detail is for the developer's log, never the screen.
        log("error", error)
        if waitsForBackup(error) { return backUpFirst }
        if error is StartedBefore {
            return "That name is taken. If you started with it before, use the same password as then. If not, pick another name."
        }
        if error is CodeFile.NotKept { return "Your phone is full, so nothing changed. Make some room first." }
        guard let error = error as? ClientError else { return "Something went wrong." }
        switch error {
        case .UsernameTaken: return "That name is taken. Try another."
        case .InvalidUsername: return "Use 3 to 32 letters or numbers."
        case .WeakPassword: return "Pick a longer password."
        case .Network, .Discovery: return "Check your internet and try again."
        case .StoreUnavailable: return "Try again when you're ready."
        case .DeviceNotSecureEnough(let reason):
            return reason == DeviceNotSecureEnoughReason.noSecureHardware
                ? "This phone can't keep your account safe. Use another phone."
                : "Open your phone's Settings, turn on a passcode and Face ID or Touch ID, and let this app use it. Then try again."
        case .DeviceLockChanged: return lockChanged
        case .RateLimited: return "Too much at once. Wait a little, then try again."
        case .ServerFailure: return "Our server has a problem. Try again soon."
        case .SignInRefused:
            return "That didn't work. Check what you typed. If your account is on a new phone, use that one."
        case .NotChecked: return "Scan each other's codes first."
        default: return "Something went wrong."
        }
    }
}
