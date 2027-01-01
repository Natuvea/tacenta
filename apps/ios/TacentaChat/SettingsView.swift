import SwiftUI
import Tacenta

/// The 13 secret words, typed in one box, with a count under it.
struct WordsField: View {
    @Binding var text: String
    var body: some View {
        TextField("word word word …", text: $text, axis: .vertical)
            .lineLimit(3...6)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
    }
    static func footer(_ text: String) -> String {
        "In order, with a space between. The first four letters of each are enough. \(AppModel.words(text).count) of 13"
    }
}

/// Covers a screen with the secret words while the app is not in use, so
/// the picture in the list of open apps never shows them.
struct CoveredWhenAway: ViewModifier {
    @Environment(\.scenePhase) private var phase
    func body(content: Self.Content) -> some View {
        content.overlay {
            if phase != .active { Color(.systemBackground).ignoresSafeArea() }
        }
    }
}

/// Settings: the organisation, the password, a new words card, moving to a
/// new phone, deleting the account.
struct SettingsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        List {
            Section("Account") {
                if model.inOrganisation { LabeledContent("Organisation", value: model.organisation) }
                NavigationLink("Change password") { PasswordView() }
                NavigationLink("Make a new secret words card") { NewWordsView() }
                NavigationLink("Move to a new phone") { MoveAwayView() }
                NavigationLink { DeleteView() } label: { Text(Policy.shared.delete.open).foregroundStyle(.red) }
            }
            Section {
                Toggle("New message alerts", isOn: Binding(
                    get: { model.pushOn },
                    set: { on in Task { await model.setPush(on) } }))
            } header: {
                Text("Notifications")
            } footer: {
                Text(model.pushProblem
                    ?? "When the app is closed, Apple wakes it to fetch new messages. Apple learns when, but not who from or what they say.")
            }
            Section("About") {
                LabeledContent("Version", value: "\(AppModel.build("CFBundleShortVersionString") ?? "") (\(AppModel.build("CFBundleVersion") ?? ""))")
                Link(Policy.shared.links.terms, destination: Policy.shared.terms)
                Link(Policy.shared.links.privacy, destination: Policy.shared.privacy)
                NavigationLink("Licences") { LicencesView() }
            }
        }
        .navigationTitle("Settings")
    }
}

/// The password a computer signs in with: changed with the old one, or
/// with the secret words when it is forgotten.
struct PasswordView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var forgot = false
    @State private var current = ""
    @State private var words = ""
    @State private var new = ""
    @State private var busy = false
    @State private var problem: String?
    @State private var done = false
    @State private var hadComputer = false

    var body: some View {
        Form {
            if forgot {
                Section {
                    WordsField(text: $words)
                } header: {
                    Text("Your 13 secret words")
                } footer: {
                    Text(WordsField.footer(words))
                }
            } else {
                Section("Your password now") {
                    SecureField("Password now", text: $current)
                }
            }
            Section("New password") {
                SecureField("New password", text: $new)
            }
            Section {
                Button(busy ? "Changing…" : "Change password") { Task { await change() } }
                    .disabled(busy || new.count < 8 || (forgot ? AppModel.words(words).count != 13 : current.isEmpty))
                Button(forgot ? "I know my password" : "Forgot your password?") {
                    forgot.toggle()
                    problem = nil
                }
                .disabled(busy)
            } footer: {
                if model.computer != nil {
                    Text("Your computer signs out too. To use it again, add it again.")
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("Change password")
        .modifier(CoveredWhenAway())
        // The end of it must be seen here: no way out, a tap on the tab
        // included, while it is under way.
        .navigationBarBackButtonHidden(busy)
        .toolbar(busy ? .hidden : .automatic, for: .tabBar)
        .alert(hadComputer ? "Password changed. Your computer is signed out." : "Password changed", isPresented: $done) {
            Button("OK") { dismiss() }
        }
    }

    /// The answer never came: it may be done.
    private func notSure() {
        problem = "We couldn't finish. Check your internet and try again."
        if !forgot { problem! += " If your old password doesn't work any more, type the new one in both boxes." }
    }

    private func change() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            hadComputer = try await model.changePassword(
                with: forgot ? .words(words: AppModel.words(words)) : .current(password: current), to: new)
            problem = nil
            done = true
        } catch ClientError.Network {
            notSure()
        } catch ClientError.ServerFailure {
            notSure()
        } catch ClientError.SignInRefused(let why) {
            problem = await model.sayPasswordRefused(why, forgot: forgot)
        } catch ClientError.InvalidArgument {
            problem = model.backup == .backedUp
                ? "Those words don't match your card. Look at the paper and try again."
                : "Back up your account first."
        } catch {
            problem = AppModel.say(error)
        }
    }
}

/// A new secret words card, made with the old one; then only the new one
/// works.
struct NewWordsView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var old = ""
    @State private var card: NewWords?
    @State private var typed = ""
    @State private var problem: String?
    @State private var done = false

    var body: some View {
        Form {
            if let card {
                Section {
                    let words = card.words()
                    ForEach(words.indices, id: \.self) { i in
                        Text("\(i + 1). \(words[i])").font(.body.monospaced())
                    }
                } header: {
                    Text("Write your new words on paper")
                } footer: {
                    Text("Keep the paper safe. After this, your old words don't work any more.")
                }
                Section {
                    WordsField(text: $typed)
                    Button("Done") { Task { await confirm(card) } }
                        .disabled(AppModel.words(typed).count != 13)
                } header: {
                    Text("Now type them back")
                } footer: {
                    Text(WordsField.footer(typed))
                }
            } else {
                Section {
                    WordsField(text: $old)
                    Button("Next") { Task { await start() } }
                        .disabled(AppModel.words(old).count != 13)
                } header: {
                    Text("Type your old words")
                } footer: {
                    Text("You need your old card to make a new one. \(WordsField.footer(old))")
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("New words card")
        .modifier(CoveredWhenAway())
        .alert("Your new card is ready", isPresented: $done) { Button("OK") { dismiss() } }
    }

    private func start() async {
        do {
            card = try await model.newWords(old: AppModel.words(old))
            problem = nil
        } catch ClientError.InvalidArgument {
            problem = model.backup == .backedUp
                ? "Those words don't match your card. Look at the paper and try again."
                : "Back up your account first."
        } catch {
            problem = AppModel.say(error)
        }
    }

    private func confirm(_ card: NewWords) async {
        do {
            try await card.confirm(typed: AppModel.words(typed), accountKey: try model.accountKey())
            done = true
        } catch ClientError.InvalidArgument {
            problem = "Some words don't match. Look at the paper and try again."
        } catch {
            problem = AppModel.say(error)
        }
    }
}

/// On the old phone: scan the code on the new phone, type its numbers.
struct MoveAwayView: View {
    @EnvironmentObject var model: AppModel
    @State private var link: PendingLink?
    @State private var ready = false
    @State private var busy = false
    @State private var typed = ""
    @State private var pasted = ""
    @State private var scanning = false
    @State private var problem: String?
    @State private var done = false

    var body: some View {
        Form {
            if done {
                Section {
                    Text("Your account is moving to your new phone. This phone signs out when it's done.")
                }
            } else if link == nil && model.backup != .backedUp {
                Section {
                    Text("Your new phone needs your secret words.")
                    Text(AppModel.backUpFirst).foregroundStyle(.secondary)
                }
            } else if link == nil {
                Section("1. On your new phone") {
                    Text("Open Tacenta, tap \"I have a new phone\", and type your name and secret words. It shows a code.")
                }
                Section {
                    Button("Scan the code") { scanning = true }
                    #if targetEnvironment(simulator)
                    TextField("Or paste the code", text: $pasted)
                    Button("Use the pasted code") { Task { await add(pasted) } }.disabled(pasted.isEmpty)
                    #endif
                } header: {
                    Text("2. Scan the code on your new phone")
                } footer: {
                    Text("Your chats stay on this phone. Your friends come with you.")
                }
            } else if !ready {
                Section {
                    HStack { ProgressView(); Text("Waiting for your new phone…").padding(.leading, 8) }
                }
            } else {
                Section {
                    TextField("123 456", text: $typed).keyboardType(.asciiCapableNumberPad)
                    Button("Move my account") { Task { await confirm() } }
                        .disabled(busy || typed.filter(\.isNumber).count != 6)
                } header: {
                    Text("3. Type the six numbers your new phone shows")
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("Move to a new phone")
        .sheet(isPresented: $scanning) {
            QRScanner { text in
                scanning = false
                Task { await add(text) }
            }
        }
        .task(id: link != nil) { await waitForNewPhone() }
    }

    private func add(_ code: String) async {
        if organisationCode(code) != nil {
            problem = "\(organisationsCode) Scan the code on your new phone."
            return
        }
        do {
            link = try await model.moveAway(code: code.trimmingCharacters(in: .whitespacesAndNewlines))
            problem = nil
        } catch ClientError.InvalidArgument {
            problem = "That isn't a new phone's code."
        } catch {
            problem = AppModel.say(error)
        }
    }

    private func waitForNewPhone() async {
        guard let link else { return }
        while !Task.isCancelled && !ready {
            ready = (try? await link.ready()) ?? false
            if !ready { try? await Task.sleep(nanoseconds: 1_000_000_000) }
        }
    }

    private func confirm() async {
        // A second tap would be told the link is over, when it worked.
        guard let link, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            switch try await link.confirm(typed: typed, accountKey: try model.accountKey()) {
            case .linked:
                problem = nil
                done = true
            case .tryAgain:
                typed = ""
                problem = "Those aren't the numbers. Look at your new phone and try again."
            case .stopped:
                startAgain()
            }
        } catch ClientError.InvalidArgument(let why) {
            // The link is gone, so typing again can't help.
            AppModel.log("move", why)
            startAgain()
        } catch {
            problem = AppModel.say(error)
        }
    }

    private func startAgain() {
        problem = "The numbers didn't match, or it took too long. Start again on your new phone."
        link = nil
        ready = false
        typed = ""
    }
}
