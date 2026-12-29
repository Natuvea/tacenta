import SwiftUI
import Tacenta

/// "I have a new phone": the name and the secret words, then the old
/// phone scans the code shown here and types the numbers.
struct MoveHereView: View {
    @EnvironmentObject var model: AppModel
    @State private var name = ""
    @State private var words = ""
    @State private var move: PhoneMove?
    @State private var keyName = ""
    @State private var numbers: String?
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        Form {
            if let move {
                Section {
                    HStack { Spacer(); QRCode(text: move.code()); Spacer() }
                    #if targetEnvironment(simulator)
                    Button("Copy the code") { UIPasteboard.general.string = move.code() }
                    #endif
                } header: {
                    Text("On your old phone, open Me, then Settings, then Move to a new phone, and scan this code")
                }
                if let numbers {
                    Section("Type these numbers on your old phone") {
                        Text(numbers.count == 6 ? "\(numbers.prefix(3)) \(numbers.suffix(3))" : numbers).font(.system(size: 40, weight: .semibold, design: .monospaced))
                    }
                }
            } else {
                Section("Your Tacenta name") {
                    TextField("Name", text: $name)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Section {
                    WordsField(text: $words)
                    Button(busy ? "Checking…" : "Next") { Task { await start() } }
                        .disabled(busy || !AppModel.canBeName(name) || AppModel.words(words).count != 13)
                } header: {
                    Text("Your 13 secret words")
                } footer: {
                    Text(WordsField.footer(words))
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("I have a new phone")
        .modifier(CoveredWhenAway())
        .task(id: move != nil) { await wait() }
        .onDisappear { if let move { model.leaveMove(move) } }
    }

    private func start() async {
        busy = true
        defer { busy = false }
        do {
            guard let started = try await model.moveHere(name: name, words: AppModel.words(words)) else { return }
            keyName = started.keyName
            move = started.move
            problem = nil
        } catch {
            problem = await model.sayNotOpened(error)
        }
    }

    /// The numbers once the old phone scanned; the account once it approved.
    private func wait() async {
        guard let move else { return }
        while !Task.isCancelled {
            if let n = try? await move.numbers() { numbers = n }
            do {
                // In a task of its own: leaving the screen as the move is
                // published must not lose the account it gives.
                if let client = try await Task(operation: { try await move.finish() }).value {
                    model.moved(here: AppModel.nameOf(name), keyName: keyName, client)
                    return
                }
            } catch ClientError.InvalidArgument {
                // The old phone stopped (the numbers didn't match), or the
                // time ran out: this one is spent. Setting `move` ends this task.
                numbers = nil
                model.leaveMove(move)
                self.move = nil
                problem = "The numbers didn't match, or it took too long. Start again."
                return
            } catch {
                problem = AppModel.say(error)
            }
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }
}

/// "I lost my phone": the name and the secret words move the account here.
struct LostPhoneView: View {
    @EnvironmentObject var model: AppModel
    @State private var name = ""
    @State private var words = ""
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        Form {
            Section("Your Tacenta name") {
                TextField("Name", text: $name)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
            }
            Section {
                WordsField(text: $words)
            } header: {
                Text("Your 13 secret words")
            } footer: {
                Text(WordsField.footer(words))
            }
            Section {
                Button(busy ? "Moving your account…" : "Move my account to this phone") { Task { await go() } }
                    .disabled(busy || !AppModel.canBeName(name) || AppModel.words(words).count != 13)
            } footer: {
                Text("Your old phone stops working. Your friends are told you have a new phone, and you scan codes with each of them again. Your old chats stay on the old phone.")
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("I lost my phone")
        .modifier(CoveredWhenAway())
    }

    private func go() async {
        busy = true
        defer { busy = false }
        do {
            try await model.recover(name: name, words: AppModel.words(words))
        } catch {
            problem = await model.sayNotOpened(error)
        }
    }
}
