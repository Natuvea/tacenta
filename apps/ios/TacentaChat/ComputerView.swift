import SwiftUI
import Tacenta

/// The computer: add one by scanning its code, keep it signed in, or sign
/// it out. One computer at a time; a new one takes the old one's place.
struct ComputerView: View {
    @EnvironmentObject var model: AppModel
    @State private var adding = false
    @State private var problem: String?
    @State private var confirmRemove = false

    var body: some View {
        Form {
            if model.computer == nil {
                Section {
                    Text("Use Tacenta on a computer too. Your phone stays the account.")
                    if model.backup == .backedUp {
                        Button("Add a computer") { adding = true }
                    } else {
                        Text(AppModel.backUpFirst).foregroundStyle(.secondary)
                    }
                }
            } else {
                Section {
                    Label("A computer is added", systemImage: "desktopcomputer")
                    if model.renewalDue {
                        Button("Keep it signed in") { Task { await act { try await model.keepComputerSignedIn() } } }
                    }
                } footer: {
                    Text("Your friends see that you added a computer.")
                }
                Section {
                    Button("Add a different computer") { adding = true }
                    Button("Sign the computer out", role: .destructive) { confirmRemove = true }
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("Computer")
        .sheet(isPresented: $adding) { AddComputerView() }
        .confirmationDialog("Sign the computer out?", isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Sign it out", role: .destructive) { Task { await act { try await model.removeComputer() } } }
        }
        .refreshable { await model.refresh() }
    }

    private func act(_ work: () async throws -> Void) async {
        do { try await work(); problem = nil } catch { problem = AppModel.say(error) }
    }
}

/// Adding a computer: scan its code, then type the six numbers it shows.
struct AddComputerView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var link: PendingLink?
    @State private var ready = false
    @State private var busy = false
    @State private var typed = ""
    @State private var pasted = ""
    @State private var scanning = false
    @State private var problem: String?
    @State private var done = false

    var body: some View {
        NavigationStack {
            Form {
                if link == nil {
                    Section("1. On your computer") {
                        Text("Open Tacenta and sign in with your name and password. It shows a code.")
                    }
                    Section {
                        Button("Scan the code") { scanning = true }
                        #if targetEnvironment(simulator)
                        TextField("Or paste the code", text: $pasted)
                        Button("Use the pasted code") { Task { await add(pasted) } }.disabled(pasted.isEmpty)
                        #endif
                    } header: {
                        Text("2. Scan the code on your computer")
                    } footer: {
                        Text("Scan only the code on your own computer's screen. Only add a computer that only you use.")
                    }
                } else if !ready {
                    Section {
                        HStack { ProgressView(); Text("Waiting for your computer…").padding(.leading, 8) }
                    }
                } else {
                    Section {
                        TextField("123 456", text: $typed).keyboardType(.asciiCapableNumberPad)
                        Button("Add this computer") { Task { await confirm() } }
                            .disabled(busy || typed.filter(\.isNumber).count != 6)
                    } header: {
                        Text("3. Type the six numbers your computer shows")
                    }
                }
                if let problem { Text(problem).foregroundStyle(.red) }
            }
            .navigationTitle("Add a computer")
            .toolbar { Button("Close") { dismiss() } }
            .sheet(isPresented: $scanning) {
                QRScanner { text in
                    scanning = false
                    Task { await add(text) }
                }
            }
            .alert("Your computer is added", isPresented: $done) {
                Button("OK") { dismiss() }
            } message: {
                Text(AppModel.firstOnlyHere)
            }
            .task(id: link != nil) { await waitForComputer() }
        }
    }

    private func add(_ code: String) async {
        if organisationCode(code) != nil {
            problem = "\(organisationsCode) Scan the code on your computer."
            return
        }
        do {
            link = try await model.client?.devices().add(code: code.trimmingCharacters(in: .whitespacesAndNewlines))
            problem = nil
        } catch ClientError.InvalidArgument(let why) {
            AppModel.log("add computer refused", why)
            problem = AppModel.waitsForBackup(ClientError.InvalidArgument(reason: why))
                ? AppModel.backUpFirst
                : "That isn't a computer code for your account."
        } catch {
            problem = AppModel.say(error)
        }
    }

    /// The computer answers through the messages the app receives.
    private func waitForComputer() async {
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
                await model.refresh()
                done = true
            case .tryAgain:
                typed = ""
                problem = "Those aren't the numbers. Look at your computer and try again."
            case .stopped:
                startAgain()
            }
        } catch ClientError.InvalidArgument(let why) {
            // The link is gone, so typing again can't help.
            AppModel.log("computer", why)
            startAgain()
        } catch {
            problem = AppModel.say(error)
        }
    }

    private func startAgain() {
        problem = "The numbers didn't match, or it took too long. Start again on your computer."
        link = nil
        ready = false
        typed = ""
    }
}
