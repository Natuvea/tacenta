import SwiftUI
import Tacenta

/// The organisation's code: from the first screen, for who has one, and before
/// anything else in a build that carries no code.
struct JoinView: View {
    @EnvironmentObject var model: AppModel
    @State private var pasted = ""
    @State private var scanning = false
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // The account left this phone, which has no code.
                if !model.hasCode, let note = model.startNote { StartNote(text: note) }
                Text("Join your organisation").font(.largeTitle.bold())
                Text("Scan the code your organisation gave you.").foregroundStyle(.secondary)
                if model.otherAccount != nil {
                    Text("You get a new account there, with its own name, friends and chats. The one you have stays on this phone.")
                        .foregroundStyle(.secondary)
                }
                Button("Scan code") { scanning = true }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy)
                // No keyboard learns or suggests it.
                TextField("Or paste the code here", text: $pasted)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.asciiCapable)
                    .textFieldStyle(.roundedBorder)
                Button(busy ? "Joining…" : "Join") { Task { await join(pasted) } }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy || pasted.isEmpty)
                if model.canLeaveOrganisation {
                    Button("Go on without an organisation") { Task { await ask { try await model.leaveOrganisation() } } }
                        .disabled(busy)
                }
                if model.hasCode {
                    Button("Back") { model.keepCode() }
                }
                BackToOther().disabled(busy)
                if let problem { Text(problem).foregroundStyle(.red) }
                EarlyVersion()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding()
        }
        // The list of open apps shows no picture of a code in the field.
        .modifier(CoveredWhenAway())
        .sheet(isPresented: $scanning) {
            QRScanner { text in
                scanning = false
                Task { await join(text) }
            }
            // Nor one of the code in front of the camera.
            .modifier(CoveredWhenAway())
        }
    }

    private func join(_ text: String) async {
        guard !busy else { return }
        guard let code = organisationCode(text) else {
            problem = notACode(text)
            return
        }
        await ask { try await model.join(code) }
    }

    private func ask(_ work: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            try await work()
        } catch ClientError.UnknownTenant {
            problem = codeRefused
        } catch {
            problem = AppModel.say(error)
        }
    }
}

/// While there is no account here: to the other one on this phone.
struct BackToOther: View {
    @EnvironmentObject var model: AppModel
    var body: some View {
        if let other = model.otherAccount {
            Button("Back to \(other)") { Task { await model.switchAccount() } }
                .disabled(!model.canSwitch)
        }
    }
}

private struct EarlyVersion: View {
    var body: some View {
        Text("This is an early version. Outside experts have not checked it yet.")
            .font(.footnote).foregroundStyle(.secondary)
    }
}

/// Why the account is not on this phone any more.
private struct StartNote: View {
    let text: String
    var body: some View {
        Text(text).padding().frame(maxWidth: .infinity, alignment: .leading)
            .background(.blue.opacity(0.1), in: RoundedRectangle(cornerRadius: 12))
    }
}

/// Sign-up: a name, then a password (for a computer), then a face.
struct StartView: View {
    @EnvironmentObject var model: AppModel
    @State private var step = 0
    @State private var name = ""
    @State private var password = ""
    @State private var busy = false
    @State private var problem: String?

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 20) {
                if step == 0 {
                    if let note = model.startNote { StartNote(text: note) }
                    Text("Pick a name").font(.largeTitle.bold())
                    Text("Friends find you by it.").foregroundStyle(.secondary)
                    TextField("Name", text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textFieldStyle(.roundedBorder)
                    Button("Next") { step = 1; problem = nil }
                        .buttonStyle(.borderedProminent)
                        .disabled(!AppModel.canBeName(name))
                    Spacer().frame(height: 8)
                    Text("Already use Tacenta?").foregroundStyle(.secondary)
                    NavigationLink("I have a new phone") { MoveHereView() }
                    NavigationLink("I lost my phone") { LostPhoneView() }
                    if model.inOrganisation || model.otherAccount == nil {
                        Button(model.inOrganisation ? "Use another code" : "Join your organisation") { model.useAnotherCode() }
                            .disabled(!model.canChangeCode)
                    }
                    BackToOther()
                    EarlyVersion()
                } else {
                    Text("Pick a password").font(.largeTitle.bold())
                    SecureField("Password", text: $password)
                        .textFieldStyle(.roundedBorder)
                    Button(busy ? "Making your account…" : "Make my account") { Task { await make() } }
                        .buttonStyle(.borderedProminent)
                        .disabled(busy || password.count < 8)
                    Button("Back") { step = 0 }.disabled(busy)
                }
                if let problem { Text(problem).foregroundStyle(.red) }
                Spacer()
            }
            .padding()
        }
    }

    private func make() async {
        busy = true
        defer { busy = false }
        do {
            try await model.signUp(name: name, password: password)
        } catch ClientError.UsernameTaken {
            problem = AppModel.say(ClientError.UsernameTaken(reason: ""))
            step = 0
        } catch ClientError.InvalidUsername {
            problem = AppModel.say(ClientError.InvalidUsername(reason: ""))
            step = 0
        } catch ClientError.UnknownTenant where model.inOrganisation {
            // Replaced since the person joined.
            problem = codeRefused
            step = 0
        } catch {
            problem = AppModel.say(error)
        }
    }
}
