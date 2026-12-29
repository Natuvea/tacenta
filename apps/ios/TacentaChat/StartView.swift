import SwiftUI
import Tacenta

/// In a build with no API key, before anything else: the organisation's code.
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
                if model.hasCode {
                    Button("Back") { model.keepCode() }
                }
                if let problem { Text(problem).foregroundStyle(.red) }
                Text("This is an early version. Outside experts have not checked it yet.")
                    .font(.footnote).foregroundStyle(.secondary)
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
        busy = true
        problem = nil
        defer { busy = false }
        do {
            try await model.join(code)
        } catch ClientError.UnknownTenant {
            problem = codeRefused
        } catch {
            problem = AppModel.say(error)
        }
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
                    if model.asksForCode {
                        Button("Use another code") { model.useAnotherCode() }.disabled(!model.canChangeCode)
                    }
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
        } catch ClientError.UnknownTenant where model.asksForCode {
            // Replaced since the person joined.
            problem = codeRefused
            step = 0
        } catch {
            problem = AppModel.say(error)
        }
    }
}
