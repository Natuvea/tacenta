import SwiftUI
import Tacenta

/// The header, then rows: back up your account, the computer, Settings.
struct MeView: View {
    @EnvironmentObject var model: AppModel
    /// Whether "Change password" is open at the start.
    @State var password = false
    @State private var adding = false

    var body: some View {
        List {
            Section {
                HStack(spacing: 16) {
                    Avatar(name: model.username, size: 60)
                    VStack(alignment: .leading) {
                        Text(model.username).font(.title2.bold())
                        Text("Tacenta name: \(model.username)").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button { adding = true } label: { Image(systemName: "qrcode") }
                        .accessibilityLabel("My code")
                }
                .padding(.vertical, 8)
            }
            Section {
                NavigationLink { BackupView() } label: {
                    HStack {
                        RowLabel(text: "Back up your account", icon: "key", tint: .orange)
                        Spacer()
                        switch model.backup {
                        case .due: Circle().fill(.red).frame(width: 10, height: 10)
                        case .backedUp: Text("Done").foregroundStyle(.secondary)
                        case .ready: EmptyView()
                        }
                    }
                }
                NavigationLink { ComputerView() } label: {
                    HStack {
                        RowLabel(text: "Computer", icon: "desktopcomputer", tint: .teal)
                        Spacer()
                        if model.renewalDue {
                            Circle().fill(.red).frame(width: 10, height: 10)
                        } else if model.computer != nil {
                            Text("Added").foregroundStyle(.secondary)
                        }
                    }
                }
            }
            if let row = model.switchRow {
                Section {
                    Button { Task { await model.switchAccount() } } label: {
                        RowLabel(text: row, icon: "building.2", tint: .indigo).foregroundStyle(.primary)
                    }
                } footer: {
                    if model.otherAccount != nil { Text("Messages to your other account wait until you switch to it.") }
                }
            }
            Section {
                NavigationLink { SettingsView() } label: { RowLabel(text: "Settings", icon: "gearshape", tint: .blue) }
            }
        }
        .navigationTitle("Me")
        .navigationDestination(isPresented: $password) { PasswordView() }
        .sheet(isPresented: $adding) { AddFriendView() }
        .refreshable { await model.refresh() }
    }
}

/// The name of a row that opens another screen, with a coloured icon.
private struct RowLabel: View {
    let text: String
    let icon: String
    let tint: Color

    var body: some View {
        Label { Text(text) } icon: { Image(systemName: icon).foregroundStyle(tint) }
    }
}

/// Backing up: the secret words, then typed back.
struct BackupView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var backup: Backup?
    @State private var typed = ""
    @State private var problem: String?
    @State private var done = false

    var body: some View {
        Form {
            if model.backup == .backedUp && backup == nil {
                Text("Your account is backed up.")
            } else if let backup {
                Section {
                    let words = backup.words()
                    ForEach(words.indices, id: \.self) { i in
                        Text("\(i + 1). \(words[i])").font(.body.monospaced())
                    }
                } header: {
                    Text("Write these words on paper")
                } footer: {
                    Text("Keep the paper safe. Anyone with these words can take your account. You need them if you lose this phone.")
                }
                Section {
                    TextField("word word word …", text: $typed, axis: .vertical)
                        .lineLimit(3...6)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Done") { Task { await confirm(backup) } }
                        .disabled(words(typed).count != backup.words().count)
                } header: {
                    Text("Now type them back")
                } footer: {
                    Text("In order, with a space between. The first four letters of each are enough. \(words(typed).count) of \(backup.words().count)")
                }
            } else {
                Section {
                    Text("Your secret words let you get your account back if you lose this phone.")
                    Button("Show my words") { Task { await start() } }
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("Back up")
        .modifier(CoveredWhenAway())
        .alert("Backed up", isPresented: $done) { Button("OK") { dismiss() } }
    }

    private func words(_ text: String) -> [String] { AppModel.words(text) }

    private func start() async {
        do {
            let b = try await model.startBackup()
            typed = ""
            backup = b
            problem = nil
        } catch {
            problem = AppModel.say(error)
        }
    }

    private func confirm(_ backup: Backup) async {
        do {
            try await backup.confirm(typed: words(typed))
            await model.refresh()
            done = true
        } catch ClientError.InvalidArgument {
            problem = "Some words don't match. Look at the paper and try again."
        } catch {
            problem = AppModel.say(error)
        }
    }
}
