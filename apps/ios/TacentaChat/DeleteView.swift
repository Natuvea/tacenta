import SwiftUI
import Tacenta

/// Deleting the account, for good (decision 0177): what goes and what stays,
/// a last question, then a face or a finger. The words are every app's own.
struct DeleteView: View {
    @EnvironmentObject var model: AppModel
    /// How the person shows that it is them.
    private enum Proof { case key, password, words }
    @State private var proof = Proof.key
    @State private var password = ""
    @State private var words = ""
    @State private var asking = false
    @State private var problem: String?
    private let policy = Policy.shared
    private var say: Policy.Delete { policy.delete }

    private var ready: Bool {
        switch proof {
        case .key: return true
        case .password: return !password.isEmpty
        case .words: return AppModel.words(words).count == 13
        }
    }

    var body: some View {
        Form {
            Section {
                ForEach(say.lines, id: \.self) { Text(policy.say($0, me: model.username)) }
                if model.computer != nil { Text(say.computer) }
                if let other = model.otherStays { Text(other) }
            }
            switch proof {
            case .key: EmptyView()
            case .password:
                Section("Your password now") { SecureField("Password now", text: $password) }
            case .words:
                Section {
                    WordsField(text: $words)
                } header: {
                    Text("Your 13 secret words")
                } footer: {
                    Text(WordsField.footer(words))
                }
            }
            Section {
                Button(role: .destructive) { asking = true } label: {
                    if model.deleting {
                        HStack(spacing: 8) { ProgressView(); Text(say.working) }
                    } else {
                        Text(say.button)
                    }
                }
                .disabled(!ready)
            } footer: {
                if let problem { Text(problem).font(.body).foregroundStyle(.red) }
            }
            Section {
                if proof != .password { Button(say.password) { use(.password) } }
                if proof != .words { Button(say.words) { use(.words) } }
            }
            .font(.footnote)
        }
        .disabled(model.deleting)
        .navigationTitle(say.title)
        .modifier(CoveredWhenAway())
        // The end of it must be seen here, as for a new password.
        .navigationBarBackButtonHidden(model.deleting)
        .toolbar(model.deleting ? .hidden : .automatic, for: .tabBar)
        .alert(say.ask, isPresented: $asking) {
            Button(say.confirm, role: .destructive) { Task { await delete() } }
            Button(say.cancel, role: .cancel) {}
        }
    }

    private func use(_ other: Proof) {
        proof = other
        problem = nil
    }

    private func delete() async {
        problem = nil
        do {
            switch proof {
            case .key: try await model.deleteAccount(with: .accountKey(key: try model.accountKey()))
            case .password: try await model.deleteAccount(with: .current(password: password))
            case .words: try await model.deleteAccount(with: .words(words: AppModel.words(words)))
            }
        } catch ClientError.DeviceLockChanged where proof == .key {
            // The key is gone, or there is no face or finger to use it with.
            use(.password)
        } catch ClientError.DeviceNotSecureEnough where proof == .key {
            use(.password)
        } catch {
            problem = AppModel.sayNotDeleted(error)
        }
    }
}

/// The server says that this account is deleted, and nobody asked on this
/// phone. Nothing goes until the person says so.
struct GoneView: View {
    @EnvironmentObject var model: AppModel
    private let say = Policy.shared.delete

    var body: some View {
        VStack(spacing: 16) {
            Text(say.gone).font(.title2.bold())
            Text(say.goneWhat)
            Button(say.clear, role: .destructive) { Task { await model.clearDeleted() } }
            BackToOther()
        }
        .multilineTextAlignment(.center)
        .padding()
    }
}

/// Over any screen, one after another: what a deletion came to, and that
/// somebody else asked for one.
struct Told: ViewModifier {
    @EnvironmentObject var model: AppModel
    private enum Line: Hashable { case told(String), asked(Bool) }
    private var next: Line? { model.told.map(Line.told) ?? model.asked.first.map(Line.asked) }
    @State private var line: Line?
    private let say = Policy.shared.delete

    func body(content: Self.Content) -> some View {
        content
            // A moment between two, or the second is not shown.
            .task(id: next) {
                line = nil
                try? await Task.sleep(nanoseconds: 400_000_000)
                if !Task.isCancelled { line = next }
            }
            .alert(title, isPresented: Binding(get: { line != nil }, set: { if !$0 { line = nil } }), presenting: line) { line in
                switch line {
                case .told: Button("OK") { model.toldSeen() }
                case let .asked(second):
                    Button(say.change) { Task { await model.askedSeen(second, change: true) } }
                    Button(say.later, role: .cancel) { Task { await model.askedSeen(second, change: false) } }
                }
            } message: { line in
                if case let .asked(second) = line {
                    Text([model.otherName(second), say.noticeWhat].compactMap { $0 }.joined(separator: "\n\n"))
                }
            }
    }

    private var title: String {
        switch line {
        case let .told(what): return what
        case .asked: return say.notice
        case nil: return ""
        }
    }
}
