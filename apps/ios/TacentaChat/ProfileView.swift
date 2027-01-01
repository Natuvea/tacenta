import SwiftUI
import Tacenta

/// A friend's picture and name, and how they were checked.
struct FriendHeader: View {
    @EnvironmentObject var model: AppModel
    let user: String

    var body: some View {
        HStack(spacing: 14) {
            Avatar(name: displayName(user), size: 60)
            VStack(alignment: .leading, spacing: 2) {
                Text(displayName(user)).font(.title3.bold())
                Text(model.friends.first { $0.user == user }.map(checkedLine) ?? "Not checked yet")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 6)
    }
}

/// One friend: who they are, and what to do with them.
struct ProfileView: View {
    @EnvironmentObject var model: AppModel
    let user: String
    /// Opened from their chat, which is the way back.
    var fromChat = false
    @State private var checking = false
    @State private var settings = false

    var body: some View {
        List {
            Section { FriendHeader(user: user) }
            if !fromChat {
                Section { NavigationLink("Messages") { ChatView(user: user) } }
            }
            if !model.isBlocked(user) {
                Section { Button("Scan codes again") { checking = true } }
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.hidden, for: .tabBar)
        .toolbar {
            Button { settings = true } label: {
                Image(systemName: "ellipsis").accessibilityLabel("Friend settings")
            }
        }
        .navigationDestination(isPresented: $settings) { FriendSettingsView(user: user) }
        .sheet(isPresented: $checking) { AddFriendView(name: displayName(user)) }
    }
}

/// Blocking, reporting and deleting one friend.
struct FriendSettingsView: View {
    @EnvironmentObject var model: AppModel
    let user: String
    @State private var blocking = false
    @State private var deleting = false
    @State private var problem: String?
    private let policy = Policy.shared

    private var name: String { displayName(user) }
    private var isFriend: Bool { model.friends.contains { $0.user == user } }

    var body: some View {
        List {
            if isFriend {
                Section {
                    Toggle(policy.block.block, isOn: Binding(
                        get: { model.isBlocked(user) },
                        set: { on in if on { blocking = true } else { act { try await model.setBlocked(user, false) } } }))
                }
            }
            Section { NavigationLink(policy.report.open) { ReportView(user: user) } }
            if isFriend {
                Section {
                    Button(policy.remove.remove, role: .destructive) { deleting = true }
                        .frame(maxWidth: .infinity)
                }
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle("Settings")
        .navigationBarTitleDisplayMode(.inline)
        .alert(policy.say(policy.block.ask, name), isPresented: $blocking) {
            Button(policy.block.block, role: .destructive) { act { try await model.setBlocked(user, true) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(policy.say(policy.block.what, name))
        }
        .alert(policy.say(policy.remove.ask, name), isPresented: $deleting) {
            Button(policy.remove.button, role: .destructive) {
                act { try await model.deleteFriend(user) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(policy.say(policy.remove.what, name))
        }
    }

    private func act(_ work: @escaping () async throws -> Void) {
        Task {
            do {
                try await work()
                problem = nil
            } catch {
                problem = AppModel.say(error)
            }
        }
    }
}
