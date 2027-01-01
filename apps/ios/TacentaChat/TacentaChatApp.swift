import SwiftUI
import UIKit

@main
struct TacentaChatApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(delegate.model)
                .task { await delegate.model.start() }
        }
        .onChange(of: scenePhase) { phase in
            switch phase {
            case .background: delegate.model.wentToBackground()
            case .active: delegate.model.cameToForeground()
            default: break
            }
        }
    }
}

/// Apple's push: the token, and the wake that says something waits. A wake
/// can start the app in the background with no screen, so the model lives
/// here rather than in a view.
final class AppDelegate: NSObject, UIApplicationDelegate {
    @MainActor let model = AppModel()

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
        Task { @MainActor in model.gotPushToken(hex) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        AppModel.log("no push token", error)
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        Task { @MainActor in
            await model.wake()
            completionHandler(.newData)
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel
    @State private var asking = false

    var body: some View {
        Group {
            if model.mustAgree { AgreeView() } else { screen }
        }
        .modifier(Told())
    }

    @ViewBuilder private var screen: some View {
        switch model.phase {
        case .starting:
            ProgressView()
        case .needsCode:
            JoinView()
        case .signedOut:
            StartView()
        case .signedIn:
            MainView()
        case .gone:
            GoneView()
        case let .failed(why):
            VStack(spacing: 16) {
                Text(why).multilineTextAlignment(.center)
                Button("Try again") { Task { await model.start() } }
                if model.refused {
                    Button("Start again on this phone") { asking = true }
                }
                BackToOther()
            }
            .padding()
            .alert("Start again on this phone?", isPresented: $asking) {
                Button("Start again", role: .destructive) { model.startAgain() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(AppModel.startAgainAsk)
            }
        }
    }
}

/// The three tabs: Chats, Friends, Me.
struct MainView: View {
    @EnvironmentObject var model: AppModel
    @State private var tab = 0
    /// Changes for each new chat, so that Friends starts at its list.
    @State private var newChats = 0
    /// Changes when "Change password" is to open: over Me's first screen.
    @State private var passwords = 0

    var body: some View {
        VStack(spacing: 0) {
            if model.waitsForRoom {
                Text(makeRoom).font(.footnote).foregroundStyle(.red).padding(8)
            }
            if model.copiesMissing {
                HStack(spacing: 12) {
                    Text(copiesMissingNote).font(.footnote).foregroundStyle(.secondary)
                    Button { model.setCopiesMissing(false) } label: {
                        Image(systemName: "xmark").padding(8).contentShape(Rectangle()).accessibilityLabel("Close")
                    }
                }
                .padding(.horizontal, 12)
            }
            TabView(selection: $tab) {
                NavigationStack { ChatsView { newChats += 1; tab = 1 } }
                    .id(model.deletions)
                    .tabItem { Label("Chats", systemImage: "message") }
                    .badge(model.unread())
                    .tag(0)
                NavigationStack { FriendsView() }
                    .id([newChats, model.deletions])
                    .tabItem { Label("Friends", systemImage: "person.2") }
                    .tag(1)
                NavigationStack { MeView(password: passwords > 0) }
                    .id(passwords)
                    .tabItem { Label("Me", systemImage: "person.crop.circle") }
                    .badge(model.backup == .due ? "!" : nil)
                    .tag(2)
            }
        }
        .onAppear { openPassword() }
        .onChange(of: model.changePassword) { _ in openPassword() }
    }

    private func openPassword() {
        guard model.changePassword else { return }
        model.changePassword = false
        passwords += 1
        tab = 2
    }
}
