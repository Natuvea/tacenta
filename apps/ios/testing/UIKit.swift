import Foundation

// The little of UIKit that AppModel asks for, made up, so that the model
// runs on the Mac: `ModelTest` says whether the phone is locked or the app
// is in the background.

@MainActor public final class UIApplication {
    public enum State { case active, inactive, background }
    public static let shared = UIApplication()
    public var applicationState = State.active
    public var isProtectedDataAvailable = true
    public func registerForRemoteNotifications() {}
    public func unregisterForRemoteNotifications() {}
    public func beginBackgroundTask(withName: String?, expirationHandler: (() -> Void)?) -> UIBackgroundTaskIdentifier { .invalid }
    public func endBackgroundTask(_ id: UIBackgroundTaskIdentifier) {}
}

public enum UIBackgroundTaskIdentifier: Sendable { case invalid }

public final class UIImage {
    public init?(contentsOfFile: String) { nil }
}
