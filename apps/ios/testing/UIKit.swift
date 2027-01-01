import Foundation

// The little of UIKit that AppModel asks for, made up, so that the model
// runs on the Mac: `ModelTest` says whether the phone is locked or the app
// is in the background.

@MainActor public final class UIApplication {
    public enum State { case active, inactive, background }
    public static let shared = UIApplication()
    public var applicationState = State.active
    public var isProtectedDataAvailable = true
    /// Each time the app asked Apple for wakes (true) or for none (false).
    public private(set) var registrations: [Bool] = []
    public func registerForRemoteNotifications() { registrations.append(true) }
    public func unregisterForRemoteNotifications() { registrations.append(false) }
    public func beginBackgroundTask(withName: String?, expirationHandler: (() -> Void)?) -> UIBackgroundTaskIdentifier { .invalid }
    public func endBackgroundTask(_ id: UIBackgroundTaskIdentifier) {}
}

public enum UIBackgroundTaskIdentifier: Sendable { case invalid }

public final class UIImage {
    public init?(contentsOfFile: String) { nil }
}
