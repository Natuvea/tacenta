import Foundation

// Notifications, made up as in UIKit.swift: what the person would be shown
// is only written down.

public struct UNAuthorizationOptions: OptionSet, Sendable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }
    public static let alert = Self(rawValue: 1), sound = Self(rawValue: 2), badge = Self(rawValue: 4)
}

public class UNNotificationContent {
    public var body = ""
    public var sound: UNNotificationSound?
    public var threadIdentifier = ""
    public init() {}
}
public final class UNMutableNotificationContent: UNNotificationContent {}
public enum UNNotificationSound { case `default` }

public final class UNNotificationRequest {
    public let identifier: String, content: UNNotificationContent
    public init(identifier: String, content: UNNotificationContent, trigger: Never?) {
        (self.identifier, self.content) = (identifier, content)
    }
}
public struct UNNotification { public let request: UNNotificationRequest }

public final class UNUserNotificationCenter: @unchecked Sendable {
    private static let one = UNUserNotificationCenter()
    public static func current() -> UNUserNotificationCenter { one }
    /// The alerts given so far.
    public private(set) var shown: [String] = []
    public func add(_ request: UNNotificationRequest) { shown.append(request.content.body) }
    public func requestAuthorization(options: UNAuthorizationOptions, completionHandler: (Bool, Error?) -> Void) {}
    public func getDeliveredNotifications(completionHandler: ([UNNotification]) -> Void) { completionHandler([]) }
    public func removeDeliveredNotifications(withIdentifiers ids: [String]) { removed += ids }
    public func removeAllDeliveredNotifications() { removedAll += 1 }
    public private(set) var removed: [String] = [], removedAll = 0
}
