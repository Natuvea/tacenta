// A ready-made `SecureStore` on the Keychain (decision 0078, anchor B).
//
// Hand-written, packaged beside the generated bindings. It keeps the two
// things the sealed path needs out of reach of whoever can rewrite the state
// file: a 32-byte wrapping key and a counter that only goes up. Both are
// generic-password items under one service name, readable after the first
// unlock and never synced or restored to another device.
import Foundation
import Security

/// The Keychain as a `SecureStore`.
///
/// Use one instance per account on the device, with the same `service` across
/// restarts, and pass it to `signIn` in a `KeepState`. A locked device
/// (before first unlock) is reported as `ClientError.StoreUnavailable`, which
/// means retry after unlock and keep the state file; any other Keychain
/// failure is `ClientError.State`.
///
/// One process at a time: the Keychain has no compare-and-swap, so two
/// processes bumping the same service could both write the same value. Within
/// a process the calls are serialised.
public final class KeychainSecureStore: SecureStore, @unchecked Sendable {
    private let service: String
    private let accessGroup: String?
    private let dataProtection: Bool
    private let lock = NSLock()

    private static let keyAccount = "state-wrap-key.v1"
    private static let counterAccount = "state-rollback-counter.v1"

    /// - Parameters:
    ///   - service: the Keychain service the two items live under; one per
    ///     account on the device, for example `"com.example.chat.alice"`.
    ///   - accessGroup: a Keychain access group to share the items with an
    ///     app extension, or `nil` for the app's own.
    ///   - dataProtection: on macOS, use the data-protection Keychain (needs
    ///     a signed app with a keychain-access-groups entitlement). Always on
    ///     for iOS.
    public init(service: String, accessGroup: String? = nil, dataProtection: Bool = false) {
        self.service = service
        self.accessGroup = accessGroup
        self.dataProtection = dataProtection
    }

    public func wrapKey() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        if let existing = try read(Self.keyAccount) {
            guard existing.count == 32 else {
                throw ClientError.State(reason: "the Keychain wrapping key is not 32 bytes")
            }
            return existing
        }
        var key = Data(count: 32)
        let status = key.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw ClientError.State(reason: "the system random source failed (\(status))")
        }
        // Add only: never overwrite a key another call stored meanwhile.
        switch add(Self.keyAccount, key) {
        case errSecSuccess:
            return key
        case errSecDuplicateItem:
            guard let stored = try read(Self.keyAccount), stored.count == 32 else {
                throw ClientError.State(reason: "the Keychain wrapping key could not be read back")
            }
            return stored
        case let status:
            throw failure("store the wrapping key", status)
        }
    }

    public func rollbackCounter() throws -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        return try readCounter()
    }

    public func bumpRollbackCounter() throws -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        let current = try readCounter()
        guard current < UInt64.max else {
            throw ClientError.State(reason: "the rollback counter is exhausted")
        }
        let next = current + 1
        try writeCounter(next)
        // Read it back: a counter that did not advance is refused by the
        // client, so report it here with the Keychain's own words.
        let held = try readCounter()
        guard held == next else {
            throw ClientError.State(reason: "the Keychain rollback counter did not advance")
        }
        return next
    }

    // MARK: - Keychain

    private func base(_ account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        #if os(macOS)
        if dataProtection { query[kSecUseDataProtectionKeychain as String] = true }
        #endif
        return query
    }

    private func read(_ account: String) throws -> Data? {
        var query = base(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let data = out as? Data else {
                throw ClientError.State(reason: "a Keychain item held no data")
            }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw failure("read", status)
        }
    }

    private func add(_ account: String, _ value: Data) -> OSStatus {
        var item = base(account)
        item[kSecValueData as String] = value
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil)
    }

    private func readCounter() throws -> UInt64 {
        guard let data = try read(Self.counterAccount) else { return 0 }
        guard data.count == 8 else {
            throw ClientError.State(reason: "the Keychain rollback counter is not 8 bytes")
        }
        return data.reduce(0) { ($0 << 8) | UInt64($1) }
    }

    private func writeCounter(_ value: UInt64) throws {
        let bytes = Data((0 ..< 8).reversed().map { UInt8(truncatingIfNeeded: value >> (8 * $0)) })
        // Update in place, adding only when absent: a delete-then-add would
        // leave no counter if the process died between them, and a missing
        // counter reads as zero.
        let status = SecItemUpdate(
            base(Self.counterAccount) as CFDictionary,
            [kSecValueData as String: bytes] as CFDictionary
        )
        switch status {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            let added = add(Self.counterAccount, bytes)
            guard added == errSecSuccess else { throw failure("store the rollback counter", added) }
        default:
            throw failure("update the rollback counter", status)
        }
    }

    private func failure(_ what: String, _ status: OSStatus) -> ClientError {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "status \(status)"
        if status == errSecInteractionNotAllowed {
            // Before first unlock, or a Keychain that needs the user.
            return ClientError.StoreUnavailable(reason: "the Keychain is locked: \(what): \(message)")
        }
        return ClientError.State(reason: "the Keychain refused to \(what): \(message)")
    }
}
