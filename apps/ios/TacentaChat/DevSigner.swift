import CryptoKit
import Foundation
import Tacenta

#if targetEnvironment(simulator)
/// The simulator has no security chip, so a simulator build signs with a
/// key held in software, kept in the simulator's defaults. Compiled only for
/// the simulator: a phone build has no such type and always uses the Secure
/// Enclave. Never a model for a real app.
final class SimulatorAccountSigner: AccountSigner, @unchecked Sendable {
    private let key: P256.Signing.PrivateKey

    private init(key: P256.Signing.PrivateKey) { self.key = key }

    private static func slot(_ tag: String) -> String { "simulator-account-key.\(tag)" }

    /// Refuses a second key under one name, as the Secure Enclave does.
    static func create(tag: String) throws -> SimulatorAccountSigner {
        guard UserDefaults.standard.data(forKey: slot(tag)) == nil else {
            throw ClientError.InvalidArgument(reason: "an account key already exists under \(tag); load it")
        }
        let key = P256.Signing.PrivateKey()
        UserDefaults.standard.set(key.rawRepresentation, forKey: slot(tag))
        return SimulatorAccountSigner(key: key)
    }

    static func load(tag: String) throws -> SimulatorAccountSigner {
        guard let raw = UserDefaults.standard.data(forKey: slot(tag)) else {
            throw ClientError.DeviceLockChanged(reason: "the key is gone")
        }
        return SimulatorAccountSigner(key: try P256.Signing.PrivateKey(rawRepresentation: raw))
    }

    func publicKey() -> Data { key.publicKey.compressedRepresentation }

    func sign(message: Data) throws -> Data { try key.signature(for: message).derRepresentation }
}
#endif

/// The account key: in the Secure Enclave on a phone, behind Face ID.
enum AccountKey {
    static func tag(_ username: String) -> String { "com.natuvea.tacenta.chat.account-key.\(username)" }
    static let prompt = "Confirm it is you"

    static func create(_ username: String) throws -> AccountSigner {
        #if targetEnvironment(simulator)
        return try SimulatorAccountSigner.create(tag: tag(username))
        #else
        return try SecureEnclaveAccountSigner.create(tag: tag(username), prompt: prompt)
        #endif
    }

    static func load(_ username: String) throws -> AccountSigner {
        #if targetEnvironment(simulator)
        return try SimulatorAccountSigner.load(tag: tag(username))
        #else
        return try SecureEnclaveAccountSigner.load(tag: tag(username), prompt: prompt)
        #endif
    }
}
