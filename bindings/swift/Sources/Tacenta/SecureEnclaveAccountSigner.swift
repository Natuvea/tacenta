// The account key in the Secure Enclave.
//
// Hand-written, packaged beside the generated bindings. The key is a P-256
// key made inside the Secure Enclave. It signs only after the owner's face or
// finger, with no passcode fallback, and only while the enrolled faces or
// fingers are the ones it was made under: adding or removing one ends it for
// good (`.biometryCurrentSet`). The private key never leaves the chip.
import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// The `reason` of `ClientError.DeviceNotSecureEnough` on a phone, one of two.
public enum DeviceNotSecureEnoughReason {
    /// The device has no Secure Enclave.
    public static let noSecureHardware = "no-secure-hardware"
    /// No face or finger is set up, or the app may not use Face ID. Ask the
    /// person to turn it on in Settings.
    public static let noStrongBiometrics = "no-strong-biometrics"
}

/// The account key in this device's Secure Enclave, as an `AccountSigner`.
///
/// At sign-up, `create(tag:prompt:)` makes the key; pass it to
/// `signUp`. On later launches, `load(tag:prompt:)` finds it again for
/// `resumeSignUp` and later list signatures, under the same tag on every
/// launch. Moving or recovering an account to this device makes a new key:
/// give each try a new tag, and remember the tag of the one that succeeded.
///
/// `create` throws `ClientError.DeviceNotSecureEnough`, with a
/// `DeviceNotSecureEnoughReason`, if this phone can't keep the key the way it
/// is now. `load` and `sign` throw `ClientError.DeviceLockChanged` if the
/// faces, fingers or passcode changed and ended the key: the 13 words bring
/// the account back. `sign` throws `ClientError.StoreUnavailable` if the
/// person cancels the prompt (they can try again).
///
/// On macOS the key lives in the data-protection Keychain, so the app must be
/// signed with a keychain-access-groups entitlement.
public final class SecureEnclaveAccountSigner: AccountSigner, @unchecked Sendable {
    private let tag: String
    private let prompt: String
    private let compressedKey: Data
    private let domainAtSignUp: Data?

    private static let domainAccount = "biometry-domain.v1"

    private init(tag: String, prompt: String, compressedKey: Data, domainAtSignUp: Data?) {
        self.tag = tag
        self.prompt = prompt
        self.compressedKey = compressedKey
        self.domainAtSignUp = domainAtSignUp
    }

    /// Makes the account key at sign-up. Refused, as `InvalidArgument`, if
    /// a key already exists under `tag`: load that one instead.
    ///
    /// - Parameters:
    ///   - tag: names the key in the Keychain, for example
    ///     `"com.example.chat.account-key"`.
    ///   - prompt: the line the system shows under the face or finger
    ///     prompt, for example `"Confirm it is you"`.
    public static func create(tag: String, prompt: String) throws -> SecureEnclaveAccountSigner {
        let domain = try AccountKeyRules.enrolmentToCreate(hasChip: SecureEnclave.isAvailable, now: enrolment())
        if try findKey(tag: tag, context: nil) != nil {
            throw ClientError.InvalidArgument(reason: "an account key already exists under \(tag); load it")
        }

        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else {
            throw ClientError.State(reason: "the key's access rule could not be made: \(describe(error))")
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain as String: true,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw ClientError.State(reason: "the Secure Enclave did not make a key: \(describe(error))")
        }
        // The enrolled faces or fingers the key was made under, to tell a
        // changed lock from a cancelled prompt later. Without it the key
        // could not be told apart, so a failure here removes the key.
        let stored = storeDomain(tag: tag, domain)
        guard stored == errSecSuccess else {
            deleteKey(tag: tag)
            throw ClientError.State(reason: "the key's record could not be kept (status \(stored))")
        }
        guard let compressed = publicKey(of: key) else {
            deleteKey(tag: tag)
            throw ClientError.State(reason: "the Secure Enclave key's public half is not a P-256 point")
        }
        return SecureEnclaveAccountSigner(tag: tag, prompt: prompt, compressedKey: compressed, domainAtSignUp: domain)
    }

    /// Finds the account key this device signed up with. A key that is not
    /// there is `DeviceLockChanged`: iOS does not say whether a changed
    /// passcode took it, or no key was ever made under `tag`.
    public static func load(tag: String, prompt: String) throws -> SecureEnclaveAccountSigner {
        // Only a missing key is refused here: whether the key still signs
        // is the chip's to say, at the first signature. A record that
        // differs is not trusted to refuse on its own.
        let key = try findKey(tag: tag, context: nil)
        // The passcode was removed, which takes the key with it.
        guard let key else {
            throw ClientError.DeviceLockChanged(
                reason: "the faces, fingers or passcode changed, or no key was ever made under this tag")
        }
        guard let compressed = publicKey(of: key) else {
            throw ClientError.State(reason: "the Secure Enclave key's public half is not a P-256 point")
        }
        return SecureEnclaveAccountSigner(
            tag: tag, prompt: prompt, compressedKey: compressed, domainAtSignUp: try readDomain(tag: tag)
        )
    }

    public func publicKey() -> Data {
        compressedKey
    }

    /// Shows the face or finger prompt and signs. Called on the SDK's own
    /// threads, never the main one, so the wait for the person is fine.
    public func sign(message: Data) throws -> Data {
        let context = LAContext()
        context.localizedReason = prompt
        guard let key = try Self.findKey(tag: tag, context: context) else {
            throw AccountKeyRules.lockChanged
        }
        var error: Unmanaged<CFError>?
        if let signature = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error
        ) {
            return signature as Data
        }
        let failure = error?.takeRetainedValue()
        throw AccountKeyRules.signFailure(
            cancelled: failure.map(Self.isCancel) ?? false,
            domainAtSignUp: domainAtSignUp,
            now: Self.enrolment(),
            detail: failure.map { CFErrorCopyDescription($0) as String } ?? "no detail"
        )
    }

    // MARK: - The platform

    private static func enrolment() -> AccountKeyRules.Enrolment {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return AccountKeyRules.enrolment(laCode: error?.domain == LAErrorDomain ? error?.code : nil)
        }
        return enrolmentFingerprint(context).map { .enrolled($0) } ?? .unknown
    }

    /// Always the same API, so a record made on one system version compares
    /// with one read on the next. Deprecated in iOS 18 and macOS 15 in favour
    /// of `domainState.biometry.stateHash`, which is not documented to give
    /// the same bytes; moving would need both kept for phones already signed
    /// up.
    @available(iOS, deprecated: 18.0)
    @available(macOS, deprecated: 15.0)
    private static func enrolmentFingerprint(_ context: LAContext) -> Data? {
        context.evaluatedPolicyDomainState
    }

    private static func isCancel(_ error: CFError) -> Bool {
        let domain = CFErrorGetDomain(error) as String
        let code = CFErrorGetCode(error)
        if domain == LAErrorDomain {
            return [LAError.userCancel, .systemCancel, .appCancel, .userFallback]
                .map(\.rawValue).contains(code)
        }
        return domain == NSOSStatusErrorDomain && code == Int(errSecUserCanceled)
    }

    private static func findKey(tag: String, context: LAContext?) throws -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecUseDataProtectionKeychain as String: true,
            kSecReturnRef as String: true,
        ]
        if let context { query[kSecUseAuthenticationContext as String] = context }
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let out, CFGetTypeID(out) == SecKeyGetTypeID() else {
                throw ClientError.State(reason: "the Keychain returned something other than a key")
            }
            return (out as! SecKey)
        case errSecItemNotFound:
            return nil
        default:
            throw AccountKeyRules.keychainRefusal(status, to: "find the account key")
        }
    }

    private static func deleteKey(tag: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecUseDataProtectionKeychain as String: true,
        ]
        SecItemDelete(query as CFDictionary)
    }

    private static func domainQuery(tag: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: tag,
            kSecAttrAccount as String: domainAccount,
            kSecAttrSynchronizable as String: false,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private static func storeDomain(tag: String, _ domain: Data) -> OSStatus {
        SecItemDelete(domainQuery(tag: tag) as CFDictionary)
        var item = domainQuery(tag: tag)
        item[kSecValueData as String] = domain
        // Gone with the passcode, as the key is.
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil)
    }

    private static func readDomain(tag: String) throws -> Data? {
        var query = domainQuery(tag: tag)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess: return out as? Data
        case errSecItemNotFound: return nil
        default:
            throw AccountKeyRules.keychainRefusal(status, to: "read the key's record")
        }
    }

    private static func publicKey(of key: SecKey) -> Data? {
        guard let pub = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(pub, nil) as Data?
        else { return nil }
        return AccountKeyRules.compressed(raw)
    }

    private static func describe(_ error: Unmanaged<CFError>?) -> String {
        guard let error = error?.takeRetainedValue() else { return "no detail" }
        return CFErrorCopyDescription(error) as String
    }
}

/// The decisions, apart from the chip, so tests can drive every case.
enum AccountKeyRules {
    /// The faces or fingers this phone takes now.
    enum Enrolment: Equatable {
        /// Some, as the system sums them up: other ones, another value.
        case enrolled(Data)
        /// None is set up, or the passcode is off.
        case none
        /// The app may not use them, or the phone has no reader.
        case notAllowed
        /// The system does not say now, as after too many wrong tries.
        case unknown
    }

    static let lockChanged = ClientError.DeviceLockChanged(reason: "the faces, fingers or passcode changed")

    /// A locked phone, before its first unlock say, is no reason to give the
    /// key up: it can be found later.
    static func keychainRefusal(_ status: OSStatus, to what: String) -> ClientError {
        status == errSecInteractionNotAllowed
            ? .StoreUnavailable(reason: "the Keychain is locked")
            : .State(reason: "the Keychain refused to \(what) (status \(status))")
    }

    /// What a refusal to look at the faces or fingers says, from its
    /// `LAError` code.
    static func enrolment(laCode: Int?) -> Enrolment {
        switch laCode {
        case LAError.biometryNotEnrolled.rawValue, LAError.passcodeNotSet.rawValue: return .none
        case LAError.biometryNotAvailable.rawValue: return .notAllowed
        default: return .unknown
        }
    }

    /// The faces or fingers to make a key under at sign-up; throws if no key
    /// can be made.
    static func enrolmentToCreate(hasChip: Bool, now: Enrolment) throws -> Data {
        if !hasChip { throw ClientError.DeviceNotSecureEnough(reason: DeviceNotSecureEnoughReason.noSecureHardware) }
        switch now {
        case let .enrolled(domain): return domain
        case .none, .notAllowed:
            throw ClientError.DeviceNotSecureEnough(reason: DeviceNotSecureEnoughReason.noStrongBiometrics)
        case .unknown:
            throw ClientError.StoreUnavailable(reason: "the face or finger check can't be used right now")
        }
    }

    /// What a signature that did not come means for the person. A cancel is
    /// a cancel: they can try again. Otherwise, if the faces or fingers
    /// differ from the ones the key was made under, or none are left, the
    /// chip has ended the key: final. An app that may no longer use Face ID
    /// has a good key and a setting to turn on. Anything else can be tried
    /// again, so nobody is sent to their recovery words without need.
    static func signFailure(cancelled: Bool, domainAtSignUp: Data?, now: Enrolment, detail: String) -> ClientError {
        if cancelled {
            return .StoreUnavailable(reason: "the face or finger prompt was cancelled")
        }
        switch now {
        case .none: return lockChanged
        case let .enrolled(domain) where domainAtSignUp != nil && domain != domainAtSignUp: return lockChanged
        case .notAllowed:
            return .DeviceNotSecureEnough(reason: DeviceNotSecureEnoughReason.noStrongBiometrics)
        case .enrolled, .unknown: break
        }
        return .StoreUnavailable(reason: "the Secure Enclave did not sign: \(detail)")
    }

    /// The 33-byte compressed form of an uncompressed P-256 point
    /// (`04 || x || y`), or `nil` if `raw` is not one.
    static func compressed(_ raw: Data) -> Data? {
        let bytes = [UInt8](raw)
        guard bytes.count == 65, bytes[0] == 0x04 else { return nil }
        let prefix: UInt8 = (bytes[64] & 1) == 0 ? 0x02 : 0x03
        return Data([prefix] + bytes[1 ... 32])
    }
}
