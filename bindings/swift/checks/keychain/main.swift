// Drives KeychainSecureStore against the real Keychain of the machine it runs
// on: the key is stable across instances, the counter starts at zero, only
// goes up and survives a new instance, and a corrupted counter is refused.
// Cleans up its own items. Not a test target: it needs a usable Keychain
// (an unlocked login session on macOS), which CI runners may not have.
//
//   swift run keychain-check
import Foundation
import Security
import Tacenta

func check(_ ok: Bool, _ what: String) {
    if !ok { print("FAIL \(what)"); exit(1) }
    print("ok   \(what)")
}

func remove(_ service: String) {
    SecItemDelete([kSecClass as String: kSecClassGenericPassword,
                   kSecAttrService as String: service] as CFDictionary)
}

let service = "com.tacenta.keychain-check.\(UInt32.random(in: 0 ..< .max))"
defer { remove(service) }
do {
    let store = KeychainSecureStore(service: service)
    let key = try store.wrapKey()
    check(key.count == 32, "the wrapping key is 32 bytes")
    check(try store.wrapKey() == key, "the wrapping key is stable")
    check(try KeychainSecureStore(service: service).wrapKey() == key, "a new instance reads the same key")
    check(try KeychainSecureStore(service: service + ".other").wrapKey() != key, "another service has its own key")
    remove(service + ".other")

    check(try store.rollbackCounter() == 0, "the counter starts at zero")
    check(try store.bumpRollbackCounter() == 1, "a bump returns 1")
    check(try store.bumpRollbackCounter() == 2, "a second bump returns 2")
    check(try KeychainSecureStore(service: service).rollbackCounter() == 2, "a new instance reads 2")

    // A counter that is not 8 bytes is refused, not read as zero.
    SecItemUpdate([kSecClass as String: kSecClassGenericPassword,
                   kSecAttrService as String: service,
                   kSecAttrAccount as String: "state-rollback-counter.v1"] as CFDictionary,
                  [kSecValueData as String: Data([1, 2, 3])] as CFDictionary)
    var refused = false
    do { _ = try store.rollbackCounter() } catch ClientError.State { refused = true }
    check(refused, "a malformed counter is refused as State")
    print("PASS")
} catch {
    print("FAIL \(error)")
    exit(1)
}
