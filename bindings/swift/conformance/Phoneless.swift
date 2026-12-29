// Accounts with no phone are test-only since increment 17 (decision 0162):
// the bindings built with the harness feature have them, and the
// conversation runs on that build (`build-xcframework.sh harness`,
// `swift build --product conformance -Xswiftc -DTACENTA_HARNESS`). A release
// build compiles and answers that it needs a harness build.
import Foundation
import Tacenta

#if TACENTA_HARNESS
func signUpWithoutPhone(_ tenant: Tenant, _ username: String, _ password: String) async throws {
    try await tenant.signUpWithoutPhone(username: username, password: password)
}

func signInWithoutPhone(_ tenant: Tenant, _ username: String, _ password: String, keep: KeepState? = nil) async throws -> Client {
    try await tenant.signInWithoutPhone(username: username, password: password, keep: keep)
}

func find(_ client: Client, _ username: String) async throws -> String? {
    try await client.find(username: username)
}

func changePassword(_ client: Client, current: String, new: String) async throws {
    try await client.changePassword(current: current, new: new)
}
#else
struct NeedsHarness: Error, CustomStringConvertible {
    let description = "accounts without a phone need a harness build (-Xswiftc -DTACENTA_HARNESS)"
}

func signUpWithoutPhone(_ tenant: Tenant, _ username: String, _ password: String) async throws {
    throw NeedsHarness()
}

func signInWithoutPhone(_ tenant: Tenant, _ username: String, _ password: String, keep: KeepState? = nil) async throws -> Client {
    throw NeedsHarness()
}

func find(_ client: Client, _ username: String) async throws -> String? {
    throw NeedsHarness()
}

func changePassword(_ client: Client, current: String, new: String) async throws {
    throw NeedsHarness()
}
#endif
