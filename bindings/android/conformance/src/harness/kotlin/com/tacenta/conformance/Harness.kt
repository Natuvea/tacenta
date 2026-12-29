// Built with TACENTA_HARNESS=1, on bindings generated with the harness
// feature: the calls only the cross-language harness uses.
package com.tacenta.conformance

import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.Tenant
import uniffi.tacenta_ffi.softwareAccountSigner

internal suspend fun awaitingReceipt(client: Client): Long = client.awaitingReceipt().toLong()

/** An account key held in memory (decision 0162); a release has none. */
internal fun accountKey(scalar: ByteArray): AccountSigner = softwareAccountSigner(scalar)

/** Accounts with no phone (increment 17: test-only), for the conversation and the driver. */
internal suspend fun signUpWithoutPhone(tenant: Tenant, username: String, password: String) =
    tenant.signUpWithoutPhone(username, password)

internal suspend fun signInWithoutPhone(tenant: Tenant, username: String, password: String, keep: KeepState? = null): Client =
    tenant.signInWithoutPhone(username, password, keep)

internal suspend fun find(client: Client, username: String): String? = client.find(username)

internal suspend fun changePassword(client: Client, current: String, new: String) = client.changePassword(current, new)

internal suspend fun advanceClock(client: Client, minutes: ULong) = client.advanceClock(minutes)

internal suspend fun publishNextList(client: Client, key: AccountSigner) = client.publishNextList(key)
