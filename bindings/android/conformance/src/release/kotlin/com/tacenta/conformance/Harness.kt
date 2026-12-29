// The release bindings have no awaitingReceipt and no account key held in
// memory; the driver answers that they need a harness build (TACENTA_HARNESS=1).
package com.tacenta.conformance

import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.Tenant

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun awaitingReceipt(client: Client): Long =
    throw Refused("badCommand", "awaitingReceipt needs a harness build (TACENTA_HARNESS=1)")

@Suppress("UNUSED_PARAMETER")
internal fun accountKey(scalar: ByteArray): AccountSigner =
    throw Refused("badCommand", "the phone ops need a harness build (TACENTA_HARNESS=1)")

private fun noPhoneless(): Nothing =
    throw Refused("badCommand", "accounts without a phone need a harness build (TACENTA_HARNESS=1)")

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun signUpWithoutPhone(tenant: Tenant, username: String, password: String): Unit = noPhoneless()

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun signInWithoutPhone(tenant: Tenant, username: String, password: String, keep: KeepState? = null): Client =
    noPhoneless()

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun find(client: Client, username: String): String? = noPhoneless()

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun changePassword(client: Client, current: String, new: String): Unit = noPhoneless()

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun advanceClock(client: Client, minutes: ULong): Unit =
    throw Refused("badCommand", "advanceClock needs a harness build (TACENTA_HARNESS=1)")

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun publishNextList(client: Client, key: AccountSigner): Unit =
    throw Refused("badCommand", "publishNextList needs a harness build (TACENTA_HARNESS=1)")
