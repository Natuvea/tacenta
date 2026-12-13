// The release bindings have no awaitingReceipt; the driver answers that it
// needs a harness build (TACENTA_HARNESS=1).
package com.tacenta.conformance

import uniffi.tacenta_ffi.Client

@Suppress("UNUSED_PARAMETER", "RedundantSuspendModifier")
internal suspend fun awaitingReceipt(client: Client): Long =
    throw Refused("badCommand", "awaitingReceipt needs a harness build (TACENTA_HARNESS=1)")
