// Built with TACENTA_HARNESS=1, on bindings generated with the harness
// feature: the one call only the cross-language harness uses.
package com.tacenta.conformance

import uniffi.tacenta_ffi.Client

internal suspend fun awaitingReceipt(client: Client): Long = client.awaitingReceipt().toLong()
