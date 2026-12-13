// The Kotlin form of a client's messages: the generated `Messages` as a
// `Flow`, so an app writes `client.messages().asFlow().collect { item -> ... }`.
// Hand-written, since UniFFI cannot emit a Flow; the conformance run
// compiles it too.
package uniffi.tacenta_ffi

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

/**
 * What arrives, one item at a time, in order, from the generated `next`. It
 * completes once the client is shut down; cancelling the collector ends it
 * too.
 */
fun Messages.asFlow(): Flow<Incoming> = flow<Incoming> {
    while (true) {
        val item = next() ?: break
        emit(item)
    }
}
