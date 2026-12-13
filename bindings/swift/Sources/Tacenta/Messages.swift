// The Swift form of a client's messages: the generated `Messages` as an
// `AsyncSequence`, so an app writes
// `for try await item in client.messages() { ... }`. Hand-written, since
// UniFFI cannot emit the conformance; build-xcframework.sh ships it beside
// the generated Tacenta.swift and CI type-checks the two together.

extension Messages: AsyncSequence {
    public typealias Element = Incoming

    public struct AsyncIterator: AsyncIteratorProtocol {
        let messages: Messages

        /// The next item, waiting for it; nil once the client is shut down,
        /// which ends the loop.
        public mutating func next() async throws -> Incoming? {
            try await messages.next()
        }
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(messages: self)
    }
}
