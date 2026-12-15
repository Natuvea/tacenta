// The Swift head's driver for the cross-language delivery harness
// (harness/PROTOCOL.md): one JSON command per line on standard input, one
// JSON reply per line on standard output, in order. `awaitingReceipt` needs
// the xcframework built with the harness feature and the TACENTA_HARNESS flag:
//
//   bash bindings/swift/build-xcframework.sh harness
//   swift build --product harness-driver -Xswiftc -DTACENTA_HARNESS
import Foundation
import Tacenta

setvbuf(stdout, nil, _IOLBF, 0)

struct Failure: Error {
    let kind: String
    let message: String
}

func bad(_ message: String) -> Failure { Failure(kind: "invalidArgument", message: message) }
/// A command the driver cannot read: told apart from the SDK's own
/// `invalidArgument`, so a refusal the harness expects is the SDK's.
func malformed(_ message: String) -> Failure { Failure(kind: "badCommand", message: message) }

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

func unhex(_ s: String) throws -> Data {
    guard s.count % 2 == 0 else { throw malformed("data is hex") }
    var out = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        guard let b = UInt8(s[i ..< j], radix: 16) else { throw malformed("data is hex") }
        out.append(b)
        i = j
    }
    return out
}

/// The protocol's content (PROTOCOL.md), passed on unchecked: every rule is
/// the SDK's to apply.
func contentIn(_ cmd: [String: Any]) throws -> Content {
    if let text = cmd["text"] as? String { return .text(text: text) }
    guard let c = cmd["content"] as? [String: Any] else { throw malformed("send takes text or content") }
    func string(_ name: String) throws -> String {
        guard let v = c[name] as? String else { throw malformed("\(name) is a string") }
        return v
    }
    func optional(_ name: String) -> String? { c[name] as? String }
    func number(_ name: String) throws -> NSNumber {
        guard let v = c[name] as? NSNumber else { throw malformed("\(name) is a number") }
        return v
    }
    switch c["kind"] as? String {
    case "text": return .text(text: try string("text"))
    case "location":
        return .location(
            latitude: try number("latitude").doubleValue,
            longitude: try number("longitude").doubleValue,
            accuracyMeters: (c["accuracyMeters"] as? NSNumber)?.uint32Value,
            label: optional("label"))
    case "paymentRequest":
        return .paymentRequest(
            amount: try number("amount").uint64Value, currency: try string("currency"),
            memo: optional("memo"), reference: optional("reference"))
    case "custom": return .custom(name: try string("name"), data: try unhex(try string("data")))
    case "unsupported": return .unsupported
    default: throw malformed("send takes text or content")
    }
}

func contentOut(_ content: Content) -> [String: Any] {
    switch content {
    case let .text(text): return ["kind": "text", "text": text]
    case let .location(latitude, longitude, accuracyMeters, label):
        return ["kind": "location", "latitude": latitude, "longitude": longitude,
                "accuracyMeters": accuracyMeters.map { $0 as Any } ?? NSNull(), "label": label ?? NSNull()]
    case let .paymentRequest(amount, currency, memo, reference):
        return ["kind": "paymentRequest", "amount": amount, "currency": currency,
                "memo": memo ?? NSNull(), "reference": reference ?? NSNull()]
    case let .custom(name, data): return ["kind": "custom", "name": name, "data": hex(data)]
    case .unsupported: return ["kind": "unsupported"]
    }
}

/// The error's kind as the other heads spell it: `NotFound(reason:)` -> notFound.
func kind(of error: Error) -> Failure {
    if let f = error as? Failure { return f }
    if let e = error as? ClientError {
        let name = String(String(describing: e).split(separator: "(")[0])
        return Failure(kind: name.prefix(1).lowercased() + name.dropFirst(), message: "\(e)")
    }
    return Failure(kind: "internal", message: "\(error)")
}

/// The protocol's test store: the key and the counter in one file, which
/// outlives the driver as a keychain outlives an app.
final class FileStore: SecureStore, @unchecked Sendable {
    private let lock = NSLock()
    private let url: URL

    init(path: String) throws {
        url = URL(fileURLWithPath: path)
        if !FileManager.default.fileExists(atPath: path) {
            try write(key: Data((0 ..< 32).map { _ in UInt8.random(in: 0 ... 255) }), counter: 0)
        }
    }

    private func read() throws -> (Data, UInt64) {
        let bytes = try Data(contentsOf: url)
        guard bytes.count >= 40 else { throw ClientError.State(reason: "the store file is short") }
        let counter = bytes[32 ..< 40].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        return (bytes.prefix(32), counter)
    }

    private func write(key: Data, counter: UInt64) throws {
        var bytes = key
        for shift in stride(from: 56, through: 0, by: -8) { bytes.append(UInt8((counter >> UInt64(shift)) & 0xff)) }
        let tmp = url.appendingPathExtension("tmp")
        try bytes.write(to: tmp)
        _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
    }

    func wrapKey() throws -> Data { try read().0 }
    func rollbackCounter() throws -> UInt64 { try read().1 }
    func bumpRollbackCounter() throws -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        let (key, counter) = try read()
        try write(key: key, counter: counter + 1)
        return counter + 1
    }
}

func show(_ a: Address) -> String { "\(a.user)/\(a.device)" }

func parse(_ s: String) throws -> Address {
    guard let slash = s.lastIndex(of: "/"), let device = UInt32(s[s.index(after: slash)...]) else {
        throw bad("an address is user/device")
    }
    return Address(user: String(s[..<slash]), device: device)
}

/// The call's result, or nil if `timeoutMs` passes first. The call is left
/// running either way (a task group would wait for it).
func firstOf(_ task: Task<Incoming?, Error>, timeoutMs: Int) async -> Result<Incoming?, Error>? {
    final class Once: @unchecked Sendable {
        private let lock = NSLock()
        private var done = false
        func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
    }
    let once = Once()
    return await withCheckedContinuation { (k: CheckedContinuation<Result<Incoming?, Error>?, Never>) in
        Task {
            let r = await task.result
            if once.claim() { k.resume(returning: r) }
        }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(timeoutMs) * 1_000_000)
            if once.claim() { k.resume(returning: nil) }
        }
    }
}

var tenant: Tenant?
var clients: [String: Client] = [:]
var streams: [String: Messages] = [:]
var pending: [String: Task<Incoming?, Error>] = [:]

func str(_ cmd: [String: Any], _ name: String) throws -> String {
    guard let v = cmd[name] as? String else { throw bad("missing field \(name)") }
    return v
}

@MainActor func client(_ cmd: [String: Any]) throws -> Client {
    let id = try str(cmd, "id")
    guard let c = clients[id] else { throw bad("no client \(id)") }
    return c
}

@MainActor func connected() throws -> Tenant {
    guard let t = tenant else { throw bad("not connected") }
    return t
}

@MainActor func forget(_ id: String) async {
    pending.removeValue(forKey: id)
    streams.removeValue(forKey: id)
    if let c = clients.removeValue(forKey: id) { await c.shutdown() }
}

@MainActor func run(_ cmd: [String: Any]) async throws -> [String: Any] {
    switch try str(cmd, "op") {
    case "connect":
        tenant = try await Tenant.connect(apiKey: try str(cmd, "apiKey"), server: try str(cmd, "server"))
        return [:]
    case "signUp":
        try await connected().signUp(username: try str(cmd, "user"), password: try str(cmd, "password"))
        return [:]
    case "signIn":
        let id = try str(cmd, "id")
        await forget(id)
        var keep: KeepState?
        if let k = cmd["keep"] as? [String: Any] {
            keep = KeepState(sink: fileStateSink(path: try str(k, "path")), store: try FileStore(path: try str(k, "store")))
        }
        let c = try await connected().signIn(username: try str(cmd, "user"), password: try str(cmd, "password"), keep: keep)
        clients[id] = c
        streams[id] = c.messages()
        return ["address": show(c.address())]
    case "find":
        let found = try await client(cmd).find(username: try str(cmd, "user"))
        return ["address": found.map(show) ?? NSNull()]
    case "send":
        let sent = try await client(cmd).send(to: try parse(try str(cmd, "to")), content: try contentIn(cmd))
        return ["sent": sent]
    case "next":
        let id = try str(cmd, "id")
        _ = try client(cmd)
        guard let stream = streams[id] else { throw bad("no stream \(id)") }
        let ms = (cmd["timeoutMs"] as? Int) ?? 1000
        // One call in flight per client, kept across timeouts so what it
        // takes is handed to the next call rather than lost.
        let task = pending[id] ?? Task { try await stream.next() }
        pending[id] = task
        guard let result = await firstOf(task, timeoutMs: ms) else { return ["item": NSNull()] }
        pending.removeValue(forKey: id)
        switch try result.get() {
        case nil:
            return ["item": NSNull()]
        case let .message(from, content, messageId):
            var text: Any = NSNull()
            if case let .text(t) = content { text = t }
            return ["item": ["kind": "message", "from": show(from), "id": messageId,
                             "content": contentOut(content), "text": text]]
        case let .unreadable(from):
            return ["item": ["kind": "unreadable", "from": show(from)]]
        case let .delivered(to, sentId):
            return ["item": ["kind": "delivered", "to": show(to), "id": sentId]]
        case .sessionsReset:
            return ["item": ["kind": "sessionsReset"]]
        }
    case "awaitingReceipt":
        #if TACENTA_HARNESS
        return ["count": Int(try await client(cmd).awaitingReceipt())]
        #else
        throw malformed("awaitingReceipt needs a harness build (-Xswiftc -DTACENTA_HARNESS)")
        #endif
    case "shutdown":
        await forget(try str(cmd, "id"))
        return [:]
    case let other:
        throw bad("unknown op \(other)")
    }
}

func reply(_ object: [String: Any]) {
    let data = (try? JSONSerialization.data(withJSONObject: object)) ?? Data("{\"ok\":false,\"kind\":\"internal\"}".utf8)
    FileHandle.standardOutput.write(data + Data("\n".utf8))
}

for try await line in FileHandle.standardInput.bytes.lines {
    guard let data = line.data(using: .utf8),
          let cmd = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
        reply(["ok": false, "kind": "invalidArgument", "message": "not a JSON object"])
        continue
    }
    do {
        var out = try await run(cmd)
        out["ok"] = true
        reply(out)
    } catch {
        let f = kind(of: error)
        reply(["ok": false, "kind": f.kind, "message": f.message])
    }
}
