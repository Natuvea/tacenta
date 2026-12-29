// A minimal command-line app that consumes the Tacenta Swift SDK exactly
// as a real app would: sign this Mac in for the person's phone to add,
// then send an end-to-end encrypted message to someone they checked on the
// phone, and wait for a reply.
//
// The account is the phone's, made in the Tacenta app; the password is the
// one the person set there for their computer (decision 0162).
//
//     swift run quickstart tct_your_key_here alice "her computer password"
//
// Against a local gateway, connect with `Tenant.connect(apiKey:server:)`,
// the server named as `127.0.0.1:PORT`. The state is kept in
// quickstart.state, sealed under a key the Mac's Secure Enclave keeps and
// uses only with your finger on Touch ID, so the next run is the same Mac
// and needs no scan (decision 0162: a computer stays signed in only under
// its chip). A Mac without Touch ID keeps nothing: each run is added again.
import Foundation
import Tacenta

let args = CommandLine.arguments
guard args.count == 4 else {
    print("usage: quickstart <tenant-api-key> <username> <computer password>")
    exit(1)
}

do {
    // One handle per tenant: it discovers the services from the server's
    // document, so no host or port appears here (decision record 0090).
    let tenant = try await Tenant.connect(apiKey: args[1])

    let client: Client
    let keep = try keepUnderTouchId(username: args[2])
    switch try await tenant.signInComputer(username: args[2], password: args[3], keep: keep) {
    case let .ready(c):
        client = c
    case let .link(link):
        print("On your phone: Me, then Computer, then Add a computer. Scan this code")
        print("(draw it with `tacenta qr`):\n\n  \(link.code())\n")
        var shown = false
        while true {
            if !shown, let numbers = try await link.numbers() {
                print("Type \(numbers) on your phone.")
                shown = true
            }
            if let c = try await link.finish() { client = c; break }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
    }

    // Read from the start, before sending: the friends the phone checked
    // arrive only while messages are read.
    let (replies, reply) = AsyncStream<(String, String)>.makeStream()
    Task {
        do {
            for try await item in client.messages() {
                if case let .message(from, .text(text), _) = item { reply.yield((from, text)) }
            }
        } catch {
            // No reply can come any more, so do not wait for one.
            print("could not read messages: \(error)")
            exit(1)
        }
    }
    var friend: String?
    for _ in 0..<30 {
        friend = try await client.contacts().list().first { !$0.held }?.user
        if friend != nil { break }
        try await Task.sleep(nanoseconds: 1_000_000_000)
    }
    guard let friend else {
        print("Check a friend on your phone first: Friends, then New friends.")
        await client.shutdown()
        exit(1)
    }
    // To a person: it reaches their phone, and their computer if they have one.
    _ = try await client.send(to: friend, content: .text(text: "hello from swift"))
    print("→ sent an encrypted message to \(friend); waiting for a reply")
    for await (from, text) in replies where from == friend {
        print("← \(from): \"\(text)\", decrypted on this Mac")
        break
    }
    await client.shutdown()
    print("end to end: the server only ever saw ciphertext.")
} catch {
    print("error: \(error)")
    exit(1)
}

/// This Mac's sign-in, kept under Touch ID. Asks for the finger now. With
/// nothing kept yet, a Mac that can't keep the key runs this once; a kept
/// sign-in is never given up here.
func keepUnderTouchId(username: String) throws -> KeepState? {
    let kept = FileManager.default.fileExists(atPath: "quickstart.state")
    do {
        let store = try touchIdStore(dir: "quickstart-chip",
                                     service: "com.example.tacenta-quickstart.\(username)")
        print(kept
            ? "Touch the sensor to open your saved sign-in."
            : "Touch the sensor: this Mac keeps you signed in, and asks for your finger each time it opens.")
        _ = try store.wrapKey()
        return KeepState(sink: fileStateSink(path: "quickstart.state"), store: store)
    } catch let ClientError.DeviceNotSecureEnough(reason) where !kept {
        print("This Mac can't keep you signed in (\(reason)): this run only.")
        return nil
    }
}
