// The Swift head's conformance run (decision 0090, choice 6): the conversation
// in Conversation.swift, through the packaged Swift SDK, against whichever
// server TACENTA_SERVER names (hosted Tacenta by default), printing a
// transcript a reader can check line by line. Exit status is the verdict.
// Not a test: it needs a real tenant.
//
//   TACENTA_API_KEY=tct_... swift run conformance
//   TACENTA_SERVER=127.0.0.1:4780 ...
import Foundation
import Tacenta

let environment = ProcessInfo.processInfo.environment
guard let apiKey = environment["TACENTA_API_KEY"], !apiKey.isEmpty else {
    FileHandle.standardError.write(Data("TACENTA_API_KEY is not set\n".utf8))
    exit(2)
}
let server = environment["TACENTA_SERVER"] ?? "tacenta.com"

// Line-buffered even into a pipe, so the transcript keeps up with the run.
setvbuf(stdout, nil, _IOLBF, 0)
let started = Date()
func log(_ line: String) {
    print(String(format: "%6dms  %@", Int(Date().timeIntervalSince(started) * 1000), line))
}

do {
    log("server \(server)")
    let tenant = try await Tenant.connect(apiKey: apiKey, server: server)
    try await conversation(tenant, log)
    log("PASS")
    exit(0)
} catch {
    log("FAIL \(error)")
    exit(1)
}
