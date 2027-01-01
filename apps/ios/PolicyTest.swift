import Foundation

// The report every app writes, against the answers they share
// (`apps/policy-cases.json`): `bash apps/ios/test.sh`.

private struct Case: Decodable {
    struct Said: Decodable { let at: Double, text: String }
    let user, me: String
    let reason: Int
    let messages: [Said]
    let body, link: String
}

@main struct PolicyTest {
    static func main() throws {
        let cases = try JSONDecoder().decode(
            [Case].self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1])))
        precondition(!cases.isEmpty)
        let policy = Policy.shared
        for (i, c) in cases.enumerated() {
            let text = policy.reportText(about: c.user, by: c.me, reason: c.reason,
                                         messages: c.messages.map { (Date(timeIntervalSince1970: $0.at / 1000), $0.text) })
            // By bytes: Swift takes two ways to write "é" as equal.
            guard Array(text.utf8) == Array(c.body.utf8) else { fail("report \(i) says", text) }
            let link = policy.reportLink(about: c.user, text: text).absoluteString
            guard link == c.link else { fail("report \(i) links to", link) }
        }
        print("ok: \(cases.count) reports, as every app writes them")
    }

    private static func fail(_ what: String, _ got: String) -> Never {
        print("FAILED: \(what)\n\(got)")
        exit(1)
    }
}
