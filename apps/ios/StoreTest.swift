import Foundation
import ImageIO

// What the app keeps, tried on the Mac: `bash apps/ios/test.sh`.

@main struct StoreTest {
    static let docs = FileManager.default.temporaryDirectory.appendingPathComponent("tacenta-store-\(UUID())")
    static let store = ChatStore(username: "anna", docs: docs)

    static func check(_ what: String, _ holds: Bool) {
        if holds { return print("ok: \(what)") }
        print("FAILED: \(what)")
        try? FileManager.default.removeItem(at: docs)
        exit(1)
    }

    static func line(_ id: String, _ text: String, at: Double = 0) -> ChatLine {
        ChatLine(id: id, kind: .theirs, text: text, at: Date(timeIntervalSinceReferenceDate: at))
    }

    static func chat(_ user: String, _ lines: [ChatLine], pinned: Bool = false) -> Chat {
        var chat = Chat(user: user)
        chat.lines = lines
        chat.pinned = pinned
        return chat
    }

    /// A photo as a phone takes it, with where and when.
    static func picture() -> Data {
        let canvas = CGContext(data: nil, width: 2000, height: 1000, bitsPerComponent: 8, bytesPerRow: 0,
                               space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        let out = NSMutableData()
        let to = CGImageDestinationCreateWithData(out, "public.jpeg" as CFString, 1, nil)!
        CGImageDestinationAddImage(to, canvas.makeImage()!, [
            kCGImagePropertyGPSDictionary: [kCGImagePropertyGPSLatitude: 51.5, kCGImagePropertyGPSLatitudeRef: "N"],
            kCGImagePropertyExifDictionary: [kCGImagePropertyExifDateTimeOriginal: "2026:12:26 12:00:00"],
        ] as CFDictionary)
        CGImageDestinationFinalize(to)
        return out as Data
    }

    static func facts(_ picture: Data) -> (place: Bool, time: Bool, longest: Int) {
        let source = CGImageSourceCreateWithData(picture as CFData, nil)!
        let all = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as! [CFString: Any]
        let exif = all[kCGImagePropertyExifDictionary] as? [CFString: Any]
        return (all[kCGImagePropertyGPSDictionary] != nil, exif?[kCGImagePropertyExifDateTimeOriginal] != nil,
                max(all[kCGImagePropertyPixelWidth] as! Int, all[kCGImagePropertyPixelHeight] as! Int))
    }

    static func main() throws {
        try FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true)
        let file = docs.appendingPathComponent("chats-anna.json")

        // A file from before chats could be pinned.
        try Data("""
            {"t/sam":{"user":"t/sam","unread":2,"lines":[
              {"id":"a","kind":"theirs","text":"hi","at":1,"delivered":false}]}}
            """.utf8).write(to: file)
        let old = store.load(unlocked: true)?["t/sam"]
        check("an older file still loads", old?.lines.map(\.text) == ["hi"] && old?.unread == 2 && old?.pinned == false
            && old?.background == nil)

        var sam = chat("t/sam", [line("a", "hi")], pinned: true)
        check("the chats are kept", store.save(["t/sam": sam]))
        check("a pin is kept", store.load(unlocked: true)?["t/sam"]?.pinned == true)

        // It came while the phone was locked, and the phone was full after that.
        let came = [InboxItem(user: "t/sam", line: line("b", "secret"), unread: true)]
        check("the inbox is kept", store.saveInbox(came, wake: "1"))
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file.appendingPathComponent("x"), withIntermediateDirectories: true)
        let merged = store.load(unlocked: true)
        check("it shows on a full phone", merged?["t/sam"]?.lines.map(\.text) == ["secret"])
        check("and stays in the inbox", store.load(unlocked: true)?["t/sam"]?.lines.count == 1)
        try FileManager.default.removeItem(at: file)
        sam = merged!["t/sam"]!
        sam.clear()
        check("a cleared chat is kept", store.save(["t/sam": sam]))
        let after = store.load(unlocked: true)?["t/sam"]
        check("what was cleared does not come back", after?.lines.isEmpty == true && after?.unread == 0)
        check("nor stay on the phone", try FileManager.default.contentsOfDirectory(atPath: docs.path) == ["chats-anna.json"])

        let photo = store.savePhoto(Data("a".utf8))!, other = store.savePhoto(Data("b".utf8))!
        var kim = chat("t/kim", [])
        kim.background = photo
        store.save(["t/kim": kim])
        store.keepPhotos([photo])
        check("a background is kept", store.load(unlocked: true)?["t/kim"]?.background == photo
            && (try? Data(contentsOf: store.photo(photo)!)) == Data("a".utf8))
        check("one no chat has goes", !FileManager.default.fileExists(atPath: store.photo(other)!.path))
        check("a wallpaper is no file", store.photo("sunset") == nil)
        check("not in the phone's backups", try [store.photo(photo)!, file].allSatisfy {
            try $0.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true })
        for var old in [store.photo(photo)!, file] {
            var values = URLResourceValues()
            values.isExcludedFromBackup = false
            try old.setResourceValues(values)
        }
        _ = store.load(unlocked: true)
        check("nor what an earlier version wrote", try [store.photo(photo)!, file].allSatisfy {
            try URL(fileURLWithPath: $0.path).resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true })
        check("nobody is muted at first", store.muted() == nil)
        check("who is muted is kept", store.save(muted: ["t/sam"]) && store.muted() == ["t/sam"])
        let left = store.savePhoto(Data("c".utf8))!
        _ = store.load(unlocked: true)
        check("what a stopped app left goes at the next start", !FileManager.default.fileExists(atPath: store.photo(left)!.path)
            && FileManager.default.fileExists(atPath: store.photo(photo)!.path))
        try Data("{".utf8).write(to: file)
        _ = store.load(unlocked: true)
        check("but not when the chats can't be read", FileManager.default.fileExists(atPath: store.photo(photo)!.path))
        store.delete()
        check("nothing stays when the account leaves", try FileManager.default.contentsOfDirectory(atPath: docs.path).isEmpty)

        let order = inOrder([
            chat("t/old", [line("1", "x", at: 1)], pinned: true), chat("t/new", [line("2", "x", at: 9)]),
            chat("t/mid", [line("3", "x", at: 5)]), chat("t/empty", []),
            chat("t/cleared", [], pinned: true),
        ])
        check("pinned first, then the newest, and none that are empty", order.map(\.name) == ["old", "new", "mid"])
        let found = findLines(chat("t/sam", [line("1", "Caf\u{e9}"), line("2", "no"), line("3", "a cafe")]), " CAFE ")
        check("one chat is searched newest first", found.map(\.id) == ["3", "1"])

        let before = picture()
        let small = smaller(before)
        check("a picture has its place and time", facts(before).place && facts(before).time && facts(before).longest == 2000)
        check("kept, it has neither, and is smaller", small.map(facts).map { !$0.place && !$0.time && $0.longest == 1600 } == true)
        check("something else is no picture", smaller(Data("no".utf8)) == nil)

        let text = "Caf\u{e9} and CAFE, Cafe\u{301}!"
        check("the words found are marked", matches(text, " cafe").map { String(text[$0]) } == ["Caf\u{e9}", "CAFE", "Cafe\u{301}"]
            && matches(text, "bye").isEmpty && matches(text, " ").isEmpty)

        let words = (0..<16_000).map { "word\($0)" }.joined(separator: " ")
        check("a search shows only a little of a very long message", matches(around(words, "w"), "w").count < 40
            && around(words, "word15999").hasSuffix("word15999") && around(words, "word9000").unicodeScalars.count == 201)
        check("and all of a short one", around("Pizza\ntonight?", "pizza") == "Pizza tonight?")

        check("an ordinary message is shown whole", beginning(of: "hello\n\nyou") == nil
            && beginning(of: String(repeating: "a", count: 2_000)) == nil)
        check("a very long one only from its beginning", beginning(of: String(repeating: "é", count: 100_000))
            == String(repeating: "é", count: 2_000) + "…")
        check("also one of many lines", beginning(of: String(repeating: "a\n", count: 500))?.filter(\.isNewline).count == 39)
        check("or of one endless character", (beginning(of: "a" + String(repeating: "\u{301}", count: 100_000))?
            .unicodeScalars.count ?? 0) == 2_001)

        let said = [line("1", "a"), ChatLine(id: "2", kind: .mine, text: "b", at: .now), line("3", "c"),
                    ChatLine(id: "4", kind: .notice, text: "d", at: .now), line("5", "e")]
        check("only the friend's messages count as new", newAfter(0, in: said) == 3 && newAfter(1, in: said) == 2)
        check("and none once all were seen", newAfter(5, in: said) == 0 && newAfter(9, in: said) == 0)

        let before1 = docs.appendingPathComponent("state-anna")
        try Data("s".utf8).write(to: before1)
        let state = stateFile("anna", in: docs)
        check("the SDK's state moves into its own folder", !FileManager.default.fileExists(atPath: before1.path)
            && FileManager.default.contents(atPath: state.path) == Data("s".utf8))
        // As the SDK saves: a new file in its place.
        try Data("t".utf8).write(to: state, options: .atomic)
        check("which stays out of backups", try state.deletingLastPathComponent()
            .resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)
        try Data("old".utf8).write(to: before1)
        check("an old copy never replaces it", stateFile("anna", in: docs) == state
            && FileManager.default.contents(atPath: state.path) == Data("t".utf8))

        try FileManager.default.removeItem(at: docs)
    }
}
