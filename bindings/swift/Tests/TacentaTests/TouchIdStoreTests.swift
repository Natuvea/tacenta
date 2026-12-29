// The Mac computer's store as the Swift head gets it (decision 0162),
// without a finger: nothing touches the Secure Enclave until the key is
// asked for, so a damaged key file is refused first. The finger itself is
// exercised on a Mac with Touch ID, by hand.
import Tacenta
import XCTest

final class TouchIdStoreTests: XCTestCase {
    func testADamagedKeyFileIsRefusedAsStateAndKept() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tacenta-touch-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store: SecureStore
        do {
            store = try touchIdStore(dir: dir.path, service: "com.example.tacenta-swift-touch")
        } catch let ClientError.DeviceNotSecureEnough(reason) {
            #if os(macOS)
            XCTFail("a Mac makes the store without a finger, got deviceNotSecureEnough \(reason)")
            #endif
            return
        }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appendingPathComponent("se-key.v1")
        try Data([0]).write(to: file)
        XCTAssertThrowsError(try store.wrapKey()) { error in
            guard case ClientError.State = error else {
                return XCTFail("expected State, got \(error)")
            }
        }
        XCTAssertEqual(try Data(contentsOf: file), Data([0]))
    }
}
