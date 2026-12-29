// The account key's refusals (decision 0162, increment 5), without a chip.
// The Secure Enclave itself is exercised on real phones, by hand.
@testable import Tacenta
import XCTest

final class AccountKeyRulesTests: XCTestCase {
    let fingers = Data([1, 2, 3])
    let otherFingers = Data([4, 5, 6])

    func testAPhoneWithoutAChipCannotMakeAKey() {
        XCTAssertThrowsError(try AccountKeyRules.enrolmentToCreate(hasChip: false, now: .enrolled(fingers))) {
            guard case let ClientError.DeviceNotSecureEnough(reason) = $0 else { return XCTFail("\($0)") }
            XCTAssertEqual(reason, DeviceNotSecureEnoughReason.noSecureHardware)
        }
    }

    func testAPhoneWithNoFaceOrFingerSetUpCannotMakeAKey() {
        for now in [.none, .notAllowed] as [AccountKeyRules.Enrolment] {
            XCTAssertThrowsError(try AccountKeyRules.enrolmentToCreate(hasChip: true, now: now)) {
                guard case let ClientError.DeviceNotSecureEnough(reason) = $0 else { return XCTFail("\($0)") }
                XCTAssertEqual(reason, DeviceNotSecureEnoughReason.noStrongBiometrics)
            }
        }
    }

    func testAPhoneThatDoesNotSayNowCanBeTriedAgain() {
        XCTAssertThrowsError(try AccountKeyRules.enrolmentToCreate(hasChip: true, now: .unknown)) {
            guard case ClientError.StoreUnavailable = $0 else { return XCTFail("\($0)") }
        }
    }

    func testAPhoneWithAChipAndAFingerMakesAKey() throws {
        XCTAssertEqual(try AccountKeyRules.enrolmentToCreate(hasChip: true, now: .enrolled(fingers)), fingers)
    }

    func testWhatTheSystemSaysOfTheFingers() {
        XCTAssertEqual(AccountKeyRules.enrolment(laCode: -7), .none) // none enrolled
        XCTAssertEqual(AccountKeyRules.enrolment(laCode: -5), .none) // no passcode
        XCTAssertEqual(AccountKeyRules.enrolment(laCode: -6), .notAllowed) // no Face ID for this app
        XCTAssertEqual(AccountKeyRules.enrolment(laCode: -8), .unknown) // too many wrong tries
        XCTAssertEqual(AccountKeyRules.enrolment(laCode: nil), .unknown)
    }

    func testACancelIsACancelEvenAfterALockChange() {
        // Sending someone to their recovery words for a cancel would be the
        // worse mistake; a second try meets the ended key without a prompt.
        for now in [.enrolled(fingers), .enrolled(otherFingers), .none] as [AccountKeyRules.Enrolment] {
            let error = AccountKeyRules.signFailure(cancelled: true, domainAtSignUp: fingers, now: now, detail: "")
            guard case .StoreUnavailable = error else { return XCTFail("\(error)") }
        }
    }

    func testAFailedSignatureUnderAChangedLockIsFinal() {
        for now in [.enrolled(otherFingers), .none] as [AccountKeyRules.Enrolment] {
            let error = AccountKeyRules.signFailure(cancelled: false, domainAtSignUp: fingers, now: now, detail: "")
            guard case .DeviceLockChanged = error else { return XCTFail("\(error)") }
        }
    }

    func testAnAppThatMayNotUseFaceIDIsNotAChangedLock() {
        let error = AccountKeyRules.signFailure(cancelled: false, domainAtSignUp: fingers, now: .notAllowed, detail: "")
        guard case let .DeviceNotSecureEnough(reason) = error else { return XCTFail("\(error)") }
        XCTAssertEqual(reason, DeviceNotSecureEnoughReason.noStrongBiometrics)
    }

    func testAFailedSignatureUnderTheSameLockCanBeTriedAgain() {
        // Too many wrong tries (unknown) lock the reader for a while; the
        // key is still good.
        for now in [.enrolled(fingers), .unknown] as [AccountKeyRules.Enrolment] {
            let error = AccountKeyRules.signFailure(cancelled: false, domainAtSignUp: fingers, now: now, detail: "")
            guard case .StoreUnavailable = error else { return XCTFail("\(error)") }
        }
    }

    func testWithoutARecordOtherFingersDoNotSayTheLockChanged() {
        let error = AccountKeyRules.signFailure(cancelled: false, domainAtSignUp: nil, now: .enrolled(otherFingers), detail: "")
        guard case .StoreUnavailable = error else { return XCTFail("\(error)") }
    }

    func testALockedPhoneCanBeAskedAgain() {
        guard case .StoreUnavailable = AccountKeyRules.keychainRefusal(errSecInteractionNotAllowed, to: "look")
        else { return XCTFail("locked") }
        guard case .State = AccountKeyRules.keychainRefusal(errSecParam, to: "look") else { return XCTFail("other") }
    }

    func testThePublicKeyIsCompressedByTheParityOfY() {
        var even = [UInt8](repeating: 7, count: 65)
        even[0] = 0x04
        even[64] = 0x10
        var odd = even
        odd[64] = 0x11
        XCTAssertEqual(AccountKeyRules.compressed(Data(even)), Data([0x02] + even[1 ... 32]))
        XCTAssertEqual(AccountKeyRules.compressed(Data(odd)), Data([0x03] + odd[1 ... 32]))
        XCTAssertNil(AccountKeyRules.compressed(Data(even.dropLast())))
        var notUncompressed = even
        notUncompressed[0] = 0x02
        XCTAssertNil(AccountKeyRules.compressed(Data(notUncompressed)))
    }
}
