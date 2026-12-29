// The account key's refusals (decision 0162, increment 5), on a plain JVM.
// The Keystore and the prompt themselves are exercised on real phones.
package com.tacenta.sdk

import java.math.BigInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import uniffi.tacenta_ffi.ClientException

class AccountKeyRulesTest {
    @Test
    fun aPhoneOlderThanAndroid11CannotMakeAKey() {
        assertEquals(DeviceNotSecureEnoughReason.NO_STRONG_BIOMETRICS, AccountKeyRules.refusalToCreate(29, true))
    }

    @Test
    fun aPhoneWithoutAStrongFaceOrFingerCannotMakeAKey() {
        assertEquals(DeviceNotSecureEnoughReason.NO_STRONG_BIOMETRICS, AccountKeyRules.refusalToCreate(34, false))
    }

    @Test
    fun aPhoneWithAStrongFingerOnAndroid11MakesAKey() {
        assertNull(AccountKeyRules.refusalToCreate(30, true))
    }

    @Test
    fun aSoftwareKeyIsRefused() {
        assertEquals(
            DeviceNotSecureEnoughReason.NO_SECURE_HARDWARE,
            AccountKeyRules.refusalOfKey(AccountKeyRules.Hardware.SOFTWARE, true),
        )
    }

    @Test
    fun aHardwareKeyWhoseFingerIsCheckedInSoftwareIsRefused() {
        assertEquals(
            DeviceNotSecureEnoughReason.NO_SECURE_HARDWARE,
            AccountKeyRules.refusalOfKey(AccountKeyRules.Hardware.TRUSTED_ENVIRONMENT, false),
        )
    }

    @Test
    fun strongBoxAndTheTrustedEnvironmentAreTaken() {
        assertNull(AccountKeyRules.refusalOfKey(AccountKeyRules.Hardware.STRONGBOX, true))
        assertNull(AccountKeyRules.refusalOfKey(AccountKeyRules.Hardware.TRUSTED_ENVIRONMENT, true))
    }

    @Test
    fun anEndedKeyOrNoFingersLeftIsLockChanged() {
        for (kind in listOf(AccountKeyRules.Failure.KEY_ENDED, AccountKeyRules.Failure.NO_BIOMETRICS)) {
            assertEquals(AccountKeyRules.Outcome.LockChanged, AccountKeyRules.signFailure(kind))
        }
    }

    @Test
    fun aCancelOrABusyKeystoreCanBeTriedAgain() {
        for (kind in listOf(AccountKeyRules.Failure.CANCELLED, AccountKeyRules.Failure.OTHER)) {
            assert(AccountKeyRules.signFailure(kind) is AccountKeyRules.Outcome.TryAgain) { "$kind" }
        }
    }

    @Test
    fun onlyNoBiometricsAndNoHardwarePromptErrorsMeanNoFingers() {
        val noFingers = (0..20).filter { AccountKeyRules.promptErrorMeansNoBiometrics(it) }
        assertEquals(listOf(11, 12), noFingers)
    }

    @Test
    fun aNameWithOtherCharactersIsTheAppsMistake() {
        AccountKeyRules.checkName("com.example.alice_1-a")
        for (bad in listOf("", "a b", "../a", "a/b")) {
            assertThrows(ClientException.InvalidArgument::class.java) { AccountKeyRules.checkName(bad) }
        }
    }

    @Test
    fun thePublicKeyIsCompressedByTheParityOfY() {
        val x = BigInteger("00ff" + "11".repeat(31), 16) // 33 bytes as a signed array
        val even = AccountKeyRules.compressed(x, BigInteger.valueOf(10))!!
        val odd = AccountKeyRules.compressed(x, BigInteger.valueOf(11))!!
        val xBytes = byteArrayOf(0xff.toByte()) + ByteArray(31) { 0x11 }
        assertArrayEquals(byteArrayOf(0x02) + xBytes, even)
        assertArrayEquals(byteArrayOf(0x03) + xBytes, odd)
        // A short x is padded on the left.
        val short = AccountKeyRules.compressed(BigInteger.ONE, BigInteger.ONE)!!
        assertEquals(33, short.size)
        assertEquals(1.toByte(), short[32])
        assertNull(AccountKeyRules.compressed(BigInteger.ONE.shiftLeft(256), BigInteger.ONE))
        assertNull(AccountKeyRules.compressed(BigInteger.ONE.negate(), BigInteger.ONE))
    }
}
