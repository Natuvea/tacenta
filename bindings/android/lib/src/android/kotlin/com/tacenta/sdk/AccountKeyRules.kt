// The account key's decisions (decision 0162), apart from the Keystore and
// the prompt, so unit tests on a plain JVM can drive every case.
package com.tacenta.sdk

import java.math.BigInteger
import uniffi.tacenta_ffi.ClientException

internal object AccountKeyRules {
    /** Android 11: the first with per-use strong biometric keys. */
    const val MIN_API = 30

    /** BiometricPrompt's codes that mean no strong face or finger exists. */
    private const val ERROR_NO_BIOMETRICS = 11
    private const val ERROR_HW_NOT_PRESENT = 12

    enum class Hardware { STRONGBOX, TRUSTED_ENVIRONMENT, SOFTWARE }

    enum class Failure { CANCELLED, NO_BIOMETRICS, KEY_ENDED, OTHER }

    sealed class Outcome {
        data object LockChanged : Outcome()
        data class TryAgain(val detail: String) : Outcome()
    }

    /** A key's or a store's name becomes part of a file's and a Keystore entry's. */
    fun checkName(name: String) {
        if (name.isEmpty() || !name.all { it.isLetterOrDigit() || it in "._-" }) {
            throw ClientException.InvalidArgument("name must be letters, digits, '.', '_' or '-'")
        }
    }

    /** Why a key cannot be made at sign-up, or `null` if it can. */
    fun refusalToCreate(apiLevel: Int, strongBiometrics: Boolean): String? = when {
        apiLevel < MIN_API -> DeviceNotSecureEnoughReason.NO_STRONG_BIOMETRICS
        !strongBiometrics -> DeviceNotSecureEnoughReason.NO_STRONG_BIOMETRICS
        else -> null
    }

    /**
     * Why a key the Keystore made is not good enough, or `null` if it is:
     * it must live in secure hardware, which must also enforce the face or
     * finger.
     */
    fun refusalOfKey(hardware: Hardware, authEnforcedByHardware: Boolean): String? =
        if (hardware == Hardware.SOFTWARE || !authEnforcedByHardware) {
            DeviceNotSecureEnoughReason.NO_SECURE_HARDWARE
        } else {
            null
        }

    /** What a signature that did not come means for the person. */
    fun signFailure(kind: Failure): Outcome = when (kind) {
        Failure.KEY_ENDED, Failure.NO_BIOMETRICS -> Outcome.LockChanged
        Failure.CANCELLED -> Outcome.TryAgain("the face or finger prompt was cancelled")
        Failure.OTHER -> Outcome.TryAgain("the Keystore did not sign")
    }

    /** Whether a BiometricPrompt error code says no strong face or finger exists. */
    fun promptErrorMeansNoBiometrics(code: Int): Boolean =
        code == ERROR_NO_BIOMETRICS || code == ERROR_HW_NOT_PRESENT

    /**
     * The 33-byte compressed form of the P-256 point ([x], [y]), or `null`
     * if a coordinate is negative or longer than 32 bytes.
     */
    fun compressed(x: BigInteger, y: BigInteger): ByteArray? {
        if (x.signum() < 0 || y.signum() < 0 || x.bitLength() > 256 || y.bitLength() > 256) return null
        val raw = x.toByteArray().takeLast(32).toByteArray()
        val padded = ByteArray(32 - raw.size) + raw
        val prefix: Byte = if (y.testBit(0)) 0x03 else 0x02
        return byteArrayOf(prefix) + padded
    }
}
