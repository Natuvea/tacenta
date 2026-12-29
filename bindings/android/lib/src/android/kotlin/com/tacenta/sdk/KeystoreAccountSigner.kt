// The account key in the Android Keystore.
//
// Hand-written, Android only. The key is a P-256 key made inside the phone's
// secure hardware (StrongBox where the phone has it, otherwise the trusted
// execution environment). Each signature needs the owner's strong face or
// finger, with no passcode fallback, and adding or removing a face or finger
// ends the key for good. A key the Keystore reports as software is refused.
package com.tacenta.sdk

import android.annotation.TargetApi
import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.ClientException

/** The `reason` of `ClientException.DeviceNotSecureEnough` on a phone, one of two. */
object DeviceNotSecureEnoughReason {
    /** The phone has no secure hardware to keep the key in. */
    const val NO_SECURE_HARDWARE = "no-secure-hardware"

    /**
     * No screen lock with a strong face or finger is set up (or Android is
     * older than 11). Ask the person to turn it on in the phone's settings.
     */
    const val NO_STRONG_BIOMETRICS = "no-strong-biometrics"
}

/**
 * Shows the face or finger prompt for one signature. [authenticate] returns
 * once the person has passed it, so [signature] can sign; it throws
 * [PromptCancelled] if they did not. Called on the SDK's own threads, never
 * the main one, so it may block. [SystemAccountKeyPrompt] is a ready-made one.
 */
fun interface AccountKeyPrompt {
    fun authenticate(signature: Signature)
}

/** The person cancelled the prompt, or it timed out: they can try again. */
class PromptCancelled(message: String) : Exception(message)

/** The prompt said the phone has no strong face or finger any more. */
class PromptUnavailable(message: String) : Exception(message)

/**
 * The account key in this phone's Keystore, as an [AccountSigner].
 *
 * At sign-up, [create] makes the key; pass it to `signUp`. On later
 * launches, [load] finds it for `resumeSignUp` and later list signatures.
 * Use the same [name] on every launch. Moving or recovering an account to
 * this phone makes a new key: give each try a new [name], and remember the
 * name of the one that succeeded.
 * Android 11 (API 30) or later; older phones are refused as
 * `no-strong-biometrics`.
 *
 * [create] throws `ClientException.DeviceNotSecureEnough`, with a
 * [DeviceNotSecureEnoughReason], if this phone can't keep the key the way it
 * is now. [load] and [sign] throw `ClientException.DeviceLockChanged` if the
 * faces, fingers or screen lock changed and ended the key: the 13 words bring
 * the account back. [sign] throws `ClientException.StoreUnavailable` if the
 * person cancels the prompt (they can try again).
 */
@TargetApi(Build.VERSION_CODES.R)
class KeystoreAccountSigner private constructor(
    private val alias: String,
    private val prompt: AccountKeyPrompt,
    private val compressedKey: ByteArray,
) : AccountSigner {

    override fun publicKey(): ByteArray = compressedKey.copyOf()

    override fun sign(message: ByteArray): ByteArray {
        val key = privateKey(alias)
            ?: throw lockChanged()
        val signature = Signature.getInstance("SHA256withECDSA")
        try {
            signature.initSign(key)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw failure(AccountKeyRules.Failure.KEY_ENDED, e)
        }
        try {
            prompt.authenticate(signature)
        } catch (e: PromptCancelled) {
            throw failure(AccountKeyRules.Failure.CANCELLED, e)
        } catch (e: PromptUnavailable) {
            throw failure(AccountKeyRules.Failure.NO_BIOMETRICS, e)
        }
        return try {
            signature.update(message)
            signature.sign()
        } catch (e: GeneralSecurityException) {
            throw failure(AccountKeyRules.Failure.OTHER, e)
        }
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"

        /**
         * Makes the account key at sign-up. Refused, as `InvalidArgument`,
         * if a key already exists under [name]: load that one instead.
         */
        @JvmStatic
        fun create(context: Context, name: String, prompt: AccountKeyPrompt): KeystoreAccountSigner {
            val alias = aliasOf(name)
            val strong = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && strongBiometrics(context)
            AccountKeyRules.refusalToCreate(Build.VERSION.SDK_INT, strong)
                ?.let { throw ClientException.DeviceNotSecureEnough(it) }
            if (keyStore().containsAlias(alias)) {
                throw ClientException.InvalidArgument("an account key already exists under $name; load it")
            }
            try {
                generate(alias, strongBox = true)
            } catch (e: StrongBoxUnavailableException) {
                generate(alias, strongBox = false)
            } catch (e: GeneralSecurityException) {
                throw ClientException.State("the Keystore did not make a key: ${e.message}")
            }
            val key = privateKey(alias)
                ?: throw ClientException.State("the Keystore did not keep the key it made")
            val info = KeyFactory.getInstance(key.algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java)
            AccountKeyRules.refusalOfKey(hardware(info), info.isUserAuthenticationRequirementEnforcedBySecureHardware)
                ?.let {
                    keyStore().deleteEntry(alias)
                    throw ClientException.DeviceNotSecureEnough(it)
                }
            return KeystoreAccountSigner(alias, prompt, publicKeyOf(alias))
        }

        /**
         * Finds the account key this phone signed up with. A key that is not
         * there is `DeviceLockChanged`: Android does not say whether a changed
         * lock took it, or no key was ever made under [name].
         */
        @JvmStatic
        fun load(name: String, prompt: AccountKeyPrompt): KeystoreAccountSigner {
            val alias = aliasOf(name)
            AccountKeyRules.refusalToCreate(Build.VERSION.SDK_INT, strongBiometrics = true)
                ?.let { throw ClientException.DeviceNotSecureEnough(it) }
            // A screen lock removed takes the key with it.
            privateKey(alias) ?: throw ClientException.DeviceLockChanged(
                "the faces, fingers or screen lock changed, or no key was ever made under this name")
            // A face or finger added or removed ends the key; the Keystore
            // says so when a signature is started, before any prompt.
            try {
                Signature.getInstance("SHA256withECDSA").initSign(privateKey(alias))
            } catch (e: KeyPermanentlyInvalidatedException) {
                throw lockChanged()
            }
            return KeystoreAccountSigner(alias, prompt, publicKeyOf(alias))
        }

        private fun aliasOf(name: String): String {
            AccountKeyRules.checkName(name)
            return "tacenta.$name.account-key.v1"
        }

        private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

        private fun privateKey(alias: String): PrivateKey? = keyStore().getKey(alias, null) as PrivateKey?

        private fun generate(alias: String, strongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(strongBox)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).apply {
                initialize(spec)
                generateKeyPair()
            }
        }

        private fun publicKeyOf(alias: String): ByteArray {
            val key = keyStore().getCertificate(alias)?.publicKey as? ECPublicKey
                ?: throw ClientException.State("the Keystore holds no public key for the account key")
            return AccountKeyRules.compressed(key.w.affineX, key.w.affineY)
                ?: throw ClientException.State("the account key's public half is not a P-256 point")
        }

        private fun strongBiometrics(context: Context): Boolean =
            context.getSystemService(BiometricManager::class.java)
                ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS

        private fun hardware(info: KeyInfo): AccountKeyRules.Hardware =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> AccountKeyRules.Hardware.STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> AccountKeyRules.Hardware.TRUSTED_ENVIRONMENT
                    else -> AccountKeyRules.Hardware.SOFTWARE
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) {
                    AccountKeyRules.Hardware.TRUSTED_ENVIRONMENT
                } else {
                    AccountKeyRules.Hardware.SOFTWARE
                }
            }

        private fun lockChanged(): ClientException =
            ClientException.DeviceLockChanged("the faces, fingers or screen lock changed")

        private fun failure(kind: AccountKeyRules.Failure, cause: Exception): ClientException =
            when (val outcome = AccountKeyRules.signFailure(kind)) {
                AccountKeyRules.Outcome.LockChanged -> lockChanged()
                is AccountKeyRules.Outcome.TryAgain ->
                    ClientException.StoreUnavailable("${outcome.detail}: ${cause.message}")
            }
    }
}

/**
 * The system's own face or finger prompt as an [AccountKeyPrompt], shown
 * over [activity]. Strong biometrics only; the button under it cancels.
 */
@TargetApi(Build.VERSION_CODES.R)
class SystemAccountKeyPrompt(
    private val activity: Activity,
    private val title: CharSequence,
    private val cancel: CharSequence,
) : AccountKeyPrompt {
    override fun authenticate(signature: Signature) {
        val done = CountDownLatch(1)
        var outcome: Exception? = null
        val executor = activity.mainExecutor
        executor.execute {
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle(title)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton(cancel, executor) { _, _ ->
                    outcome = PromptCancelled("the person cancelled the prompt")
                    done.countDown()
                }
                .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(signature),
                CancellationSignal(),
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        done.countDown()
                    }

                    override fun onAuthenticationError(code: Int, message: CharSequence) {
                        outcome = if (AccountKeyRules.promptErrorMeansNoBiometrics(code)) {
                            PromptUnavailable(message.toString())
                        } else {
                            PromptCancelled(message.toString())
                        }
                        done.countDown()
                    }
                },
            )
        }
        done.await()
        outcome?.let { throw it }
    }
}
