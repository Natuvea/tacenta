// A ready-made SecureStore on the Android Keystore (decision 0078, anchor B).
//
// Hand-written, Android only (it is not compiled into the JVM conformance
// program). No third-party dependency: an AES-256-GCM key that never leaves
// the Keystore (StrongBox where the device has it) seals the 32-byte state
// wrapping key and the rollback counter, each in its own file under
// noBackupFilesDir, so neither is backed up nor restored to another device.
package com.tacenta.sdk

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import java.io.File
import java.io.FileOutputStream
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.SecureStore

/**
 * The Android Keystore as a [SecureStore].
 *
 * Use one instance per account on the device, with the same [name] across
 * restarts, and pass it to `signIn` in a `KeepState`. A Keystore that needs
 * the user is reported as `ClientException.StoreUnavailable` (retry later,
 * keep the state file); anything
 * else, including a sealed file that does not verify or a counter file that
 * is missing once the key exists, is `ClientException.State`.
 *
 * What it defends: a rewrite or rollback of the state file alone, which is the
 * common case (a backup restored, a sync tool, a copied directory). An
 * attacker who can write the app's private storage can put back older copies
 * of these files together with an older state; only hardware rollback
 * resistance closes that, and Android offers it to apps on no device class.
 *
 * One process at a time; within a process the calls are serialised.
 */
class KeystoreSecureStore(context: Context, private val name: String) : SecureStore {
    private val dir = File(context.noBackupFilesDir, "tacenta/$name")
    private val keyFile = File(dir, "wrap-key.v1")
    private val counterFile = File(dir, "rollback-counter.v1")
    private val alias = "tacenta.$name.v1"
    private val lock = Any()

    init {
        require(name.isNotEmpty() && name.all { it.isLetterOrDigit() || it in "._-" }) {
            "name must be letters, digits, '.', '_' or '-'"
        }
    }

    override fun wrapKey(): ByteArray = guarded("read the wrapping key") {
        synchronized(lock) {
            if (keyFile.exists()) {
                val key = open(keyFile, KEY_LABEL)
                if (key.size != 32) throw state("the wrapping key is not 32 bytes")
                return@synchronized key
            }
            if (counterFile.exists()) throw state("a rollback counter exists without its key")
            dir.mkdirs()
            val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
            // The counter first: once the key exists, a missing counter is
            // refused rather than read as zero.
            seal(counterFile, COUNTER_LABEL, encode(0uL))
            seal(keyFile, KEY_LABEL, key)
            key
        }
    }

    override fun rollbackCounter(): ULong = guarded("read the rollback counter") {
        synchronized(lock) { readCounter() }
    }

    override fun bumpRollbackCounter(): ULong = guarded("advance the rollback counter") {
        synchronized(lock) {
            val current = readCounter()
            if (current == ULong.MAX_VALUE) throw state("the rollback counter is exhausted")
            val next = current + 1uL
            dir.mkdirs()
            seal(counterFile, COUNTER_LABEL, encode(next))
            if (readCounter() != next) throw state("the rollback counter did not advance")
            next
        }
    }

    private fun readCounter(): ULong {
        if (!counterFile.exists()) {
            if (keyFile.exists()) throw state("the rollback counter is missing")
            return 0uL
        }
        val bytes = open(counterFile, COUNTER_LABEL)
        if (bytes.size != 8) throw state("the rollback counter is not 8 bytes")
        return bytes.fold(0uL) { acc, b -> (acc shl 8) or (b.toULong() and 0xffuL) }
    }

    private fun encode(value: ULong): ByteArray =
        ByteArray(8) { i -> (value shr (8 * (7 - i))).toByte() }

    // Each file is iv (12 bytes) then AES-GCM ciphertext, with the store's
    // name and the file's role as associated data, so files cannot be swapped
    // between roles or between stores.
    private fun seal(file: File, label: String, plaintext: ByteArray) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keystoreKey())
        cipher.updateAAD(aad(label))
        val sealed = cipher.iv + cipher.doFinal(plaintext)
        val tmp = File(dir, "${file.name}.tmp")
        FileOutputStream(tmp).use { out ->
            out.write(sealed)
            out.fd.sync()
        }
        if (!tmp.renameTo(file)) throw state("could not replace ${file.name}")
    }

    private fun open(file: File, label: String): ByteArray {
        val sealed = file.readBytes()
        if (sealed.size < 12 + 16) throw state("${file.name} is truncated")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, keystoreKey(), GCMParameterSpec(128, sealed, 0, 12))
        cipher.updateAAD(aad(label))
        return try {
            cipher.doFinal(sealed, 12, sealed.size - 12)
        } catch (e: javax.crypto.AEADBadTagException) {
            throw state("${file.name} does not verify")
        }
    }

    private fun aad(label: String) = "tacenta/$name/$label".toByteArray()

    private fun keystoreKey(): SecretKey {
        val keystore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keystore.getKey(alias, null) as SecretKey?)?.let { return it }
        if (keyFile.exists() || counterFile.exists()) {
            throw state("the Keystore key for these files is gone")
        }
        fun generate(strongBox: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
            if (strongBox && android.os.Build.VERSION.SDK_INT >= 28) spec.setIsStrongBoxBacked(true)
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
                .apply { init(spec.build()) }
                .generateKey()
        }
        return try {
            generate(strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    private fun state(reason: String) = ClientException.State(reason)

    private inline fun <T> guarded(what: String, block: () -> T): T = try {
        block()
    } catch (e: ClientException) {
        throw e
    } catch (e: UserNotAuthenticatedException) {
        throw ClientException.StoreUnavailable("the Keystore needs the user to $what: ${e.message}")
    } catch (e: GeneralSecurityException) {
        throw ClientException.State("the Keystore could not $what: ${e.message}")
    } catch (e: java.io.IOException) {
        throw ClientException.State("could not $what: ${e.message}")
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_LABEL = "wrap-key"
        const val COUNTER_LABEL = "rollback-counter"
    }
}
