package com.natuvea.tacenta.chat

import android.content.Context
import android.os.Build
import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.ClientException
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec

/**
 * An emulator has no security chip, so a debug build running on one signs
 * with a key held in software, in a file. This file is in the debug source
 * set only: a release build has no such class and always uses the
 * Keystore. On a real phone, even a debug build uses the Keystore. Never a
 * model for a real app.
 */
object DevKey {
    /** Also where a code can be copied and pasted, and a push token made up. */
    val onEmulator get() = Build.HARDWARE == "ranchu" || Build.HARDWARE == "goldfish"

    /** Refuses a second key under one name, as the Keystore signer does. */
    fun create(context: Context, name: String): AccountSigner? {
        if (!onEmulator) return null
        if (file(context, name).exists()) {
            throw ClientException.InvalidArgument("an account key already exists under $name; load it")
        }
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
        file(context, name).writeBytes(pair.private.encoded)
        file(context, "$name.public").writeBytes(pair.public.encoded)
        return EmulatorAccountSigner(pair.private, pair.public as ECPublicKey)
    }

    fun load(context: Context, name: String): AccountSigner? {
        if (!onEmulator) return null
        val f = file(context, name)
        if (!f.exists()) throw ClientException.DeviceLockChanged("the key is gone")
        val ec = KeyFactory.getInstance("EC")
        val private = ec.generatePrivate(PKCS8EncodedKeySpec(f.readBytes()))
        val public = ec.generatePublic(X509EncodedKeySpec(file(context, "$name.public").readBytes()))
        return EmulatorAccountSigner(private, public as ECPublicKey)
    }

    private fun file(context: Context, name: String) = File(context.noBackupFilesDir, "emulator-account-key.$name")

    private class EmulatorAccountSigner(private val key: PrivateKey, publicKey: ECPublicKey) : AccountSigner {
        private val public: ByteArray = run {
            val x = publicKey.w.affineX.toByteArray().takeLast(32).toByteArray()
            byteArrayOf(if (publicKey.w.affineY.testBit(0)) 3 else 2) + ByteArray(32 - x.size) + x
        }

        override fun publicKey(): ByteArray = public

        override fun sign(message: ByteArray): ByteArray =
            Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(message)
                sign()
            }
    }

}
