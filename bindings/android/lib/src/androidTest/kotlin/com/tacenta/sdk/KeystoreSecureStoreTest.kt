// KeystoreSecureStore against a real Android Keystore (an emulator or a
// device): `./gradlew -p lib connectedAndroidTest`.
package com.tacenta.sdk

import androidx.test.core.app.ApplicationProvider
import android.content.Context
import java.io.File
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.tacenta_ffi.ClientException

class KeystoreSecureStoreTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val name = "check-${System.nanoTime()}"
    private val dir = File(context.noBackupFilesDir, "tacenta/$name")

    @After
    fun cleanUp() {
        dir.deleteRecursively()
        java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("tacenta.$name.v1")
    }

    private fun refusedAsState(call: () -> Unit): Boolean = try {
        call(); false
    } catch (e: ClientException.State) {
        true
    }

    @Test
    fun theKeyIsStableAndTheCounterOnlyGoesUp() {
        val store = KeystoreSecureStore(context, name)
        val key = store.wrapKey()
        assertEquals(32, key.size)
        assertArrayEquals(key, store.wrapKey())
        assertArrayEquals(key, KeystoreSecureStore(context, name).wrapKey())
        assertEquals(0uL, store.rollbackCounter())
        assertEquals(1uL, store.bumpRollbackCounter())
        assertEquals(2uL, store.bumpRollbackCounter())
        assertEquals(2uL, KeystoreSecureStore(context, name).rollbackCounter())
        assertFalse(File(dir, "wrap-key.v1").readBytes().toList().windowed(32).any { it == key.toList() })
    }

    @Test
    fun aDeletedCounterIsRefusedNotReadAsZero() {
        val store = KeystoreSecureStore(context, name)
        store.wrapKey()
        store.bumpRollbackCounter()
        assertTrue(File(dir, "rollback-counter.v1").delete())
        assertTrue(refusedAsState { store.rollbackCounter() })
        assertTrue(refusedAsState { store.bumpRollbackCounter() })
    }

    @Test
    fun aTamperedOrSwappedFileIsRefused() {
        val store = KeystoreSecureStore(context, name)
        store.wrapKey()
        val counter = File(dir, "rollback-counter.v1")
        val bytes = counter.readBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        counter.writeBytes(bytes)
        assertTrue(refusedAsState { store.rollbackCounter() })
        // The key file in the counter's place does not verify as a counter.
        File(dir, "wrap-key.v1").copyTo(counter, overwrite = true)
        assertTrue(refusedAsState { store.rollbackCounter() })
    }
}
