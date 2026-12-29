// The Mac computer's store as the Kotlin head gets it (decision 0162): a
// phone is not a Mac, so it is refused at once, with the reason, and makes
// nothing. On an emulator or a device: `./gradlew -p lib connectedAndroidTest`.
package com.tacenta.sdk

import androidx.test.core.app.ApplicationProvider
import android.content.Context
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.fail
import org.junit.Test
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.touchIdStore

class TouchIdStoreTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun aPhoneIsRefusedTheMacStoreAndNothingIsMade() {
        val dir = File(context.noBackupFilesDir, "tacenta/touch-${System.nanoTime()}")
        try {
            touchIdStore(dir.path, "com.example.tacenta-android-touch")
            fail("a phone has no Touch ID store")
        } catch (e: ClientException.DeviceNotSecureEnough) {
            assertEquals("unsupportedSystem", e.reason)
        }
        assertFalse("nothing is made", dir.exists())
    }
}
