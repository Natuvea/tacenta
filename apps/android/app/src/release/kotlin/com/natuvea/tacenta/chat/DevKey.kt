package com.natuvea.tacenta.chat

import android.content.Context
import uniffi.tacenta_ffi.AccountSigner

/** A release build always uses the Keystore: there is no software key. */
object DevKey {
    const val onEmulator = false
    fun create(context: Context, name: String): AccountSigner? = null
    fun load(context: Context, name: String): AccountSigner? = null
}
