package com.natuvea.tacenta.chat

import android.content.Context
import android.content.SharedPreferences
import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.Tenant
import java.io.File
import java.io.IOException

// The organisation a person joins with its code, in a build that carries no
// API key of its own. The same rule and words as in Organisation.swift.

private val CODE = Regex("tct_[0-9a-f]{64}")

/**
 * The organisation's code in what was scanned or pasted, or null: its API key
 * and nothing else. So a code can never choose the server.
 */
fun organisationCode(text: String): String? =
    text.trim(' ', '\t', '\r', '\n').takeIf { CODE.matches(it) }

/** What to say about [text], which is not an organisation's code. */
fun notACode(text: String) =
    if (text.trim(' ', '\t', '\r', '\n').startsWith("TACENTA-"))
        "That code is for adding a friend or a computer. Ask your organisation for its own code."
    else "That isn't an organisation's code. Check it and try again."

/** The server knows no such code. */
const val CODE_REFUSED = "This code doesn't work. Ask your organisation for a new one."

/** The same, for a person whose account is open: they can't give another code. */
const val PASSWORD_NEEDS_CODE = "Your organisation's code doesn't work any more, so you can't change your password now."

/** An organisation's code where another is asked for; each place adds what to do instead. */
const val ORGANISATIONS_CODE = "That's your organisation's code."

/**
 * Where one account is kept on this phone: its files and its settings. There
 * are two places, for an account in an organisation beside the one with
 * Tacenta. The first is where the only account always was.
 */
class AccountPlace(private val context: Context, val second: Boolean) {
    val files: File = if (second) File(context.filesDir, "second").apply { mkdirs() } else context.filesDir
    val noBackup: File by lazy {
        if (second) File(context.noBackupFilesDir, "second").apply { mkdirs() } else context.noBackupFilesDir
    }
    val settings: SharedPreferences = context.getSharedPreferences(if (second) "second" else "app", Context.MODE_PRIVATE)
    /** Before the name, where the key store has the account's secrets. */
    val secrets = if (second) "chat-second" else "chat"

    val other get() = AccountPlace(context, !second)

    val username: String? get() = settings.getString("username", null)

    /**
     * The person asked to delete the account here, and the app has yet to
     * clear what it kept or to learn that nothing was deleted. Written before
     * the server is asked, and gone last.
     */
    val deleting get() = settings.getBoolean("deleting", false)

    /** Whether it could be kept. */
    fun setDeleting(on: Boolean) = settings.edit().run { if (on) putBoolean("deleting", true) else remove("deleting") }.commit()

    /** The SDK's state of the account [name]. */
    fun state(name: String) = File(files, "state-$name")

    /**
     * What a deleted account leaves in files goes, once the SDK has let go of
     * its state. That goes first: with the note there and no state, the next
     * start ends what was cut short. By name, because the second place is
     * inside the first.
     */
    fun clearFiles() {
        files.listFiles()?.forEach { if (it.name.startsWith("state-")) it.delete() }
        username?.let { ChatStore(files, it).delete() }
        runCatching { CodeFile(noBackup).remove() }
    }

    /** Then the settings, and the note with them, in one write. What is the app's, and no account's, stays. */
    fun clearSettings() {
        settings.edit().apply { (settings.all.keys - APP_WIDE).forEach { remove(it) } }.commit()
    }

    /** It is for another organisation than the app's own, whose code comes first. */
    val asks get() = settings.getBoolean("asks", false)

    fun use() = AccountPlace(context, false).settings.edit().putBoolean("second", second).commit()

    companion object {
        /** Kept beside the first account's settings. */
        private val APP_WIDE = setOf("second", "push", "askedNotify", "said", "forgetPush")

        /** The one in use. */
        fun current(context: Context) =
            AccountPlace(context, AccountPlace(context, false).settings.getBoolean("second", false))
    }
}

/**
 * Where the code is kept: private to the app and never in a backup, like the
 * SDK's own files.
 */
class CodeFile(folder: File) {
    private val file = File(folder, "organisation-code")
    private val tmp = File(folder, "organisation-code.tmp")

    fun load(): String? = runCatching { file.readText() }.getOrNull()?.let(::organisationCode)

    /** Throws [IOException] if it could not be written, as on a full phone; the one before stays. */
    fun save(code: String) {
        tmp.writeText(code)
        if (!tmp.renameTo(file)) throw IOException("the code was not kept")
    }

    /** Throws [IOException] if it is still there. */
    fun remove() {
        tmp.delete()
        if (!file.delete() && file.exists()) throw IOException("the code is still kept")
    }
}

/**
 * Throws if the server does not know the code this was connected with, which
 * connecting alone does not ask. It asks for an account with no name: the
 * server looks at the code first, then refuses the name, so none is made.
 */
suspend fun Tenant.checkCode() {
    try {
        signUp("", "", null, NoKey)
    } catch (e: ClientException.InvalidUsername) {
        // The code is known.
    }
}

/** For [checkCode], which never gets as far as a key. */
private object NoKey : AccountSigner {
    override fun publicKey() = ByteArray(33)
    override fun sign(message: ByteArray): ByteArray = throw ClientException.State("no key")
}
