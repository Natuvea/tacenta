package com.natuvea.tacenta.chat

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
