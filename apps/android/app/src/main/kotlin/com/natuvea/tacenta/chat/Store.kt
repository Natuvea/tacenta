package com.natuvea.tacenta.chat

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.util.UUID

enum class Kind { MINE, THEIRS, NOTICE }

/** Where a message of ours stands. */
enum class Sending {
    /** The SDK has not answered yet. */
    UNDERWAY,
    /** The SDK took it, and tries to deliver it. */
    SENT,
    /** The SDK refused it, and will not send it. */
    FAILED,
    /** The app stopped before the SDK answered: it may arrive, or never. */
    UNKNOWN,
}

/**
 * The beginning of a text too long to draw whole in a chat, or null for any
 * other: at most 2,000 characters and 40 lines. Counted in the parts a
 * character can be made of, since one can have thousands.
 */
fun beginning(text: String): String? = endOf(text, 0).takeIf { it < text.length }?.let { text.substring(0, it) + "…" }

/** Where the 2,000 characters or 40 lines from [from] end. */
private fun endOf(text: String, from: Int): Int {
    var at = from
    var lines = 40
    repeat(2_000) {
        if (at == text.length) return at
        if (text[at] in "\n\u000B\u000C\r\u0085\u2028\u2029" && --lines == 0) return at
        at = text.offsetByCodePoints(at, 1)
    }
    return at
}

/**
 * All of [text], to draw one piece under another. A piece ends where a line
 * does, or one could see the cut: [lastLine] says where the last line of a
 * piece starts, and the next piece goes on from there.
 */
fun pieces(text: String, lastLine: (String) -> Int): List<String> = buildList {
    var from = 0
    while (true) {
        val end = endOf(text, from)
        val piece = text.substring(from, end)
        if (end == text.length) { add(piece); return@buildList }
        if (text[end] == '\n') { add(piece); from = end + 1; continue }
        val cut = lastLine(piece).takeIf { it > 0 } ?: piece.length
        add(piece.take(cut).removeSuffix("\n"))
        from += cut
    }
}

/** Whether more than two screens are left: what is [below] the edge of this one, and the [rows] after it. */
fun isFar(below: Int, rows: Sequence<Int>, screen: Int): Boolean {
    var left = below
    // Stops as soon as it knows: a chat can have thousands of rows.
    return left > 2 * screen || rows.any { left += it; left > 2 * screen }
}

/** How many messages from the friend come after the first [seen] of [lines]. */
fun newAfter(seen: Int, lines: List<ChatLine>) = lines.drop(seen).count { it.kind == Kind.THEIRS }

/** One line in a chat: a message, or a grey notice in the middle. */
class ChatLine(
    /** The SDK's id; a message of ours has one of the app's until it is sent. */
    var id: String,
    val kind: Kind,
    val text: String,
    val at: Long,
    var delivered: Boolean = false,
    var sending: Sending = Sending.SENT,
    /** Why the last try did not send it, or why one that came is not saved yet, for the person. */
    var why: String? = null,
) {
    /** What to say under the message, if anything. */
    val status: String? get() {
        val said = when (sending) {
            Sending.UNDERWAY -> "Sending…"
            Sending.SENT -> return why
            Sending.FAILED -> "Not sent. Tap to try again."
            Sending.UNKNOWN -> "We don't know if this was sent. Tap to send it again."
        }
        return why?.let { "$said\n$it" } ?: said
    }

    /** The line in the list of chats, where only the text shows: no more than the line can hold. */
    val preview: String get() = text.take(200).let {
        when (sending) {
            Sending.FAILED -> "Not sent: $it"
            Sending.UNKNOWN -> "Maybe not sent: $it"
            else -> it
        }
    }

    /**
     * Whether it is new to the person: they wrote ours themselves, here or
     * on their computer, so only a friend's gets an alert and is counted.
     */
    val isNews get() = kind == Kind.THEIRS

    /** Whether the person can choose to send it again. */
    val canSendAgain get() = sending == Sending.FAILED || sending == Sending.UNKNOWN
}

/** A chat with one friend, `tenant/username`. */
class Chat(val user: String) {
    val lines = mutableListOf<ChatLine>()
    var unread = 0
    /** No alert when a message comes, and not in the count on the tab. */
    var muted = false
    /** Above the others in the list. */
    var pinned = false
    /** Behind the messages: a wallpaper's key, a photo's file name, or nothing. */
    var background: String? = null
    /** Counts the backgrounds chosen, so that a slow picture can't replace a later choice. */
    var choices = 0
    val name get() = displayName(user)
    val last get() = lines.lastOrNull()
    /** Delivered receipts that came before their message had its id. */
    private val early = mutableSetOf<String>()

    /** A message just typed, in its place in the chat; [send] sends it. */
    fun typed(text: String, at: Long) =
        ChatLine(UUID.randomUUID().toString(), Kind.MINE, text, at, sending = Sending.UNDERWAY)
            .also { lines.add(it) }

    /**
     * Send [line] through [engine], which gives the SDK's id. [changed]
     * keeps the chats: before the engine is asked, so the message is never
     * only in memory, and after. A message that can't be kept is not sent.
     * [say] puts what went wrong in words for the person.
     */
    suspend fun send(
        line: ChatLine, changed: () -> Unit, say: (Exception) -> String, engine: suspend () -> String,
    ) {
        // A second try that fails says nothing about the first.
        val otherwise = if (line.sending == Sending.UNKNOWN) Sending.UNKNOWN else Sending.FAILED
        line.sending = Sending.UNDERWAY
        line.why = null
        try {
            changed()
        } catch (e: IOException) {
            line.sending = otherwise
            line.why = PHONE_FULL
            return
        }
        try {
            line.id = engine()
            line.sending = Sending.SENT
            if (early.remove(line.id)) line.delivered = true
        } catch (e: Exception) {
            line.sending = otherwise
            line.why = say(e)
        }
        if (lines.none { it.sending == Sending.UNDERWAY }) early.clear()
        // If this can't be kept, the file says the outcome is not known.
        try { changed() } catch (e: IOException) {}
    }

    /** A receipt for the message [id]. */
    fun delivered(id: String) {
        val line = lines.firstOrNull { it.id == id }
        if (line != null) line.delivered = true
        else if (lines.any { it.sending == Sending.UNDERWAY }) early.add(id)
    }
}

/** Above every screen while nothing new is taken for want of room. */
const val MAKE_ROOM = "Your phone is full. Make some room, or nothing new can arrive."

/** Above every screen until the person closes it. */
const val COPIES_MISSING = "Some messages you sent from your computer may be missing here."

/** For a message that could not be kept: one typed here is then not sent. */
const val PHONE_FULL = "Your phone is full, so this message isn't saved. Make some room first."

/** What the file name of a photo behind a chat starts with. */
private const val PHOTO = "background-"
private const val NEW_PHOTO = "new-background-"

/** `tenant/username` as a person reads it: the username. */
fun displayName(user: String) = user.substringAfterLast('/')

/**
 * The chats, kept as one file in the app's own storage (encrypted by the
 * phone while it is locked). The messages themselves are this app's to keep:
 * the SDK hands each over once.
 */
class ChatStore(private val file: File) {
    private val tmp = File(file.path + ".tmp")

    constructor(files: File, username: String) : this(File(files, "chats-$username.json"))

    /** Chat backgrounds, beside the chats. */
    private val photos get() = file.absoluteFile.parentFile?.listFiles { f -> f.name.startsWith(PHOTO) } ?: emptyArray()

    /** A picture not yet a chat's background. Throws [IOException] on a full phone. */
    fun writePhoto(jpeg: ByteArray): File {
        val to = File(file.absoluteFile.parentFile, NEW_PHOTO + UUID.randomUUID() + ".jpg")
        try {
            to.writeBytes(jpeg)
        } catch (e: IOException) {
            to.delete()
            throw e
        }
        return to
    }

    /** From [writePhoto] to a background: its name, or null if it can't be. */
    fun takePhoto(written: File): String? {
        val name = written.name.removePrefix("new-")
        return name.takeIf { written.renameTo(File(written.parentFile, name)) }
    }

    /** The file of a background, if it is a photo. */
    fun photo(name: String) = photos.firstOrNull { it.name == name }

    private fun dropNewPhotos() =
        file.absoluteFile.parentFile?.listFiles { f -> f.name.startsWith(NEW_PHOTO) }?.forEach { it.delete() }

    /** Backgrounds no chat has any more go. */
    fun keepPhotos(names: Set<String>) = photos.forEach { if (it.name !in names) it.delete() }

    /** Gone with the account, when it moves to another phone. */
    fun delete() {
        keepPhotos(emptySet())
        dropNewPhotos()
        file.delete()
        // A save that was cut short leaves this one.
        tmp.delete()
    }

    fun load(): Map<String, Chat> = runCatching {
        val root = JSONObject(file.readText())
        root.keys().asSequence().associateWith { user ->
            val o = root.getJSONObject(user)
            Chat(user).apply {
                unread = o.optInt("unread")
                muted = o.optBoolean("muted")
                pinned = o.optBoolean("pinned")
                background = o.optString("background").ifEmpty { null }
                val lines = o.getJSONArray("lines")
                for (i in 0 until lines.length()) {
                    val l = lines.getJSONObject(i)
                    this.lines.add(
                        ChatLine(
                            l.getString("id"),
                            Kind.valueOf(l.getString("kind")),
                            l.getString("text"),
                            l.getLong("at"),
                            l.optBoolean("delivered"),
                            sending(l.optString("sending")),
                            l.optString("why").ifEmpty { null },
                        )
                    )
                }
            }
        }
    }.onSuccess { chats ->
        // What an app that stopped in the middle left. Not if the chats
        // can't be read: then nobody knows which are in use.
        keepPhotos(chats.values.mapNotNull { it.background }.toSet())
        dropNewPhotos()
    }.getOrDefault(emptyMap())

    /** Files from before this was kept hold sent messages only. */
    private fun sending(kept: String) = when (kept) {
        "" -> Sending.SENT
        // Nobody waits for the SDK's answer any more.
        Sending.UNDERWAY.name -> Sending.UNKNOWN
        else -> Sending.valueOf(kept)
    }

    /** Throws [IOException] if the chats could not be written, as on a full phone. */
    fun save(chats: Map<String, Chat>) {
        val root = JSONObject()
        for ((user, chat) in chats) {
            val lines = JSONArray()
            for (l in chat.lines) {
                lines.put(
                    JSONObject()
                        .put("id", l.id).put("kind", l.kind.name).put("text", l.text)
                        .put("at", l.at).put("delivered", l.delivered)
                        .put("sending", l.sending.name).put("why", l.why)
                )
            }
            root.put(user, JSONObject().put("unread", chat.unread).put("muted", chat.muted)
                .put("pinned", chat.pinned).put("background", chat.background).put("lines", lines))
        }
        tmp.writeText(root.toString())
        if (!tmp.renameTo(file)) throw IOException("the chats were not kept")
    }
}
