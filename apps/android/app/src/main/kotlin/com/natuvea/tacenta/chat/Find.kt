package com.natuvea.tacenta.chat

import java.text.Normalizer
import java.time.Instant
import java.time.ZoneId
import java.time.temporal.ChronoUnit

// Searching what is on this phone. Nothing typed here is sent anywhere, and
// it finds only friends and chats the person already has.

/** A chat the search found: by its name, or by [line], its newest message with the words. */
class Found(val chat: Chat, val line: ChatLine?)

private val ACCENTS = Regex("[\\u0300-\\u036F]+")

/**
 * Capitals and accents don't matter: "jose" finds "José". Only marks like
 * those go: in Korean and Japanese the parts of a letter make it another.
 */
internal fun plainText(text: String): String =
    Normalizer.normalize(
        Normalizer.normalize(text.lowercase(), Normalizer.Form.NFD).replace(ACCENTS, ""), Normalizer.Form.NFC)

/** [chats] in their order; a chat whose name matches is not looked through. */
fun findChats(chats: List<Chat>, query: String): List<Found> {
    val wanted = plainText(query.trim())
    return chats.mapNotNull { chat ->
        if (plainText(chat.name).contains(wanted)) return@mapNotNull Found(chat, null)
        chat.lines.lastOrNull { it.kind != Kind.NOTICE && plainText(it.text).contains(wanted) }
            ?.let { Found(chat, it) }
    }
}

/** The messages in [chat] with the words, newest first. */
fun findLines(chat: Chat, query: String): List<ChatLine> {
    val wanted = plainText(query.trim())
    return chat.lines.filter { it.kind != Kind.NOTICE && plainText(it.text).contains(wanted) }.asReversed()
}

fun nameMatches(name: String, query: String) = plainText(name).contains(plainText(query.trim()))

/** The heading a name goes under: A to Z, or # for anything else. */
fun letterOf(name: String): String =
    plainText(name).firstOrNull()?.takeIf { it in 'a'..'z' }?.uppercase() ?: "#"

/** [names] under their letters, A to Z, then #. */
fun <T> byLetter(all: List<T>, name: (T) -> String): List<Pair<String, List<T>>> =
    all.groupBy { letterOf(name(it)) }.toList().sortedBy { (letter, _) -> if (letter == "#") "~" else letter }

/** Whole days between [at] and [now] on the calendar; 0 for today or later. */
fun daysAgo(at: Long, now: Long, zone: ZoneId): Long {
    fun day(ms: Long) = Instant.ofEpochMilli(ms).atZone(zone).toLocalDate()
    return ChronoUnit.DAYS.between(day(at), day(now)).coerceAtLeast(0)
}

/** Where in [text] the words are, to show them in colour. */
fun matches(text: String, query: String): List<IntRange> = found(text, query).toList()

/** One at a time: a search through very long texts wants only the first in each. */
private fun found(text: String, query: String) = sequence {
    val wanted = plainText(query.trim())
    if (wanted.isEmpty()) return@sequence
    // Each letter made plain by itself, with where it was in the text. That
    // is slow, so each is done once: a text has the same few again and again.
    val plain = StringBuilder()
    val from = mutableListOf<Int>()
    val known = mutableMapOf<Char, String>()
    var next = 0
    text.forEachIndexed { i, c ->
        known.getOrPut(c) { plainText(c.toString()) }.forEach {
            plain.append(it)
            from.add(i)
            val at = plain.length - wanted.length
            if (at >= next && plain.endsWith(wanted)) {
                yield(from[at]..i)
                next = plain.length
            }
        }
    }
}

/**
 * The part of [text] to show in one line of the results, with the words found
 * in view: no more than the line can hold, however long the text is.
 */
fun around(text: String, query: String): String {
    val line = text.replace('\n', ' ')
    val at = found(line, query).firstOrNull()?.first ?: 0
    if (at <= 24) return line.take(200)
    val start = at - 12
    return "…" + line.substring(if (line[start].isLowSurrogate()) start + 1 else start).take(200)
}
