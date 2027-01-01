package com.natuvea.tacenta.chat

import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import org.json.JSONArray
import org.json.JSONObject

/**
 * The rules of the app and the words for them: the terms, blocking, reports
 * and deleting the account. Every app reads the same file, `apps/policy.json`, so they can't
 * come to say different things.
 */
class Policy(json: String) {
    private val all = JSONObject(json)
    private val email = all.getJSONObject("email")

    /** Higher when the terms change: everyone is asked to agree again. */
    val version = all.getInt("version")
    val terms: String = all.getString("terms")
    val privacy: String = all.getString("privacy")
    private val reportTo = all.getString("reportTo")
    val agreeLines = all.getJSONObject("agree").getJSONArray("lines").strings()
    val reasons = all.getJSONObject("report").getJSONArray("reasons").strings()

    private fun JSONArray.strings() = List(length()) { getString(it) }

    /** The words at [key] of [part], about the friend [name]. */
    fun say(part: String, key: String, name: String = ""): String =
        all.getJSONObject(part).getString(key).replace("{name}", name).replace("{to}", reportTo)

    /**
     * What deleting the account [me] does, line by line, with what a computer
     * or a second account adds: [organisation] is that one's, if it is known.
     */
    fun deleteLines(me: String, computer: Boolean, other: Boolean, organisation: String?): List<String> {
        val part = all.getJSONObject("delete")
        return part.getJSONArray("lines").strings().map { it.replace("{me}", me) } + listOfNotNull(
            if (computer) part.getString("computer") else null,
            if (!other) null
            else organisation?.let { part.getString("other").replace("{other}", it) } ?: part.getString("otherUnknown"),
        )
    }

    /**
     * What a report about [user] says: the reason, and only the messages the
     * person picked, each its time and text, cut at 500 characters.
     */
    fun reportText(user: String, me: String, reason: Int, messages: List<Pair<Long, String>>): String {
        val first = email.getString("body")
            .replace("{user}", user).replace("{reason}", reasons[reason]).replace("{me}", me)
        if (messages.isEmpty()) return first
        val time = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm 'UTC'", java.util.Locale.ROOT).withZone(ZoneOffset.UTC)
        val said = messages.map { (at, whole) ->
            val text = whole.replace("\r\n", "\n")
            val short = if (text.codePointCount(0, text.length) > 500)
                text.substring(0, text.offsetByCodePoints(0, 500)) + "…" else text
            time.format(Instant.ofEpochMilli(at)) + "\n" + short
        }
        return (listOf(first, email.getString("messages").replace("{user}", user)) + said).joinToString("\n\n")
    }

    /** Opens the person's own email app with the report in it. */
    fun reportLink(user: String, text: String): String {
        fun part(text: String) = text.replace("\n", "\r\n").toByteArray().joinToString("") {
            val c = (it.toInt() and 0xFF).toChar()
            if (c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "-._~") "$c" else "%%%02X".format(java.util.Locale.ROOT, c.code)
        }
        return "mailto:$reportTo?subject=${part(email.getString("subject").replace("{user}", user))}&body=${part(text)}"
    }
}
