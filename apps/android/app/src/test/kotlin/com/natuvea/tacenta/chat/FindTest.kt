package com.natuvea.tacenta.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.LocalDateTime
import java.time.ZoneId

class FindTest {
    private fun chat(name: String, vararg texts: String, kind: Kind = Kind.THEIRS) =
        Chat("t/$name").apply { texts.forEachIndexed { i, t -> lines.add(ChatLine("$i", kind, t, i.toLong())) } }

    @Test fun aChatIsFoundByItsNameOrItsMessages() {
        val chats = listOf(chat("anna", "Pizza tonight?", "pizza tomorrow"), chat("Pizzaro", "hello"), chat("ben", "no"))
        val found = findChats(chats, " PIZZA ")
        assertEquals(listOf("anna", "Pizzaro"), found.map { it.chat.name })
        assertEquals("the newest message with the words", "pizza tomorrow", found[0].line?.text)
        assertNull("found by its name", found[1].line)
    }

    @Test fun theAppsOwnNoticesAreNotSearched() =
        assertEquals(0, findChats(listOf(chat("anna", "has a new phone", kind = Kind.NOTICE)), "phone").size)

    /** A server's part of the name is not the person's name. */
    @Test fun oneChatIsSearchedNewestFirst() {
        val chat = chat("anna", "Pizza?", "no", "caf\u00e9, then PIZZA")
        assertEquals(listOf("caf\u00e9, then PIZZA", "Pizza?"), findLines(chat, " pizza ").map { it.text })
        assertEquals(0, findLines(chat("anna", "pizza", kind = Kind.NOTICE), "pizza").size)
    }

    @Test fun onlyThePersonsNameIsSearched() = assertEquals(0, findChats(listOf(Chat("shop/anna")), "shop").size)

    @Test fun capitalsAndAccentsDoNotMatter() {
        assertEquals(true, nameMatches("José", "jose"))
        assertEquals(true, nameMatches("jose", "JOSÉ"))
        assertEquals(false, nameMatches("jose", "josef"))
    }

    /** Taking their marks away would make these other letters. */
    @Test fun koreanAndJapaneseLettersStayWhole() {
        assertEquals(false, nameMatches("산", "사"))
        assertEquals(false, nameMatches("バス", "ハス"))
        assertEquals(true, nameMatches("부산", "산"))
        assertEquals(true, nameMatches("バス停", "バス"))
    }

    @Test fun theWordsFoundAreInView() {
        val long = "a very long message that says nothing until\nthe very end: pizza"
        assertEquals("…very end: pizza", around(long, "Pizza").let { "…" + it.takeLast(15) })
        assertEquals(true, around(long, "Pizza").length < 25)
        assertEquals("pizza first", around("pizza first", "pizza"))
        assertEquals("not there", around("not there", "jose"))
        assertEquals("…n Sunday w. José and co",
            around("We are going to the lake on Sunday w. José and co", "jose"))
    }

    @Test fun onlyALittleOfAVeryLongMessageIsShown() {
        val words = (0 until 16_000).joinToString(" ") { "word$it" }
        assertEquals(200, around(words, "w").length)
        assertEquals(201, around(words, "word9000").length)
        assertEquals(true, around(words, "word15999").endsWith("word15999"))
    }

    @Test fun theWordsFoundAreMarked() {
        assertEquals(listOf(0..3, 9..12), matches("Caf\u00e9 and CAFE", " cafe"))
        // An accent written as a letter of its own belongs to the words.
        assertEquals(listOf(0..3), matches("Cafe\u0301!", "cafe").map { it.first..it.last })
        assertEquals("one after the other", listOf(0..1, 2..3), matches("aaaaa", "aa"))
        assertEquals(emptyList<IntRange>(), matches("hello", "bye"))
        assertEquals(emptyList<IntRange>(), matches("hello", " "))
    }

    @Test fun friendsGoUnderTheirLetters() {
        val sections = byLetter(listOf("7up", "ben", "Élodie", "Bea", "王")) { it }
        assertEquals(listOf("B", "E", "#"), sections.map { it.first })
        assertEquals(listOf("ben", "Bea"), sections[0].second)
        assertEquals("#", letterOf(""))
    }

    @Test fun eachLetterDownTheSideCanBeTouched() {
        val letters = ('A'..'T').map { "$it" }
        assertEquals(letters, letters.indices.map { letterAt(letters, it * 13.5f + 6, 270) })
        assertEquals("A", letterAt(letters, -5f, 270))
        assertEquals("T", letterAt(letters, 400f, 270))
        assertNull("the list went while a finger was on it", letterAt(emptyList(), 50f, 0))
    }

    @Test fun daysAreCountedOnTheCalendar() {
        val zone = ZoneId.of("Asia/Shanghai")
        fun ms(text: String) = LocalDateTime.parse(text).atZone(zone).toInstant().toEpochMilli()
        val now = ms("2026-12-26T00:05")
        assertEquals(0, daysAgo(ms("2026-12-26T00:01"), now, zone))
        assertEquals("minutes ago, but yesterday", 1, daysAgo(ms("2026-12-25T23:59"), now, zone))
        assertEquals(6, daysAgo(ms("2026-12-20T12:00"), now, zone))
        assertEquals("a clock put back", 0, daysAgo(ms("2026-12-27T12:00"), now, zone))
    }
}
