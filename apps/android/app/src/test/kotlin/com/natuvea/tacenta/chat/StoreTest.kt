package com.natuvea.tacenta.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Texts too long to draw whole; the same cases as StoreTest.swift. */
class StoreTest {
    @Test fun anOrdinaryMessageIsShownWhole() {
        assertNull(beginning("hello\n\nyou"))
        assertNull(beginning("a".repeat(2_000)))
        assertNull("an emoji is two parts of a String, and one character", beginning("😀".repeat(2_000)))
    }

    @Test fun aVeryLongOneOnlyFromItsBeginning() {
        assertEquals("é".repeat(2_000) + "…", beginning("é".repeat(100_000)))
        assertEquals("no half of an emoji", "😀".repeat(2_000) + "…", beginning("😀".repeat(2_001)))
        assertEquals("one of many lines", 39, beginning("a\n".repeat(500))?.count { it == '\n' })
        assertEquals("one endless character", 2_001, beginning("a" + "\u0301".repeat(100_000))?.length)
    }

    /** Lines here are ten characters long; [pieces] cuts where one starts. */
    private fun lastLine(piece: String) =
        piece.lastIndexOf('\n').let { it + 1 + (piece.length - it - 1 - 1).coerceAtLeast(0) / 10 * 10 }

    @Test fun allOfALongTextIsInItsPieces() {
        val solid = (0 until 10_000).joinToString("") { "${it % 10}" }
        val cut = pieces(solid, ::lastLine)
        assertEquals(solid, cut.joinToString(""))
        assertEquals("each is whole lines", listOf(0), cut.dropLast(1).map { it.length % 10 }.distinct())
        assertEquals("a piece ends with the text's own line", "a\n".repeat(200), pieces("a\n".repeat(200), ::lastLine).joinToString("\n"))
        assertEquals("empty lines stay", "\n".repeat(200), pieces("\n".repeat(200), ::lastLine).joinToString("\n"))
        val mixed = ("b".repeat(1_995) + "\n\n").repeat(3) + "c"
        assertEquals(mixed.count { it == 'b' }, pieces(mixed, ::lastLine).sumOf { piece -> piece.count { it == 'b' } })
        assertEquals("one endless line", listOf(2_000, 2_000, 1), pieces("a".repeat(4_001)) { 0 }.map { it.length })
        assertEquals(listOf("short"), pieces("short", ::lastLine))
    }

    @Test fun theWayBackShowsAfterMoreThanTwoScreens() {
        assertFalse("at the end", isFar(-8, emptySequence(), 1_000))
        assertFalse("two screens", isFar(500, sequenceOf(700, 800), 1_000))
        assertTrue("a little more", isFar(500, sequenceOf(700, 801), 1_000))
        assertTrue("one very high message", isFar(2_001, emptySequence(), 1_000))
        var asked = 0
        assertTrue(isFar(0, generateSequence { asked++; 100 }, 1_000))
        assertEquals("only as many rows as it takes", 21, asked)
    }

    @Test fun onlyTheFriendsMessagesNotSeenYetAreNew() {
        val lines = listOf(Kind.THEIRS, Kind.THEIRS, Kind.MINE, Kind.NOTICE, Kind.THEIRS).mapIndexed { i, kind -> ChatLine("$i", kind, "hello", 1) }
        assertEquals(3, newAfter(0, lines))
        assertEquals("the reader scrolled past one", 2, newAfter(1, lines))
        assertEquals(1, newAfter(2, lines))
        assertEquals("at the end", 0, newAfter(5, lines))
    }

    @Test fun theListOfChatsGetsNoMoreThanALineOfAMessage() {
        fun line(text: String, sending: Sending) = ChatLine("1", Kind.MINE, text, 1, sending = sending).preview
        assertEquals("Not sent: hello", line("hello", Sending.FAILED))
        assertEquals(200, line("a".repeat(100_000), Sending.SENT).length)
    }
}
