package com.natuvea.tacenta.chat

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException

/** A message we send: kept before it goes, and never lost or doubled quietly. */
class SendTest {
    @get:Rule val folder = TemporaryFolder()
    private val file by lazy { folder.root.resolve("chats-me.json") }
    private val store by lazy { ChatStore(file) }
    private val chat = Chat("t/sam")
    private val save = { store.save(mapOf(chat.user to chat)) }

    private suspend fun send(line: ChatLine, engine: suspend () -> String) =
        chat.send(line, save, { "No internet." }, engine)

    /** The chat as the app finds it after a restart. */
    private fun reopened() = store.load().getValue(chat.user)

    @Test fun aMessageIsKeptBeforeItIsSent() = runBlocking {
        var kept: ChatLine? = null
        send(chat.typed("hello", 1)) { kept = reopened().last; "id" }
        assertEquals("hello", kept?.text)
        assertEquals("the app stopped before the answer", Sending.UNKNOWN, kept?.sending)
        assertTrue(kept!!.canSendAgain)
    }

    @Test fun aSentMessageIsKeptAsSentUnderItsId() = runBlocking {
        send(chat.typed("hello", 1)) { "id" }
        val line = reopened().lines.single()
        assertEquals("id", line.id)
        assertEquals(Sending.SENT, line.sending)
        assertNull(line.status)
        assertFalse(line.canSendAgain)
    }

    @Test fun aRefusedMessageStaysAndCanBeSentAgain() = runBlocking {
        val line = chat.typed("hello", 1)
        send(line) { throw IOException() }
        assertEquals("hello", reopened().lines.single().text)
        assertEquals("Not sent. Tap to try again.\nNo internet.", reopened().lines.single().status)
        assertEquals("Not sent: hello", reopened().last?.preview)
        send(line) { "id" }
        assertEquals(listOf("id"), reopened().lines.map { it.id })
        assertNull("nothing still says it was not sent", reopened().lines.single().status)
        assertEquals("hello", reopened().last?.preview)
    }

    @Test fun aMessageThatCantBeKeptIsNotSentAndSaysSo() = runBlocking {
        // Nothing can be written: the file's place is taken by a folder.
        file.resolveSibling(file.name + ".tmp").mkdirs()
        val line = chat.typed("hello", 1)
        var asked = false
        send(line) { asked = true; "id" }
        assertFalse(asked)
        assertEquals("Not sent. Tap to try again.\n$PHONE_FULL", line.status)
        file.resolveSibling(file.name + ".tmp").delete()
        send(line) { "id" }
        assertEquals(Sending.SENT, reopened().lines.single().sending)
    }

    @Test fun aSecondTryThatFailsDoesNotSayTheFirstWasNotSent() = runBlocking {
        val line = chat.typed("hello", 1)
        line.sending = Sending.UNKNOWN
        send(line) { throw IOException() }
        assertEquals(Sending.UNKNOWN, reopened().lines.single().sending)
    }

    @Test fun messagesStayInTheOrderTyped() = runBlocking {
        val slow = CompletableDeferred<String>()
        val first = launch(start = CoroutineStart.UNDISPATCHED) { send(chat.typed("one", 1)) { slow.await() } }
        send(chat.typed("two", 2)) { "2" }
        slow.complete("1")
        first.join()
        assertEquals(listOf("1" to "one", "2" to "two"), reopened().lines.map { it.id to it.text })
    }

    @Test fun aReceiptFindsItsLineAfterTheIdAndBefore() = runBlocking {
        send(chat.typed("one", 1)) { "1" }
        chat.delivered("1")
        send(chat.typed("two", 2)) { chat.delivered("2"); "2" }
        send(chat.typed("three", 3)) { "3" }
        assertEquals(listOf(true, true, false), reopened().lines.map { it.delivered })
    }

    @Test fun aFileFromBeforeStillLoads() {
        file.writeText(
            """{"t/sam":{"unread":2,"lines":[
                {"id":"a","kind":"MINE","text":"hi","at":1,"delivered":true},
                {"id":"b","kind":"THEIRS","text":"yo","at":2,"delivered":false},
                {"id":"c","kind":"NOTICE","text":"Not sent. Check your internet and try again.","at":3,"delivered":false}]}}"""
        )
        val old = reopened()
        assertEquals(2, old.unread)
        assertEquals(listOf("a", "b", "c"), old.lines.map { it.id })
        assertTrue(old.lines[0].delivered)
        assertTrue(old.lines.all { it.sending == Sending.SENT && it.status == null })
    }
}
