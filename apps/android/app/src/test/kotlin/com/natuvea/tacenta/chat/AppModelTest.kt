package com.natuvea.tacenta.chat

import android.content.ContextWrapper
import android.content.SharedPreferences
import android.content.pm.PackageManager
import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uniffi.tacenta_ffi.Address
import uniffi.tacenta_ffi.Alert
import uniffi.tacenta_ffi.BackupState
import uniffi.tacenta_ffi.Checked
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.ContactChecks
import uniffi.tacenta_ffi.Content
import uniffi.tacenta_ffi.DeleteWith
import uniffi.tacenta_ffi.DeletionState
import uniffi.tacenta_ffi.Devices
import uniffi.tacenta_ffi.Incoming
import uniffi.tacenta_ffi.Messages
import uniffi.tacenta_ffi.NoPointer
import uniffi.tacenta_ffi.Profile
import uniffi.tacenta_ffi.PushToken
import java.io.File
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList

/** The model on the computer, with a made-up SDK client and no network. */
class AppModelTest {
    @get:Rule val folder = TemporaryFolder()
    private val crashes: MutableList<Throwable> = Collections.synchronizedList(mutableListOf())
    private var before: Thread.UncaughtExceptionHandler? = null
    private val phone by lazy { FakePhone(folder.root) }
    private val model by lazy { AppModel(phone, "tct_" + "0".repeat(64)).apply { mayNotify = phone::mayNotify } }
    private val client = FakeClient()

    /** On a phone, an exception that nothing catches closes the app. */
    @Before fun watchForCrashes() {
        before = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> crashes.add(e) }
    }

    @After fun noCrash() {
        Thread.setDefaultUncaughtExceptionHandler(before)
        assertEquals(emptyList<Throwable>(), crashes)
    }

    private suspend fun <T> main(block: suspend () -> T): T = withContext(Dispatchers.Main) { block() }

    private suspend fun until(what: String, met: () -> Boolean) = try {
        withTimeout(5_000) { while (!main { met() }) delay(5) }
    } catch (e: Exception) {
        throw AssertionError("never: $what", e)
    }

    /** Signed in and on screen. */
    private suspend fun open(name: String = "anna", c: FakeClient = client) = main {
        model.cameToForeground()
        model.movedHere(name, "key", c)
    }

    /** Nothing can be written: a folder is in the way of the file. */
    private fun fillPhone(name: String = "anna") = folder.root.resolve("chats-$name.json.tmp").mkdirs()

    private fun makeRoom(name: String = "anna") = folder.root.resolve("chats-$name.json.tmp").delete()

    private fun lines(user: String) = model.chats[user]?.lines?.map { it.text } ?: emptyList()

    // A full phone

    @Test fun aChatOpensOnAFullPhone() = runBlocking {
        open()
        fillPhone()
        main { model.openChat("t/sam") }
        assertEquals(0, main { model.chats.getValue("t/sam").unread })
    }

    @Test fun anAlertOnAFullPhoneShowsAndIsAcknowledged() = runBlocking {
        open()
        until("the first look") { client.looks > 0 }
        fillPhone()
        client.alerts.add(Alert("1", "computerAdded", "t/sam"))
        main { model.refresh() }
        assertEquals(1, main { lines("t/sam").size })
        assertEquals(emptyList<Alert>(), client.alerts.toList())
    }

    @Test fun messagesAndReceiptsGoOnOnAFullPhone() = runBlocking {
        open()
        main { model.send("hello", to = "t/sam") }
        until("sent") { model.chats.getValue("t/sam").last?.sending == Sending.SENT }
        val id = main { model.chats.getValue("t/sam").last!!.id }
        fillPhone()
        client.incoming.add(Incoming.Delivered("t/sam", id))
        client.incoming.add(Incoming.Message("t/sam", Content.Text("hi"), "x"))
        // Within the 5 seconds a failed loop waits before it goes on.
        withTimeout(3_000) { while (main { lines("t/sam") } != listOf("hello", "hi")) delay(5) }
        assertTrue(main { model.chats.getValue("t/sam").lines.first().delivered })
    }

    // Written on the person's computer

    private fun copy(id: String, text: String) = client.incoming.add(Incoming.Sent("t/sam", Content.Text(text), id))

    /** Everything given is dealt with: the loop asks for more. */
    private suspend fun askedAfter(items: Int, from: Int) = until("dealt with") { client.asked == from + items }

    @Test fun whatIWroteOnMyComputerIsMineAndNoNews() = runBlocking {
        open()
        until("the loop runs") { client.asked == 1 }
        main { model.wentToBackground() }
        copy("a", "from my computer")
        copy("a", "from my computer")
        askedAfter(2, from = 1)
        val line = kept().getValue("t/sam").lines.single()
        assertEquals(listOf("a", "from my computer", Kind.MINE, null), listOf(line.id, line.text, line.kind, line.status))
        assertEquals(1, main { lines("t/sam").size })
        assertEquals(0, main { model.unread() })
        assertEquals(0, phone.alertsTried)
    }

    @Test fun whatIWroteOnMyComputerWaitsForRoomToo() = runBlocking {
        open()
        until("the loop runs") { client.asked == 1 }
        fillPhone()
        copy("a", "from my computer")
        until("it waits, and says why") { model.waitsForRoom && model.chats["t/sam"]?.last?.status == PHONE_FULL }
        delay(200)
        assertEquals("the SDK is not told that it is stored", 1, client.asked)
        makeRoom()
        withTimeout(7_000) { while (client.asked == 1) delay(5) }
        val chat = kept().getValue("t/sam")
        assertEquals(listOf("a"), chat.lines.map { it.id })
        assertNull(chat.last?.status)
        assertEquals(0, chat.unread)
        assertEquals(0, main { model.unread() })
    }

    @Test fun aMessageGoesToAPerson() = runBlocking {
        open()
        main { model.send("hello", to = "t/sam") }
        until("sent") { model.chats.getValue("t/sam").last?.sending == Sending.SENT }
        assertEquals(listOf("t/sam"), client.sentTo.toList())
    }

    @Test fun missingCopiesAreToldAboveAndNotInAChatWithMyself() = runBlocking {
        open()
        until("the loop runs") { client.asked == 1 }
        client.incoming.add(Incoming.Unreadable("t/sam"))
        // Somebody in another tenant may have the same name.
        client.incoming.add(Incoming.Unreadable("other/anna"))
        askedAfter(2, from = 1)
        assertFalse(main { model.copiesMissing })
        client.incoming.add(Incoming.Unreadable("t/anna"))
        client.incoming.add(Incoming.Unreadable("t/anna"))
        askedAfter(4, from = 1)
        assertTrue(main { model.copiesMissing })
        assertEquals(setOf("t/sam", "other/anna"), main { model.chats.keys.toSet() })
        // Until the person closes it, also after a restart.
        val again = AppModel(phone)
        main { again.movedHere("anna", "key", FakeClient()) }
        assertTrue(main { again.copiesMissing })
        main { again.setCopiesMissing(false) }
        val last = AppModel(phone)
        main { last.movedHere("anna", "key", FakeClient()) }
        assertFalse(main { last.copiesMissing })
    }

    @Test fun aMessageFromMyselfOpensNoChatWithMyself() = runBlocking {
        open()
        until("the loop runs") { client.asked == 1 }
        main { model.wentToBackground() }
        // Somebody in another tenant may have the same name.
        says("other/anna", "hi")
        askedAfter(1, from = 1)
        assertFalse(main { model.copiesMissing })
        val alerts = phone.alertsTried
        says("t/anna", "to myself")
        askedAfter(2, from = 1)
        assertEquals(setOf("other/anna"), main { model.chats.keys.toSet() })
        assertEquals(1, main { model.unread() })
        assertEquals(alerts, phone.alertsTried)
        // It is told above the chats, as what is missing is.
        assertTrue(main { model.copiesMissing })
    }

    // Details

    private fun says(user: String, text: String) =
        client.incoming.add(Incoming.Message(user, Content.Text(text), "$user $text"))

    private fun kept(name: String = "anna") = ChatStore(folder.root.resolve("chats-$name.json")).load()

    @Test fun aMutedFriendWritesWithoutAnAlertOrACount() = runBlocking {
        open()
        assertTrue(main { model.setMuted("t/sam", true) })
        main { model.wentToBackground() }
        says("t/sam", "hi")
        until("sam's is there") { lines("t/sam") == listOf("hi") }
        assertEquals(0, phone.alertsTried)
        says("t/kim", "hello")
        until("kim's is there") { lines("t/kim") == listOf("hello") }
        until("kim's alert") { phone.alertsTried == 1 }
        assertEquals(1, main { model.unread() })
        assertEquals(1, main { model.chats.getValue("t/sam").unread })
        assertTrue(kept().getValue("t/sam").muted)
    }

    @Test fun aFriendCanBeBlockedAndUnblocked() = runBlocking {
        client.friends = listOf(Checked("t/sam", null, null, null, false, false))
        open()
        main { model.setBlocked("t/sam", true) }
        assertTrue(main { model.isBlocked("t/sam") })
        main { model.setBlocked("t/sam", false) }
        assertFalse(main { model.isBlocked("t/sam") })
        client.refuses = true
        assertTrue(runCatching { main { model.setBlocked("t/sam", true) } }.exceptionOrNull() is ClientException.State)
        assertFalse(main { model.isBlocked("t/sam") })
    }

    @Test fun aLookFromBeforeABlockDoesNotUndoIt() = runBlocking {
        client.friends = listOf(Checked("t/sam", null, null, null, false, false))
        open()
        until("the first look") { client.looks > 0 }
        val late = CompletableDeferred<Unit>()
        client.lateList = late
        val look = launch(Dispatchers.Main) { model.refresh() }
        until("the look has its list") { client.lateList == null }
        main { model.setBlocked("t/sam", true) }
        late.complete(Unit)
        look.join()
        assertTrue(main { model.isBlocked("t/sam") })
    }

    @Test fun aDeletedFriendIsGoneWithTheChat() = runBlocking {
        client.friends = listOf(Checked("t/sam", null, null, null, false, false))
        open()
        says("t/sam", "hi")
        until("it is there") { lines("t/sam").isNotEmpty() }
        client.refuses = true
        main { model.deleteFriend("t/sam") }
        assertTrue(main { model.friends.isEmpty() && "t/sam" !in model.chats })
        assertFalse("t/sam" in kept())
    }

    @Test fun theTermsAreAskedOnceForEachAccountAndVersion() = runBlocking {
        val text = File("../../policy.json").readText()
        fun app(json: String = text) = AppModel(phone, "", policyText = { json })
        val first = app()
        assertTrue(main { first.mustAgree })
        main { first.agree() }
        assertFalse(main { first.mustAgree || app().mustAgree })
        val next = org.json.JSONObject(text).run { put("version", getInt("version") + 1) }.toString()
        assertTrue(main { app(next).mustAgree })
        // The account leaves: the next one here agrees anew.
        client.profile = profile(moved = true)
        open()
        until("the account left") { model.phase == AppModel.Phase.SIGNED_OUT }
        assertTrue(main { app().mustAgree })
    }

    @Test fun aPinnedChatStaysOnTop() = runBlocking {
        open()
        says("t/sam", "first")
        until("sam's is there") { lines("t/sam").isNotEmpty() }
        val first = System.currentTimeMillis()
        while (System.currentTimeMillis() <= first) delay(1)
        says("t/kim", "second")
        until("kim's is there") { lines("t/kim").isNotEmpty() }
        assertEquals(listOf("t/kim", "t/sam"), main { model.sortedChats.map { it.user } })
        assertTrue(main { model.setPinned("t/sam", true) })
        assertEquals(listOf("t/sam", "t/kim"), main { model.sortedChats.map { it.user } })
        assertTrue(kept().getValue("t/sam").pinned)
    }

    @Test fun aClearedChatIsGoneFromTheFileToo() = runBlocking {
        open()
        says("t/sam", "secret plan")
        until("it is there") { lines("t/sam").isNotEmpty() }
        assertTrue(main { model.setPinned("t/sam", true) })
        assertTrue(main { model.clearChat("t/sam") })
        // Not on the Chats screen, pinned or not.
        assertEquals(emptyList<String>(), main { model.sortedChats.map { it.user } })
        assertTrue("secret plan" !in folder.root.resolve("chats-anna.json").readText())
        assertEquals(0, main { model.unread() })
        says("t/sam", "again")
        until("the next one shows") { lines("t/sam") == listOf("again") }
        assertTrue(main { model.sortedChats.single().pinned })
    }

    @Test fun aClearedMessageThatWaitedForRoomDoesNotComeBack() = runBlocking {
        open()
        until("the first look") { client.looks > 0 }
        fillPhone()
        says("t/sam", "hi")
        until("it waits") { model.waitsForRoom }
        makeRoom()
        assertTrue(main { model.clearChat("t/sam") })
        // At once, not at the next try 5 seconds on: asking for the next item
        // is what tells the SDK that this one is dealt with.
        withTimeout(2_000) { while (main { model.waitsForRoom }) delay(20) }
        assertEquals(emptyList<String>(), main { lines("t/sam") })
        says("t/sam", "next")
        until("the next one shows") { lines("t/sam") == listOf("next") }
        assertEquals(listOf("next"), kept().getValue("t/sam").lines.map { it.text })
    }

    private fun photos() = folder.root.list()!!.filter { "background-" in it }

    @Test fun aSlowPhotoDoesNotReplaceALaterChoice() = runBlocking {
        open()
        val go = CountDownLatch(1)
        val slow = async { main { model.setPhoto("t/sam") { go.await(); byteArrayOf(1) } } }
        until("it is under way") { model.chats["t/sam"]?.choices == 1 }
        assertEquals(true, main { model.setPhoto("t/sam") { byteArrayOf(2) } })
        go.countDown()
        assertNull(slow.await())
        // One that can't be read says nothing either, once it is late.
        val again = CountDownLatch(1)
        val bad = async { main { model.setPhoto("t/sam") { again.await(); throw IllegalStateException("no picture") } } }
        until("it is under way too") { model.chats["t/sam"]?.choices == 4 }
        assertEquals(true, main { model.setPhoto("t/sam") { byteArrayOf(2) } })
        again.countDown()
        assertNull(bad.await())
        val name = main { model.chats.getValue("t/sam").background!! }
        assertEquals(listOf(name), photos())
        assertTrue(folder.root.resolve(name).readBytes().contentEquals(byteArrayOf(2)))
    }

    @Test fun aLatePhotoThatCannotBeKeptSaysNothingOverALaterChoice() = runBlocking {
        open()
        val go = CountDownLatch(1)
        val slow = async { main { model.setPhoto("t/sam") { go.await(); byteArrayOf(1) } } }
        until("it is under way") { model.chats["t/sam"]?.choices == 1 }
        assertTrue(main { model.setBackground("t/sam", "sunset") })
        assertTrue(folder.root.setWritable(false))
        try {
            go.countDown()
            assertNull(slow.await())
            // The same with no later choice does say so.
            assertEquals(false, main { model.setPhoto("t/sam") { byteArrayOf(1) } })
        } finally {
            folder.root.setWritable(true)
        }
        assertEquals("sunset", main { model.chats.getValue("t/sam").background })
    }

    @Test fun friendsShowBeforeTheRestOfALook() = runBlocking {
        val slow = CompletableDeferred<Unit>()
        client.friends = listOf(Checked("t/sam", null, null, null, false, false))
        client.slowProfile = slow
        var shown = 0
        main { model.onChange = { shown = maxOf(shown, model.friends.size) } }
        open()
        until("the friends are shown") { shown == 1 }
        assertEquals(0, client.looks)
        slow.complete(Unit)
        until("the look ended") { client.looks > 0 }
    }

    @Test fun whatAStoppedAppLeftGoesAtTheNextStart() {
        val store = ChatStore(folder.root.resolve("chats-anna.json"))
        val used = store.takePhoto(store.writePhoto(byteArrayOf(1)))!!
        store.takePhoto(store.writePhoto(byteArrayOf(2)))
        store.writePhoto(byteArrayOf(3))
        store.save(mapOf("t/sam" to Chat("t/sam").apply { background = used }))
        assertEquals(3, photos().size)
        store.load()
        assertEquals(listOf(used), photos())
        // Chats that can't be read say nothing about what is in use.
        folder.root.resolve("chats-anna.json").writeText("{")
        store.load()
        assertEquals(listOf(used), photos())
    }

    @Test fun aBackgroundIsKeptAndTheOldPhotoGoes() = runBlocking {
        open()
        assertEquals(true, main { model.setPhoto("t/sam") { byteArrayOf(1) } })
        assertEquals(true, main { model.setPhoto("t/kim") { byteArrayOf(2) } })
        val (sams, kims) = kept().run { getValue("t/sam").background!! to getValue("t/kim").background!! }
        assertEquals(setOf(sams, kims), photos().toSet())
        assertTrue(main { model.photo(sams)!!.readBytes().contentEquals(byteArrayOf(1)) })
        assertTrue(main { model.setBackground("t/sam", "sunset") })
        assertEquals("sunset", kept().getValue("t/sam").background)
        assertEquals(listOf(kims), photos())
        // Nothing of it stays when the account leaves.
        ChatStore(folder.root.resolve("chats-anna.json")).delete()
        assertEquals(emptyList<String>(), photos())
    }

    @Test fun onAFullPhoneTheOldBackgroundStays() = runBlocking {
        open()
        assertEquals(true, main { model.setPhoto("t/sam") { byteArrayOf(1) } })
        val before = photos()
        fillPhone()
        assertTrue(main { model.setPhoto("t/sam") { byteArrayOf(2) } == false && !model.setBackground("t/sam", null) })
        assertEquals(before, photos())
        assertEquals(before.single(), main { model.chats.getValue("t/sam").background })
    }

    @Test fun onAFullPhoneDetailsChangeNothing() = runBlocking {
        open()
        says("t/sam", "hi")
        until("it is there") { lines("t/sam").isNotEmpty() }
        fillPhone()
        assertTrue(main { !model.clearChat("t/sam") && !model.setMuted("t/sam", true) && !model.setPinned("t/sam", true) })
        assertEquals(listOf("hi"), main { lines("t/sam") })
        assertTrue(main { model.chats.getValue("t/sam").run { !muted && !pinned && unread == 1 } })
        assertEquals(1, kept().getValue("t/sam").lines.size)
    }

    /** Asking for the next item tells the SDK, and so the sender, that the message is stored. */
    @Test fun aFriendsMessageIsNotTakenUntilItIsKept() = runBlocking {
        open()
        until("the loop runs") { client.asked == 1 }
        fillPhone()
        val asked = client.asked
        client.incoming.add(Incoming.Message("t/sam", Content.Text("hi"), "x"))
        until("shown, and why it waits") { model.chats["t/sam"]?.last?.status == PHONE_FULL }
        // The app goes to the background and back: it still waits.
        main { model.wentToBackground(); model.cameToForeground() }
        // The rest of the app goes on.
        main { model.refresh(); model.openChat("t/kim"); model.send("hello", to = "t/kim") }
        until("ours says so too") { model.chats.getValue("t/kim").last?.why == PHONE_FULL }
        delay(300)
        assertEquals("not asked for the next", asked, client.asked)
        assertTrue("said above every screen", model.waitsForRoom)
        assertFalse(folder.root.resolve("chats-anna.json").exists() && "hi" in folder.root.resolve("chats-anna.json").readText())
        makeRoom()
        withTimeout(7_000) { while (client.asked == asked) delay(5) }
        val kept = ChatStore(folder.root.resolve("chats-anna.json")).load().getValue("t/sam")
        assertEquals(listOf("hi"), kept.lines.map { it.text })
        assertEquals(1, kept.unread)
        assertNull(kept.last?.status)
        until("said no more") { !model.waitsForRoom }
    }

    @Test fun theWaitForRoomEndsWithTheAccount() = runBlocking {
        open()
        fillPhone()
        client.incoming.add(Incoming.Message("t/sam", Content.Text("hi"), "x"))
        until("it waits") { model.chats["t/sam"]?.last?.status == PHONE_FULL }
        val asked = client.asked
        client.profile = profile(moved = true)
        main { model.refresh() }
        makeRoom()
        open("carl", FakeClient())
        assertFalse(model.waitsForRoom)
        delay(5_500)
        assertEquals(asked, client.asked)
        assertTrue(main { model.chats.isEmpty() })
    }

    @Test fun aMessageOnAFullPhoneSaysItIsNotSaved() = runBlocking {
        open()
        fillPhone()
        main { model.openChat("t/sam"); model.send("hello", to = "t/sam") }
        until("said so") { model.chats.getValue("t/sam").last?.why == PHONE_FULL }
        assertEquals(Sending.FAILED, main { model.chats.getValue("t/sam").last?.sending })
        assertEquals(0, client.sent)
    }

    // A push wake

    /** Takes as long as a wake may: 14 seconds. */
    @Test fun aWakeThatRunsOutOfTimeStillDisconnects() = runBlocking {
        alreadyStarted()
        main { model.movedHere("anna", "key", client) }
        until("disconnected, as no screen is open") { client.log.toList() == listOf("pause") }
        client.log.clear()
        client.slowResume = 11_000
        val from = System.nanoTime()
        model.wake()
        val took = (System.nanoTime() - from) / 1_000_000
        assertEquals(listOf("resume", "pause"), client.log.toList())
        assertTrue("$took ms, and a pause may take 5 of Google's 20 seconds", took < 15_000)
    }

    /** A start would ask the network. */
    private fun alreadyStarted() = AppModel::class.java.getDeclaredField("starting").run {
        isAccessible = true
        set(model, Job().apply { complete() })
    }

    // Alerts

    @Test fun aNoticeComesOnceThoughTheAppGoesToTheBackground() = runBlocking {
        client.alerts.add(Alert("1", "computerAdded", "t/sam"))
        client.alerts.add(Alert("2", "newPhone", "t/kim"))
        client.busy = CompletableDeferred()
        open()
        until("the first notice") { lines("t/sam").size == 1 }
        main { model.wentToBackground() }
        until("paused") { "pause" in client.log }
        client.busy!!.complete(Unit)
        delay(200)
        main { model.cameToForeground() }
        until("both notices") { lines("t/kim").isNotEmpty() && client.alerts.isEmpty() }
        main { model.refresh() }
        assertEquals(listOf(1, 1), main { listOf(lines("t/sam").size, lines("t/kim").size) })
    }

    @Test fun aNoticeComesOnceThoughTwoLooksGetTheAlert() = runBlocking {
        open()
        until("the first look") { client.looks > 0 }
        client.alerts.add(Alert("1", "computerAdded", "t/sam"))
        client.busy = CompletableDeferred()
        val looks = client.looks
        val two = List(2) { model.scope.launch { model.refresh() } }
        until("both have the alert") { client.looks >= looks + 2 }
        client.busy!!.complete(Unit)
        two.forEach { it.join() }
        assertEquals(1, main { lines("t/sam").size })
        assertEquals(emptyList<Alert>(), client.alerts.toList())
        // Another client counts its alerts from 1 again.
        val next = FakeClient()
        next.alerts.add(Alert("1", "newPhone", "t/sam"))
        open("anna", next)
        until("the new client's notice") { next.alerts.isEmpty() }
        assertTrue(main { lines("t/sam").last() }.startsWith("sam has a new phone"))
    }

    /** Google's token, once the app has looked for one: this build has no Firebase, and the line under the switch says so. */
    private suspend fun gotToken() {
        until("there is none yet") { model.pushProblem != null }
        model.gotPushToken("a token from Google")
    }

    /** They may have gone off with no connection, or for an account that was not open. */
    @Test fun atEachConnectTheServerHearsOnceThatAlertsAreOff() = runBlocking {
        main { model.setPush(false) }
        client.pushFails = ClientException.Network("lost")
        open()
        until("it was tried") { client.pushed.size == 1 }
        for (connects in 2..3) {
            main { model.wentToBackground(); model.cameToForeground() }
            until("it is told again") { client.pushed.size == connects }
            client.pushFails = null
        }
        delay(100)
        assertEquals(listOf(null, null, null), client.pushed.toList())
        assertNull(main { model.pushProblem })
        // Not while they are on.
        main { model.setPush(true) }
        gotToken()
        until("the token") { client.pushed.size == 4 }
        main { model.wentToBackground(); model.cameToForeground() }
        until("connected again") { client.pushed.size == 5 }
        assertEquals(List(2) { "a token from Google" }, client.pushed.drop(3).map { it?.token })
    }

    /** Turned off and on again, or on and off, before the server has heard the first. */
    @Test fun theServerEndsWithWhatThePersonChoseLast() = runBlocking {
        open()
        gotToken()
        until("the server has it") { client.pushNow != null }
        for (on in listOf(true, false)) {
            val before = client.pushed.size
            val slow = CompletableDeferred<Unit>()
            client.slowPush = slow
            model.scope.launch { model.setPush(!on) }
            until("the first is slow to arrive") { client.pushed.size == before + 1 }
            client.slowPush = null
            model.scope.launch { model.setPush(on) }
            delay(50)
            slow.complete(Unit)
            until("both arrived") { client.arrived.get() == before + 2 }
            assertEquals("alerts on: $on", on, client.pushNow != null)
        }
    }

    /** What the server says of the token is for the line under the switch, and only while alerts are on. */
    @Test fun withAlertsOffNothingIsSaidOfTheToken() = runBlocking {
        open()
        client.pushFails = ClientException.InvalidArgument("this device cannot be woken by push")
        gotToken()
        until("it is said") { model.pushProblem?.contains("this server") == true }
        val slow = CompletableDeferred<Unit>()
        client.slowPush = slow
        var shown: String? = "not yet"
        model.onChange = { shown = model.pushProblem }
        val off = model.scope.launch { model.setPush(false) }
        until("off is slow to arrive") { client.pushed.last() == null }
        assertNull("gone at once", main { shown })
        slow.complete(Unit)
        off.join()
        assertNull(main { model.pushProblem })
        // Refused only after they went off.
        val late = CompletableDeferred<Unit>()
        client.slowPush = late
        main { model.setPush(true) }
        until("the token is on its way") { client.pushed.last() != null }
        val before = client.arrived.get()
        val last = model.scope.launch { model.setPush(false) }
        until("they are off") { !model.pushOn }
        late.complete(Unit)
        last.join()
        until("both answered") { client.arrived.get() == before + 2 }
        assertNull(main { model.pushProblem })
    }

    // The account leaves

    @Test fun aLateAlertForTheLastAccountDoesNotReachTheNext() = runBlocking {
        open()
        until("the first look") { client.looks > 0 }
        client.alerts.add(Alert("1", "computerAdded", "t/sam"))
        client.alerts.add(Alert("2", "newPhone", "t/kim"))
        client.busy = CompletableDeferred()
        // From a screen: the account leaving does not cancel this look.
        val late = model.scope.launch { model.refresh() }
        until("the first notice") { lines("t/sam").size == 1 }
        client.profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        open("carl", FakeClient())
        client.busy!!.complete(Unit)
        late.join()
        assertEquals(emptySet<String>(), main { model.chats.keys.toSet() })
    }

    @Test fun aLatePushAnswerForTheLastAccountDoesNotReachTheNext() = runBlocking {
        client.slowPush = CompletableDeferred()
        open()
        model.gotPushToken("a token from Google")
        until("the first look") { client.looks > 0 }
        until("the token is on its way") { client.pushed.isNotEmpty() }
        client.profile = profile(moved = true)
        main { model.refresh() }
        // Also not for a moment, until the server answers the next one.
        var said: String? = null
        model.onChange = { model.pushProblem?.let { said = it } }
        open("carl", FakeClient())
        client.slowPush!!.completeExceptionally(ClientException.State("the client is shut down"))
        delay(200)
        assertNull(main { said })
    }

    @Test fun theNextAccountSeesNothingOfTheLast() = runBlocking {
        client.profile = profile(computer = Address("t/anna", 2u), renewalDue = true, backup = BackupState.DUE)
        client.friends = listOf(Checked("t/sam", null, null, null, false, false))
        open()
        until("the first look") { model.renewalDue && model.friends.size == 1 }
        main { model.openUser = "t/sam"; model.openChat("t/sam"); model.setCopiesMissing(true) }
        client.profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        main {
            assertTrue(model.chats.isEmpty() && model.friends.isEmpty())
            assertNull(model.computer)
            assertEquals(false, model.renewalDue)
            assertEquals(BackupState.BACKED_UP, model.backup)
            assertNull(model.openUser)
            assertFalse(model.copiesMissing)
        }
        open("carl", FakeClient())
        assertFalse(main { model.copiesMissing })
    }

    @Test fun nothingOfTheLastAccountStaysOnThePhone() = runBlocking {
        open()
        client.incoming.add(Incoming.Message("t/sam", Content.Text("PRIVATE"), "x"))
        until("the message") { lines("t/sam").isNotEmpty() }
        // A save that was cut short before its end.
        folder.root.resolve("chats-anna.json.tmp").writeText("PRIVATE")
        client.profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(emptyList<String>(), folder.root.walk().filter { it.isFile }.map { it.name }.toList())
    }

    @Test fun aLateAnswerForTheLastAccountDoesNotReachTheNext() = runBlocking {
        open()
        until("the first look") { client.looks > 0 }
        // Two looks at once: the first finds that the account moved.
        val slow = CompletableDeferred<Unit>()
        client.friends = listOf(Checked("t/sam", null, null, null, false, false))
        client.slowList = slow
        val late = model.scope.launch { model.refresh() }
        until("the late look waits") { client.waiting }
        client.slowList = null
        client.profile = profile(moved = true)
        main { model.refresh() }
        val carl = FakeClient()
        open("carl", carl)
        slow.complete(Unit)
        late.join()
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertEquals("carl", main { model.username })
        assertTrue(main { model.friends.isEmpty() })
    }
}

internal fun profile(
    moved: Boolean = false, computer: Address? = null, renewalDue: Boolean = false,
    backup: BackupState = BackupState.BACKED_UP,
) = Profile(moved, computer, null, renewalDue, backup, false)

/** The SDK's client, answering from memory. */
internal class FakeClient(private val me: String = "t/anna") : Client(NoPointer) {
    val log = CopyOnWriteArrayList<String>()
    val incoming = ConcurrentLinkedQueue<Incoming>()
    val alerts = CopyOnWriteArrayList<Alert>()
    @Volatile var friends = listOf<Checked>()
    /** Blocking fails. */
    @Volatile var refuses = false
    @Volatile var profile = profile()
    @Volatile var sent = 0
    /** Who each message went to. */
    val sentTo = CopyOnWriteArrayList<String>()
    /** How often the loop asked for the next item. */
    @Volatile var asked = 0
    /** How often the alerts, the last thing in a look, were asked for. Looks
     * come from several threads at once. */
    private val looked = AtomicInteger()
    val looks get() = looked.get()
    @Volatile var slowResume = 0L
    @Volatile var slowList: CompletableDeferred<Unit>? = null
    /** The next list is read now, and given later. */
    @Volatile var lateList: CompletableDeferred<Unit>? = null
    @Volatile var slowProfile: CompletableDeferred<Unit>? = null
    @Volatile var waiting = false
    @Volatile var slowPush: CompletableDeferred<Unit>? = null
    /** Held while another call has the engine. */
    @Volatile var busy: CompletableDeferred<Unit>? = null

    override fun messages() = object : Messages(NoPointer) {
        override suspend fun next(): Incoming? {
            asked++
            while (true) {
                gone?.let { throw it }
                incoming.poll()?.let { return it } ?: delay(5)
            }
        }
    }

    override fun contacts() = object : ContactChecks(NoPointer) {
        override suspend fun list(): List<Checked> {
            slowList?.let { waiting = true; it.await() }
            val now = friends
            lateList?.let { lateList = null; it.await() }
            return now
        }
        override suspend fun block(username: String) = set(username, true)
        override suspend fun unblock(username: String) = set(username, false)
        /** As the real one: forgotten also when the save fails. */
        override suspend fun remove(username: String) {
            friends = friends.filter { it.user != username }
            if (refuses) throw ClientException.State("full")
        }
        private fun set(user: String, on: Boolean) {
            if (refuses) throw ClientException.State("full")
            friends = friends.map { if (it.user == user) it.copy(blocked = on) else it }
        }
    }

    override fun devices() = object : Devices(NoPointer) {
        override suspend fun profile(): Profile {
            slowProfile?.await()
            gone?.let { throw it }
            return profile
        }
        override suspend fun deleteAccount(with: DeleteWith) { hung?.join(); delete(with) }
        override suspend fun appOpened(): Boolean { log.add("opened"); return opened() }
        override suspend fun deletionNoticeShown() { log.add("shown"); shown() }
        override suspend fun deletionState() = deletion
    }

    override suspend fun alerts(): List<Alert> {
        hung?.join()
        return alerts.toList().also { looked.incrementAndGet() }
    }

    /** As in the SDK, a call that began ends, also if nobody waits for it any more. */
    @OptIn(DelicateCoroutinesApi::class)
    override suspend fun acknowledgeAlert(id: String) = GlobalScope.async<Unit> {
        busy?.await()
        alerts.removeIf { it.id == id }
    }.await()

    /** Every answer about the account is that it was deleted. */
    @Volatile var gone: ClientException? = null
    @Volatile var delete: suspend (DeleteWith) -> Unit = {}
    @Volatile var opened: suspend () -> Boolean = { false }
    @Volatile var shown: suspend () -> Unit = {}
    @Volatile var deletion: DeletionState = DeletionState.None
    /** As the SDK lets go of the account's state. */
    @Volatile var letsGo: () -> Unit = {}
    @Volatile var refusesTo: ClientException? = null

    @Volatile var slowSend: CompletableDeferred<Unit>? = null
    override suspend fun send(to: String, content: Content): String {
        slowSend?.await()
        hung?.join()
        refusesTo?.let { throw it }
        return "sdk-${++sent}".also { sentTo.add(to) }
    }
    override fun address() = Address(me, 1u)
    /** What the server was told to wake this phone with; null is off. */
    val pushed = CopyOnWriteArrayList<PushToken?>()
    /** What it has now, and how many calls were answered. */
    @Volatile var pushNow: PushToken? = null
    val arrived = AtomicInteger()
    @Volatile var pushFails: ClientException? = null
    @Volatile var paused = false
    /**
     * The connection is silent: as in the SDK, a call that waits for the
     * server ends only when the client is paused, and a send, the alerts
     * and a deletion wait for it.
     */
    @Volatile var silent = false
    @Volatile private var hung: CompletableDeferred<Unit>? = null
    /** Such a call is under way. */
    fun hangs() { hung = CompletableDeferred() }
    override suspend fun setPush(push: PushToken?) {
        pushed.add(push)
        val answer = if (silent) CompletableDeferred<Unit>().also { hung = it } else null
        try {
            if (paused) throw ClientException.Network("paused")
            answer?.await()
            slowPush?.await()
            pushFails?.let { throw it }
            pushNow = push
        } finally {
            answer?.complete(Unit)
            arrived.incrementAndGet()
        }
    }
    override suspend fun pause() {
        paused = true
        hung?.completeExceptionally(ClientException.Network("paused"))
        log.add("pause")
    }
    override suspend fun resume() { delay(slowResume); paused = false; log.add("resume") }
    override suspend fun shutdown() { letsGo(); log.add("shutdown") }
}

/** Files in [dir], settings in memory, and no notifications. */
internal class FakePhone(private val dir: File) : ContextWrapper(null) {
    private val settings = ConcurrentHashMap<String, FakePreferences>()
    override fun getFilesDir() = dir
    override fun getNoBackupFilesDir() = dir.resolve("no-backup").apply { mkdirs() }
    override fun getSharedPreferences(name: String, mode: Int): SharedPreferences =
        settings.getOrPut(name) { FakePreferences() }
    /** An alert first asks whether it may show; here it may not until [allowsAlerts]. */
    @Volatile var alertsTried = 0
    @Volatile var allowsAlerts = false
    fun mayNotify(): Boolean {
        alertsTried++
        return allowsAlerts
    }
    /** As Android 11 and 12 answer for the permission to notify, which they don't know. */
    override fun checkSelfPermission(permission: String) = PackageManager.PERMISSION_DENIED
    override fun getSystemService(name: String): Any? = null
}

internal class FakePreferences : SharedPreferences, SharedPreferences.Editor {
    private val kept = ConcurrentHashMap<String, Any>()
    /** Every setting ever written, also one removed again. */
    val written: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private fun put(key: String, value: Any?) = apply {
        if (value == null) kept.remove(key) else { kept[key] = value; written.add(key) }
    }
    override fun getAll(): Map<String, *> = kept
    override fun getString(key: String, or: String?) = kept[key] as String? ?: or
    override fun getStringSet(key: String, or: Set<String>?) = or
    override fun getInt(key: String, or: Int) = kept[key] as Int? ?: or
    override fun getLong(key: String, or: Long) = kept[key] as Long? ?: or
    override fun getFloat(key: String, or: Float) = kept[key] as Float? ?: or
    override fun getBoolean(key: String, or: Boolean) = kept[key] as Boolean? ?: or
    override fun contains(key: String) = kept.containsKey(key)
    override fun edit() = this
    override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun putString(key: String, value: String?) = put(key, value)
    override fun putStringSet(key: String, value: Set<String>?) = put(key, value)
    override fun putInt(key: String, value: Int) = put(key, value)
    override fun putLong(key: String, value: Long) = put(key, value)
    override fun putFloat(key: String, value: Float) = put(key, value)
    override fun putBoolean(key: String, value: Boolean) = put(key, value)
    @Volatile var removing: (String) -> Unit = {}
    override fun remove(key: String) = put(key, null).also { removing(key) }
    override fun clear() = apply { kept.clear() }
    /** Nothing more can be written. */
    @Volatile var full = false
    override fun commit() = !full
    override fun apply() {}
}
