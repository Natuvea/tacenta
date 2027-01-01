package com.natuvea.tacenta.chat

import com.tacenta.sdk.DeviceNotSecureEnoughReason
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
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
import org.junit.rules.Timeout
import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.Address
import uniffi.tacenta_ffi.Alert
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.Content
import uniffi.tacenta_ffi.DeleteWith
import uniffi.tacenta_ffi.DeletionState
import uniffi.tacenta_ffi.Incoming
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.NoPointer
import uniffi.tacenta_ffi.Tenant

/**
 * Deleting an account (decision 0177), with a made-up server: anna with
 * Tacenta in the first place on the phone, bob in an organisation in the
 * second. The same cases as in the iPhone's ModelTest.
 */
class DeletionTest {
    @get:Rule val folder = TemporaryFolder()
    @get:Rule val timeout: Timeout = Timeout.seconds(60)
    private val crashes = CopyOnWriteArrayList<Throwable>()
    private var before: Thread.UncaughtExceptionHandler? = null
    private val phone by lazy { FakePhone(folder.root) }
    private val app by lazy { phone.getSharedPreferences("app", 0) as FakePreferences }
    private val second by lazy { phone.getSharedPreferences("second", 0) as FakePreferences }
    private val server = Server()
    private val anna = FakeClient("tacenta/anna")
    private val bob = FakeClient("acme/bob")
    private val alerts = CopyOnWriteArrayList<String>()
    /** Whether the build has a Firebase project; what Google was asked, and how it answers. */
    private var firebase = false
    private val google = CopyOnWriteArrayList<String>()
    @Volatile private var forgets: suspend () -> Unit = {}
    private val text = File("../../policy.json").readText()
    private val policy = Policy(text)
    private fun words(key: String) = policy.say("delete", key)

    @Before fun watchForCrashes() {
        before = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> crashes.add(e) }
    }

    @After fun noCrash() {
        Thread.setDefaultUncaughtExceptionHandler(before)
        assertEquals(emptyList<Throwable>(), crashes)
    }

    private fun model() = AppModel(phone, HOME, server::connect) { text }.apply {
        keep = { place, name -> object : KeepState(NoPointer) {
            override fun isWiped() = place.state(name).readText() == WIPED
        } }
        loadKey = { KEY }
        mayNotify = phone::mayNotify
        notify = { _, _, _, text -> alerts.add(text) }
        tellAgain = listOf(1, 1)
        pushAvailable = firebase
        askForToken = { google.add("token") }
        forgetAtGoogle = { google.add("forget"); forgets() }
    }

    private suspend fun <T> main(block: suspend () -> T): T = withContext(Dispatchers.Main) { block() }

    private suspend fun until(what: String, met: () -> Boolean) = try {
        withTimeout(5_000) { while (!main { met() }) delay(5) }
    } catch (e: Exception) {
        throw AssertionError("never: $what", e)
    }

    /** An account as the app leaves it on the phone. */
    private fun account(name: String, inSecond: Boolean) {
        val (settings, files) = if (inSecond) second to folder.root.resolve("second") else app to folder.root
        val noBackup = folder.root.resolve(if (inSecond) "no-backup/second" else "no-backup")
        files.mkdirs()
        noBackup.mkdirs()
        val photo = "background-$name.jpg"
        ChatStore(files, name).save(mapOf("x/sam" to Chat("x/sam").apply {
            lines.add(ChatLine("1", Kind.THEIRS, "PRIVATE to $name", 1))
            muted = true
            background = photo
        }))
        files.resolve(photo).writeText("a picture of $name")
        files.resolve("chats-$name.json.tmp").writeText("PRIVATE")
        files.resolve("state-$name").writeText("friends")
        settings.edit().putString("username", name).putString("organisation", if (inSecond) "acme" else "tacenta")
            .putInt("agreed", 1).putString("accountKey.$name", "own-$name").putBoolean("copiesMissing", true)
            .putBoolean("asks", inSecond)
        if (inSecond) CodeFile(noBackup).save(ORGANISATION)
    }

    private fun one() {
        account("anna", inSecond = false)
        app.edit().putBoolean("push", true).putBoolean("askedNotify", true)
        server.accounts["anna"] = { anna }
        server.accounts["bob"] = { bob }
    }

    private fun two(inUse: String = "anna") {
        one()
        account("bob", inSecond = true)
        app.edit().putBoolean("second", inUse == "bob")
    }

    private suspend fun opened() = model().also { model ->
        main { model.start(); model.cameToForeground() }
        until("it is open") { model.phase == AppModel.Phase.SIGNED_IN }
    }

    private suspend fun restarted() = model().also { model -> main { model.start().join() } }

    /** What the phone keeps in one place, byte for byte; the app's own settings are apart. */
    private fun kept(inSecond: Boolean): Map<String, String> {
        val inside = { file: File -> file.relativeTo(folder.root).invariantSeparatorsPath.split("/").contains("second") }
        return folder.root.walk().filter { it.isFile && inside(it) == inSecond }
            .associate { it.relativeTo(folder.root).path to it.readBytes().contentToString() } +
            (if (inSecond) second else app).all.filterKeys { it !in APP_WIDE }.mapValues { "${it.value}" }
    }

    private fun stateOf(name: String) = folder.root.resolve(if (name == "bob") "second/state-bob" else "state-$name")

    private suspend fun failure(work: suspend () -> Unit): Exception? =
        try { main(work); null } catch (e: Exception) { e }

    // The words

    @Test fun theScreenSaysWhatGoesAndWhatStays() {
        val all = policy.deleteLines("anna", computer = true, other = true, organisation = "acme")
        assertEquals(6, all.size)
        assertEquals("We keep your name, anna, so that nobody else can use it, " +
                "and a short code for each of your devices, so that we can tell them the account is gone.", all[1])
        assertEquals("Chats on your computer stay until you delete them there.", all[4])
        assertEquals("Your acme account stays.", all[5])
        assertEquals(all.take(4), policy.deleteLines("anna", computer = false, other = false, organisation = null))
    }

    @Test fun theOtherAccountIsNamedIfItsNameIsKnown() = runBlocking {
        for ((inUse, known, says) in listOf(
            Triple("anna", true, "Your acme account stays."),
            Triple("anna", false, "Your other account stays."),
            Triple("bob", false, "Your Tacenta account stays."),
        )) {
            two(inUse)
            if (!known) listOf(app, second).forEach { it.edit().remove("organisation") }
            val model = restarted()
            assertEquals(5, main { model.deleteLines.size })
            assertEquals(says, main { model.deleteLines.last() })
        }
    }

    // In the app

    @Test fun aDeletedAccountLeavesNothingHere() = runBlocking {
        one()
        CodeFile(folder.root.resolve("no-backup")).save(HOME)
        val model = opened()
        var noted = false
        var proof: DeleteWith? = null
        anna.delete = {
            noted = app.getBoolean("deleting", false)
            proof = it
            stateOf("anna").writeText(WIPED)
        }
        // The SDK may still write as it lets go.
        anna.letsGo = { stateOf("anna").writeText(WIPED) }
        main { model.deleteAccount(null) }
        assertTrue("noted before the server is asked", noted)
        assertEquals(KEY, (proof as DeleteWith.AccountKey).key)
        assertEquals("shutdown", anna.log.last())
        assertEquals(emptyMap<String, String>(), kept(inSecond = false))
        assertEquals("the app's own settings stay", setOf("push", "askedNotify", "said"), app.all.keys.toSet())
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertTrue(main { model.chats.isEmpty() && model.client == null && model.mustAgree })
        // Once, and also if nobody was there to read it.
        assertEquals(words("done"), main { restarted().said })
        main { model.wasSaid() }
        assertNull(main { restarted().said })
    }

    /** The note is the last thing to go: a stop before that is taken up again. */
    @Test fun theNoteGoesLast() = runBlocking {
        two()
        val model = opened()
        anna.delete = { stateOf("anna").writeText(WIPED) }
        var leftWithNote: Set<String>? = null
        app.removing = { key ->
            if (key == "deleting") leftWithNote = kept(inSecond = false).keys.filter { "/" in it || "." in it && "accountKey" !in it }.toSet()
        }
        main { model.deleteAccount(DeleteWith.Current("password")) }
        assertEquals("no file is left when the note goes", emptySet<String>(), leftWithNote)
    }

    @Test fun theOtherAccountOpensAndNothingOfItChanges() = runBlocking {
        for ((goes, stays) in listOf("anna" to "bob", "bob" to "anna")) {
            two(inUse = goes)
            app.edit().remove("said")
            val before = kept(inSecond = stays == "bob")
            val model = opened()
            (if (goes == "anna") anna else bob).delete = { stateOf(goes).writeText(WIPED) }
            main { model.deleteAccount(DeleteWith.Words(List(13) { "word" })) }
            assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
            assertEquals(stays, main { model.username })
            assertEquals("PRIVATE to $stays", main { model.chats.getValue("x/sam").last?.text })
            assertNull(main { model.otherAccount })
            assertEquals(words("done"), main { model.said })
            assertEquals(stays == "bob", app.getBoolean("second", false))
            assertTrue(app.getBoolean("push", false) && app.getBoolean("askedNotify", false))
            // Opening it drops a save cut short, no more.
            fun plain(kept: Map<String, String>) = kept.filterKeys { !it.endsWith(".tmp") }
            assertEquals(plain(before), plain(kept(inSecond = stays == "bob")))
            assertEquals(emptyMap<String, String>(), kept(inSecond = goes == "bob"))
        }
    }

    @Test fun aRefusalChangesNothing() = runBlocking {
        two()
        val model = opened()
        val before = kept(false) to kept(true)
        for ((refusal, says) in listOf(
            ClientException.SignInRefused("no") to words("refused"),
            ClientException.InvalidArgument("not the words") to words("refused"),
            ClientException.RateLimited("wait") to words("tooMany"),
            // A cancelled face check.
            ClientException.StoreUnavailable("cancelled") to "Try again when you're ready.",
        )) {
            anna.delete = { throw refusal }
            assertEquals(refusal, failure { model.deleteAccount(null) })
            assertEquals(says, main { model.sayNotDeleted(refusal) })
            assertEquals(before, kept(false) to kept(true))
            assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
            assertNull(main { model.said })
        }
        assertEquals("the same client", 1, server.log.count { it == "signIn anna" })
        assertTrue(main { model.canSwitch })
    }

    /** Then the password or the words are asked for. */
    @Test fun aLostKeySendsNothing() = runBlocking {
        one()
        val model = opened()
        var asked = 0
        anna.delete = { asked++ }
        for (lost in listOf(ClientException.DeviceLockChanged("gone"),
            ClientException.DeviceNotSecureEnough(DeviceNotSecureEnoughReason.NO_STRONG_BIOMETRICS))) {
            main { model.loadKey = { throw lost } }
            assertEquals(lost, failure { model.deleteAccount(null) })
            assertTrue(AppModel.isKeyLost(lost))
            assertFalse(app.contains("deleting"))
        }
        assertEquals(0, asked)
        assertFalse(AppModel.isKeyLost(ClientException.StoreUnavailable("cancelled")))
    }

    /** Without the note, a deletion cut short would leave the chats here. */
    @Test fun withNoRoomForTheNoteNobodyIsAsked() = runBlocking {
        one()
        val model = opened()
        var asked = 0
        anna.delete = { asked++ }
        app.full = true
        assertTrue(failure { model.deleteAccount(null) } is IOException)
        assertEquals(0, asked)
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
    }

    @Test fun withNoAnswerTheNextSignInSays() = runBlocking {
        for (e in listOf(ClientException.Network("lost"), ClientException.ServerFailure("lost"), ClientException.State("full"))) {
            one()
            app.edit().remove("said")
            // It never came to the server.
            val model = opened()
            anna.delete = { throw e }
            anna.log.clear()
            var closed = false
            server.accounts["anna"] = { closed = "shutdown" in anna.log; anna }
            main { model.deleteAccount(null) }
            assertTrue("closed before the next one opens", closed)
            assertEquals(words("notDone"), main { model.said })
            assertFalse(app.contains("deleting"))
            assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
            assertEquals("PRIVATE to anna", main { model.chats.getValue("x/sam").last?.text })
            main { model.wentToBackground() }
        }
    }

    @Test fun anAlertIsKeptWhenADeletionGetsNoAnswer() = runBlocking {
        one()
        val model = opened()
        until("the first look") { anna.looks > 0 }
        // The SDK keeps them only while it is open: the next client has none.
        server.accounts["anna"] = { FakeClient("tacenta/anna") }
        anna.alerts.add(Alert("1", "newPhone", "x/sam"))
        anna.delete = { throw ClientException.Network("lost") }
        main { model.deleteAccount(null) }
        assertTrue(main { model.chats.getValue("x/sam").last!!.text.startsWith("sam has a new phone") })
    }

    /** Nothing but a pause ends the other call. */
    @Test fun aCallThatHangsDoesNotHoldUpTheEndOfADeletion() = runBlocking {
        one()
        val model = opened()
        until("the first look") { anna.looks > 0 }
        server.accounts["anna"] = { FakeClient("tacenta/anna") }
        anna.alerts.add(Alert("1", "newPhone", "x/sam"))
        anna.delete = { anna.hangs(); throw ClientException.Network("lost") }
        anna.log.clear()
        val deletion = launch(Dispatchers.Main) { model.deleteAccount(null) }
        until("the account is open again") { model.phase == AppModel.Phase.SIGNED_IN && model.client !== anna }
        deletion.join()
        assertEquals(listOf("pause", "shutdown"), anna.log)
        assertTrue(main { model.chats.getValue("x/sam").last!!.text.startsWith("sam has a new phone") })
    }

    @Test fun withNoNetworkNobodyKnowsYet() = runBlocking {
        one()
        val model = opened()
        anna.delete = { server.offline = true; throw ClientException.Network("lost") }
        main { model.deleteAccount(null) }
        assertEquals(AppModel.Phase.FAILED, main { model.phase })
        assertEquals(words("unsure"), main { model.failure })
        assertTrue(app.getBoolean("deleting", false))
        assertNull(main { model.said })
        assertTrue(folder.root.resolve("chats-anna.json").exists())
        // Still not known at a sign-in that fails.
        server.offline = false
        server.accounts["anna"] = { throw ClientException.Network("lost") }
        main { model.start().join() }
        assertEquals(words("unsure"), main { model.failure })
        assertTrue(app.getBoolean("deleting", false))
        // Back online, the server says that it was done: the SDK, which had asked, wipes.
        server.accounts["anna"] = { stateOf("anna").writeText(WIPED); throw DELETED }
        main { model.wentToBackground(); model.cameToForeground() }
        until("it is known") { model.said == words("done") && model.phase == AppModel.Phase.SIGNED_OUT }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertEquals(emptyMap<String, String>(), kept(inSecond = false))
    }

    /** The SDK heard first, over the messages, that it was done. */
    @Test fun aLostAnswerThatTheSdkKnowsIsDone() = runBlocking {
        one()
        val model = opened()
        anna.delete = {
            stateOf("anna").writeText(WIPED)
            anna.gone = DELETED
            delay(50)
            throw ClientException.State("the client has stopped")
        }
        main { model.deleteAccount(null) }
        assertEquals(words("done"), main { model.said })
        assertEquals(1, server.log.count { it == "signIn anna" })
        assertEquals(emptyMap<String, String>(), kept(inSecond = false))
    }

    @Test fun nothingElseHappensMeanwhile() = runBlocking {
        two()
        val model = opened()
        val answer = CompletableDeferred<Unit>()
        var asked = 0
        anna.delete = { asked++; answer.await(); stateOf("anna").writeText(WIPED) }
        val first = launch(Dispatchers.Main) { model.deleteAccount(null) }
        until("it is asked") { asked == 1 }
        main { model.deleteAccount(null) }
        assertFalse(main { model.canSwitch })
        main { model.switchAccount() }
        assertEquals("anna", main { model.username })
        // The person leaves the app: the answer comes before the connection goes.
        anna.log.clear()
        main { model.wentToBackground() }
        delay(100)
        assertFalse("pause" in anna.log)
        answer.complete(Unit)
        first.join()
        assertEquals(1, asked)
        assertEquals("bob", main { model.username })
    }

    /** It waits for a call that only a pause ends: the server would send this phone no push meanwhile. */
    @Test fun aDeletionThatIsStuckDoesNotKeepTheAppConnected() = runBlocking {
        one()
        val model = opened()
        assertEquals("time to connect and to be answered", 30_000L, main { model.answerWait })
        main { model.answerWait = 300 }
        until("the first look") { anna.looks > 0 }
        anna.hangs()
        anna.delete = { stateOf("anna").writeText(WIPED) }
        val deletion = launch(Dispatchers.Main) { model.deleteAccount(null) }
        until("it is asked") { app.contains("deleting") }
        main { model.wentToBackground() }
        delay(100)
        assertFalse("the answer has its time", anna.paused)
        until("the app is left") { anna.paused }
        deletion.join()
        assertEquals("and then it goes on", words("done"), main { model.said })
    }

    /** As in the SDK, a pause ends the deletion: the app must not cause that while the person watches. */
    @Test fun aDeletionIsNotCutOnceThePersonIsBack() = runBlocking {
        one()
        val model = opened()
        main { model.answerWait = 100 }
        until("the first look") { anna.looks > 0 }
        val answer = CompletableDeferred<Unit>()
        anna.delete = {
            while (!answer.isCompleted) {
                if (anna.paused) throw ClientException.Network("paused")
                delay(5)
            }
            stateOf("anna").writeText(WIPED)
        }
        anna.log.clear()
        val deletion = launch(Dispatchers.Main) { model.deleteAccount(null) }
        until("it is asked") { app.contains("deleting") }
        main { model.wentToBackground() }
        delay(20)
        main { model.cameToForeground() }
        // Well past the limit.
        delay(400)
        assertFalse("pause" in anna.log)
        answer.complete(Unit)
        deletion.join()
        assertEquals(words("done"), main { model.said })
    }

    // The app was stopped

    /** Each step at which it can stop, once the SDK has wiped its state, and what is there then. */
    @Test fun aClearingCutShortIsFinished() = runBlocking {
        for (other in listOf(false, true)) for (goes in listOf("anna", "bob")) for (step in 0..4) {
            if (goes == "bob" && !other) continue
            folder.root.listFiles()!!.forEach { it.deleteRecursively() }
            app.clear()
            second.clear()
            if (other) two(inUse = goes) else one()
            val stays = goes == "anna"
            val before = kept(inSecond = stays)
            val settings = if (goes == "anna") app else second
            val files = stateOf(goes).parentFile!!
            settings.edit().putBoolean("deleting", true)
            stateOf(goes).writeText(WIPED)
            if (step >= 1) stateOf(goes).delete()
            if (step >= 2) files.resolve("background-$goes.jpg").delete()
            if (step >= 3) ChatStore(files, goes).delete()
            if (step >= 4 && other) app.edit().putBoolean("second", goes == "anna")
            val at = "$goes goes, another one: $other, step $step"
            val model = restarted()
            assertEquals(at, words("done"), main { model.said })
            assertEquals(at, emptyMap<String, String>(), kept(inSecond = goes == "bob"))
            assertEquals(at, if (other) AppModel.Phase.SIGNED_IN else AppModel.Phase.SIGNED_OUT, main { model.phase })
            if (other) {
                assertEquals(at, goes == "anna", app.getBoolean("second", false))
                assertEquals(at, before.filterKeys { !it.endsWith(".tmp") },
                    kept(inSecond = stays).filterKeys { !it.endsWith(".tmp") })
            }
            assertFalse(at, "signIn $goes" in server.log)
            server.log.clear()
        }
    }

    @Test fun stoppedBeforeTheServerDidItTheAccountStays() = runBlocking {
        one()
        app.edit().putBoolean("deleting", true)
        val model = restarted()
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertEquals(words("notDone"), main { model.said })
        assertFalse(app.contains("deleting"))
        assertEquals("PRIVATE to anna", main { model.chats.getValue("x/sam").last?.text })
    }

    /** A server that refuses for a while says nothing about the deletion. */
    @Test fun aRefusalAtTheStartKeepsTheNote() = runBlocking {
        one()
        app.edit().putBoolean("deleting", true)
        server.accounts["anna"] = { throw ClientException.SignInRefused("no") }
        val model = restarted()
        assertEquals(AppModel.NOT_OPENED, main { model.failure })
        assertTrue(app.getBoolean("deleting", false) && stateOf("anna").exists())
        assertNull(main { model.said })
        main { model.startAgain() }
        assertFalse(app.contains("deleting"))
    }

    @Test fun anAccountThatMovedAwayLeavesNoNote() = runBlocking {
        one()
        val model = opened()
        app.edit().putBoolean("deleting", true)
        anna.profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertFalse(app.contains("deleting"))
    }

    // Deleted, but not from this phone

    @Test fun onTheServersWordAloneNothingIsCleared() = runBlocking {
        for (noted in listOf(false, true)) {
            two()
            app.edit().remove("said").putBoolean("second", false)
            if (noted) app.edit().putBoolean("deleting", true)
            server.accounts["anna"] = { throw DELETED }
            val before = kept(false).filterKeys { it != "deleting" }
            val model = restarted()
            assertEquals(AppModel.Phase.GONE, main { model.phase })
            assertEquals(before, kept(false).filterKeys { it != "deleting" })
            assertNull(main { model.said })
            // To the other one, and it is still so.
            main { model.switchAccount() }
            assertEquals("bob", main { model.username })
            main { model.switchAccount() }
            assertEquals(AppModel.Phase.GONE, main { model.phase })
            // Their own tap.
            main { model.clearGone() }
            assertEquals(emptyMap<String, String>(), kept(false))
            assertEquals("bob", main { model.username })
            assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
            assertNull(main { model.said })
        }
    }

    @Test fun anOpenAccountHearsThatItIsGoneAndStopsAsking() = runBlocking {
        one()
        val model = opened()
        until("the loop runs") { anna.asked > 0 }
        val before = kept(false)
        // Nothing is cleared while the account is there.
        main { model.clearGone() }
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertEquals(before, kept(false))
        anna.gone = DELETED
        until("it is said") { model.phase == AppModel.Phase.GONE }
        val asked = anna.asked
        delay(100)
        assertEquals(asked, anna.asked)
        assertEquals("shutdown", anna.log.last())
        assertEquals(before, kept(false))
        main { model.clearGone() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertEquals(emptyMap<String, String>(), kept(false))
    }

    /** The phone had asked, and the answer comes with the messages. */
    @Test fun anOpenAccountThatTheSdkWipedIsCleared() = runBlocking {
        one()
        val model = opened()
        stateOf("anna").writeText(WIPED)
        anna.gone = DELETED
        until("it is done") { model.said == words("done") && model.phase == AppModel.Phase.SIGNED_OUT }
        assertEquals(emptyMap<String, String>(), kept(false))
    }

    // Opening the app stops a request from the web page

    private fun FakeClient.told() = log.count { it == "opened" }

    @Test fun openingTheAppIsToldForBothAccounts() = runBlocking {
        two()
        val model = opened()
        until("at the launch") { anna.told() == 1 && server.told == listOf("bob $ORGANISATION") }
        main { model.wentToBackground() }
        main { model.cameToForeground() }
        until("back on screen") { anna.told() == 2 && server.told.size == 2 }
        main { model.switchAccount() }
        until("after a switch") { bob.told() == 1 && server.told.size == 3 }
        assertEquals("anna $HOME", server.told.last())
        delay(50)
        assertEquals("once each time", listOf(2, 1, 3), listOf(anna.told(), bob.told(), server.told.size))
    }

    /** The other account's request is stopped also when this one can't be opened. */
    @Test fun theOtherAccountIsToldWithoutThisOne() = runBlocking {
        two()
        server.accounts["anna"] = { throw ClientException.SignInRefused("no") }
        val model = model()
        main { model.start(); model.cameToForeground() }
        until("it is told") { server.told == listOf("bob $ORGANISATION") }
        delay(50)
        assertEquals("once", 1, server.told.size)
        // "Try again" is an opening too, however it ends.
        server.accounts["anna"] = { throw DELETED }
        main { model.start().join() }
        assertEquals(AppModel.Phase.GONE, main { model.phase })
        until("told again") { server.told.size == 2 }
        delay(50)
        assertEquals("once", 2, server.told.size)
    }

    @Test fun theOtherAccountIsToldWhenThisOneGoes() = runBlocking {
        two()
        server.opened = { throw ClientException.Network("lost") }
        val model = model()
        main { model.tellAgain = listOf(60_000); model.start(); model.cameToForeground() }
        until("the first try is lost") { server.told.size == 1 && anna.told() == 1 }
        server.opened = { false }
        anna.gone = DELETED
        until("this one is gone") { model.phase == AppModel.Phase.GONE }
        until("it is told") { server.told.size == 2 }
        delay(50)
        assertEquals(listOf(1, 2), listOf(anna.told(), server.told.size))
    }

    @Test fun theOtherAccountIsToldFromAnEmptyPlace() = runBlocking {
        one()
        val model = opened()
        until("at the launch") { anna.told() == 1 }
        main { model.switchAccount() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        until("it is told") { server.told == listOf("anna $HOME") }
        delay(50)
        assertEquals("once", listOf(1, 1), listOf(anna.told(), server.told.size))
    }

    /** Nor when the account that the push is for can't be opened, or goes meanwhile. */
    @Test fun aWakeThatOpensNoAccountIsNoOpening() = runBlocking {
        two()
        server.accounts["anna"] = { throw ClientException.SignInRefused("no") }
        restarted()
        server.accounts["anna"] = { anna }
        val model = restarted()
        anna.gone = DELETED
        until("it is gone") { model.phase == AppModel.Phase.GONE }
        delay(50)
        assertEquals(0, anna.told() + server.told.size)
    }

    @Test fun aWakeIsNoOpening() = runBlocking {
        two()
        val model = model()
        model.wake()
        assertEquals(0, anna.told() + server.told.size)
        // The person opens it afterwards.
        main { model.cameToForeground() }
        until("now it is") { anna.told() == 1 && server.told.size == 1 }
        main { model.wentToBackground() }
        model.wake()
        assertEquals(1, anna.told())
    }

    @Test fun anOlderServerIsAskedAFewTimesAndNothingShows() = runBlocking {
        two()
        anna.opened = { throw ClientException.Network("closed") }
        server.opened = { throw ClientException.Network("closed") }
        val model = opened()
        until("a few tries") { anna.told() == 3 && server.told.size == 3 }
        delay(100)
        assertEquals(3 to 3, anna.told() to server.told.size)
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertNull(main { model.notice })
        assertNull(main { model.said })
    }

    @Test fun aLateAnswerIsWaitedForOnlyOnScreen() = runBlocking {
        one()
        anna.opened = { throw ClientException.Network("closed") }
        val model = model()
        main { model.tellAgain = listOf(300, 300); model.start(); model.cameToForeground() }
        until("the first try") { anna.told() == 1 }
        main { model.wentToBackground() }
        delay(700)
        assertEquals(1, anna.told())
    }

    @Test fun theNoticeIsShownOnceForEachAccount() = runBlocking {
        two()
        anna.opened = { true }
        server.opened = { true }
        val model = opened()
        until("both are owed") { model.notice != null && anna.told() == 1 && server.told.size == 1 }
        delay(50)
        val notices = listOf(false, true).map { AppModel.Notice(it, if (it) "acme" else null) }
        assertTrue(main { model.notice } in notices)
        assertFalse("not before it is on screen", "shown" in anna.log || server.shown.isNotEmpty())
        repeat(2) {
            val notice = main { model.notice }!!
            main { model.noticeShown(notice); model.noticeShown(notice) }
            assertFalse(main { model.noticeClosed(notice, change = false) })
        }
        assertNull(main { model.notice })
        until("the server knows") { "shown" in anna.log && server.shown.isNotEmpty() }
        assertEquals(1 to listOf("bob"), anna.log.count { it == "shown" } to server.shown.toList())
    }

    /** The server owes it still, as it never heard: the person has read it all the same. */
    @Test fun aNoticeThatWasReadIsNotShownAgain() = runBlocking {
        one()
        anna.opened = { true }
        anna.shown = { throw ClientException.Network("lost") }
        val model = opened()
        until("it is owed") { model.notice != null }
        main { model.noticeShown(model.notice!!); model.noticeClosed(model.notice!!, change = false) }
        until("the server didn't hear") { anna.log.count { it == "shown" } == 3 }
        delay(50)
        anna.shown = {}
        main { model.wentToBackground(); model.cameToForeground() }
        until("it hears now") { anna.log.count { it == "shown" } == 4 }
        assertNull(main { model.notice })
    }

    /** An answer made before the server heard that it was read can come after. */
    @Test fun anOlderAnswerDoesNotBringAReadNoticeBack() = runBlocking {
        one()
        anna.opened = { true }
        val shown = CompletableDeferred<Unit>()
        anna.shown = { shown.await() }
        val model = opened()
        until("it is owed") { model.notice != null }
        main { model.noticeShown(model.notice!!); model.noticeClosed(model.notice!!, change = false) }
        until("the server is being told") { "shown" in anna.log }
        val older = CompletableDeferred<Boolean>()
        anna.opened = { older.await() }
        main { model.wentToBackground(); model.cameToForeground() }
        until("asked again") { anna.told() == 2 }
        shown.complete(Unit)
        delay(50)
        older.complete(true)
        delay(50)
        assertNull(main { model.notice })
        assertEquals("the server had heard when the answer came", 1, anna.log.count { it == "shown" })
        // Somebody asks again.
        anna.opened = { true }
        main { model.wentToBackground(); model.cameToForeground() }
        until("the new request is shown") { model.notice != null }
    }

    /** The server heard, though its answers were lost: it owes nothing, until somebody asks again. */
    @Test fun aRequestAfterOneThatWasReadIsShown() = runBlocking {
        one()
        anna.opened = { true }
        anna.shown = { throw ClientException.Network("lost") }
        val model = opened()
        until("it is owed") { model.notice != null }
        main { model.noticeShown(model.notice!!); model.noticeClosed(model.notice!!, change = false) }
        until("the answers are lost") { anna.log.count { it == "shown" } == 3 }
        delay(50)
        anna.opened = { false }
        val before = anna.told()
        main { model.wentToBackground(); model.cameToForeground() }
        until("nothing is owed") { anna.told() == before + 1 }
        delay(50)
        anna.opened = { true }
        main { model.wentToBackground(); model.cameToForeground() }
        until("the new request is shown") { model.notice != null }
    }

    /**
     * A notice is on screen, the server has not heard of it, and the account
     * [goes]: the next one in its place has a notice of its own.
     */
    private suspend fun theNoticeGoesWithTheAccount(goes: suspend (AppModel) -> Unit) {
        one()
        anna.opened = { true }
        anna.shown = { throw ClientException.Network("lost") }
        val model = opened()
        until("it is owed") { model.notice != null }
        main { model.noticeShown(model.notice!!) }
        until("the server didn't hear") { anna.log.count { it == "shown" } == 3 }
        delay(50)
        main { goes(model) }
        assertNull(main { model.notice })
        val next = FakeClient("tacenta/carl").apply { opened = { true } }
        main { model.movedHere("carl", "key", next) }
        until("its first notice") { model.notice != null }
    }

    @Test fun aNoticeLeavesWithAnAccountThatMovedAway() = runBlocking {
        theNoticeGoesWithTheAccount {
            anna.profile = profile(moved = true)
            it.refresh()
        }
    }

    @Test fun aNoticeLeavesWithADeletedAccount() = runBlocking {
        theNoticeGoesWithTheAccount {
            anna.delete = { stateOf("anna").writeText(WIPED) }
            it.deleteAccount(null)
        }
    }

    @Test fun thePasswordToChangeIsTheOtherAccounts() = runBlocking {
        two()
        server.opened = { true }
        val model = opened()
        until("it is owed") { model.notice != null }
        val notice = main { model.notice }!!
        assertEquals("acme", notice.other)
        assertTrue(main { model.noticeClosed(notice, change = true) })
        assertEquals("bob", main { model.username })
        // For the one in use, there is nothing to switch.
        assertTrue(main { model.noticeClosed(AppModel.Notice(true, null), change = true) })
        assertEquals("bob", main { model.username })
    }

    // Woken by push

    @Test fun aWakeWarnsOnceADay() = runBlocking {
        one()
        anna.deletion = DeletionState.Waiting("2027-01-29")
        val model = model()
        // The phone allows no alerts: that one does not count.
        model.wake()
        assertEquals(emptyList<String>(), alerts.toList())
        phone.allowsAlerts = true
        main { model.setMuted("x/sam", true) }
        model.wake()
        assertEquals(listOf(words("alert")), alerts.toList())
        model.wake()
        assertEquals(1, alerts.size)
        // The next day.
        app.edit().putLong("warned", app.getLong("warned", 0) - 1)
        model.wake()
        assertEquals(2, alerts.size)
        assertEquals("asking is no opening", 0, anna.told())
    }

    @Test fun aWakeWithNothingAskedWarnsNobody() = runBlocking {
        one()
        phone.allowsAlerts = true
        val model = model()
        anna.deletion = DeletionState.Stopped
        model.wake()
        // On screen, the person has the notice instead.
        anna.deletion = DeletionState.Waiting("2027-01-29")
        main { model.cameToForeground() }
        model.wake()
        assertEquals(emptyList<String>(), alerts.toList())
    }

    /** The wake was on its way as they were turned off. The warning is for the person's safety. */
    @Test fun withAlertsOffALateWakeStillWarnsButTellsOfNoMessage() = runBlocking {
        one()
        phone.allowsAlerts = true
        anna.deletion = DeletionState.Waiting("2027-01-29")
        val model = model()
        main { model.setPush(false) }
        anna.incoming.add(Incoming.Message("x/kim", Content.Text("hi"), "1"))
        model.wake()
        assertEquals("hi", main { model.chats.getValue("x/kim").last?.text })
        assertEquals(listOf(words("alert")), alerts.toList())
        main { model.setPush(true) }
        anna.incoming.add(Incoming.Message("x/kim", Content.Text("hello"), "2"))
        model.wake()
        assertEquals(listOf(words("alert"), "kim sent you a message."), alerts.toList())
    }

    // A friend's account

    // What Google keeps

    private val toForget get() = app.getBoolean("forgetPush", false)

    @Test fun withAlertsOffGoogleForgetsThePhone() = runBlocking {
        firebase = true
        one()
        val model = opened()
        until("a token is asked for") { google.toList() == listOf("token") }
        model.gotPushToken("first")
        until("the server has it") { anna.pushed.lastOrNull()?.token == "first" }
        main { model.setPush(false) }
        until("forgotten") { "forget" in google && !toForget }
        assertNull(anna.pushed.last())
        // Asked for before: it is not sent, and goes too.
        model.gotPushToken("late")
        until("forgotten again") { google.count { it == "forget" } == 2 && !toForget }
        main { model.setPush(true) }
        until("a new one is asked for") { google.last() == "token" }
        model.gotPushToken("second")
        until("the server has it") { anna.pushed.last()?.token == "second" }
        assertEquals(listOf("first", null, "second"), anna.pushed.map { it?.token })
    }

    /** Alerts turned off and on, and the app left before Google answers: the server would keep "off". */
    private suspend fun leftBeforeTheToken(): AppModel {
        google.clear()
        firebase = true
        one()
        val model = opened()
        model.gotPushToken("first")
        until("the server has it") { anna.pushNow?.token == "first" }
        main { model.setPush(false) }
        until("the server has off") { anna.pushNow == null }
        google.clear()
        main { model.setPush(true) }
        until("a new one is asked for") { "token" in google }
        main { model.wentToBackground() }
        until("the app is left") { anna.paused }
        return model
    }

    @Test fun aTokenThatComesAfterTheAppIsLeftReachesTheServer() = runBlocking {
        val model = leftBeforeTheToken()
        model.gotPushToken("second")
        until("the server has it") { anna.pushNow?.token == "second" }
        until("the app is left again") { anna.paused }
        // With no connection it stays left, and the token goes when it is back.
        anna.pushFails = ClientException.Network("lost")
        val before = anna.pushed.size
        model.gotPushToken("third")
        until("it was tried") { anna.pushed.size == before + 1 && anna.paused }
        anna.pushFails = null
        main { model.cameToForeground() }
        until("the server has it") { anna.pushNow?.token == "third" }
        assertFalse(anna.paused)
        main { model.wentToBackground() }
    }

    @Test fun theAppStaysConnectedIfItIsBackBeforeTheTokenIsSent() = runBlocking {
        val model = leftBeforeTheToken()
        val slow = CompletableDeferred<Unit>()
        anna.slowPush = slow
        model.gotPushToken("second")
        until("it is on its way") { anna.pushed.last()?.token == "second" }
        google.clear()
        val pauses = anna.log.count { it == "pause" }
        main { model.cameToForeground() }
        anna.slowPush = null
        slow.complete(Unit)
        until("connected as always") { "token" in google }
        assertEquals("second", anna.pushNow?.token)
        assertEquals(pauses, anna.log.count { it == "pause" })
        assertFalse(anna.paused)
        main { model.wentToBackground() }
    }

    /** The token must not cut the wake short: what waits is still arriving. */
    @Test fun aTokenThatComesDuringAWakeLeavesItConnected() = runBlocking {
        val model = leftBeforeTheToken()
        val wake = launch(Dispatchers.Default) { model.wake() }
        until("the wake connects") { !anna.paused }
        val pauses = anna.log.count { it == "pause" }
        model.gotPushToken("second")
        until("the server has it") { anna.pushNow?.token == "second" }
        delay(100)
        assertEquals(pauses, anna.log.count { it == "pause" })
        wake.join()
        assertTrue("and then it stops", anna.paused)
    }

    @Test fun aTokenThatIsSlowToGoDoesNotKeepTheAppConnected() = runBlocking<Unit> {
        firebase = true
        one()
        val model = opened()
        val slow = CompletableDeferred<Unit>()
        anna.slowPush = slow
        model.gotPushToken("first")
        until("it is on its way") { anna.pushed.isNotEmpty() }
        main { model.wentToBackground() }
        until("the app is left") { anna.paused }
        slow.complete(Unit)
    }

    /** The app was left, and the token is on its way over a connection that says nothing. */
    private suspend fun aTokenWithNoAnswer(model: AppModel) {
        anna.silent = true
        model.gotPushToken("second")
        until("it is on its way") { anna.pushed.last()?.token == "second" }
        assertFalse(anna.paused)
    }

    private suspend fun aMessageGoes(model: AppModel) {
        main { model.send("hello", to = "x/sam") }
        withTimeout(8_000) { while (main { model.chats.getValue("x/sam").last?.sending } != Sending.SENT) delay(5) }
    }

    @Test fun aTokenThatGetsNoAnswerDoesNotKeepTheAppConnected() = runBlocking {
        val model = leftBeforeTheToken()
        aTokenWithNoAnswer(model)
        withTimeout(8_000) { while (!anna.paused) delay(5) }
        anna.silent = false
        main { model.cameToForeground() }
        until("the server has it") { anna.pushNow?.token == "second" }
        aMessageGoes(model)
        main { model.wentToBackground() }
    }

    /** Nothing but a pause ends the call, and what the person sends would wait for it. */
    @Test fun aTokenThatGetsNoAnswerDoesNotHoldUpAPersonWhoIsBack() = runBlocking {
        val model = leftBeforeTheToken()
        aTokenWithNoAnswer(model)
        main { model.cameToForeground() }
        anna.silent = false
        aMessageGoes(model)
        until("the server has it") { anna.pushNow?.token == "second" }
        assertFalse(anna.paused)
        main { model.wentToBackground() }
    }

    @Test fun aTokenThatGetsNoAnswerDoesNotDisconnectTheNextAccount() = runBlocking {
        val model = leftBeforeTheToken()
        aTokenWithNoAnswer(model)
        main { model.cameToForeground() }
        anna.profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        main { model.movedHere("bob", "key", bob) }
        delay(5_500)
        assertFalse(bob.paused)
        main { model.wentToBackground() }
        until("the app is left") { bob.paused }
    }

    /** The wake would never end, and what the person sends next would wait for it. */
    @Test fun aTokenThatGetsNoAnswerDuringAWakeDoesNotHoldItUp() = runBlocking {
        val model = leftBeforeTheToken()
        val wake = launch(Dispatchers.Default) { model.wake() }
        until("the wake connects") { !anna.paused }
        aTokenWithNoAnswer(model)
        withTimeout(10_000) { wake.join() }
        assertTrue("and then it stops", anna.paused)
        anna.silent = false
        main { model.cameToForeground() }
        aMessageGoes(model)
        until("the server has it") { anna.pushNow?.token == "second" }
        main { model.wentToBackground() }
    }

    @Test fun aTokenForAnAccountThatLeavesMeanwhileIsNoTrouble() = runBlocking {
        val model = leftBeforeTheToken()
        val slow = CompletableDeferred<Unit>()
        anna.slowPush = slow
        model.gotPushToken("second")
        until("it is on its way") { anna.pushed.last()?.token == "second" }
        anna.profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        val pauses = anna.log.count { it == "pause" }
        slow.completeExceptionally(ClientException.State("the client is shut down"))
        delay(100)
        assertEquals(pauses, anna.log.count { it == "pause" })
        assertNull(main { model.pushProblem })
    }

    /** The empty place has no account, but the one beside it is still to be woken. */
    @Test fun aLateTokenInTheEmptyPlaceIsKeptForTheOtherAccount() = runBlocking {
        firebase = true
        one()
        val model = opened()
        until("a token is asked for") { "token" in google }
        main { model.switchAccount() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        model.gotPushToken("late")
        delay(50)
        assertFalse("forget" in google || toForget)
    }

    @Test fun whatGoogleDidNotForgetIsTriedAtTheNextStart() = runBlocking {
        firebase = true
        for (stopped in listOf(false, true)) {
            google.clear()
            one()
            val model = opened()
            forgets = { if (stopped) awaitCancellation() else throw IOException("no network") }
            main { model.setPush(false) }
            until("it was tried") { "forget" in google }
            assertTrue(toForget)
            main { model.wentToBackground() }
            google.clear()
            forgets = {}
            restarted()
            until("it is done") { google.toList() == listOf("forget") && !toForget }
            restarted()
            delay(50)
            assertEquals("once", listOf("forget"), google.toList())
        }
    }

    @Test fun withAlertsOnAgainNothingIsLeftToForget() = runBlocking {
        firebase = true
        one()
        val model = opened()
        forgets = { throw IOException("no network") }
        main { model.setPush(false) }
        until("it was tried") { "forget" in google }
        main { model.setPush(true) }
        assertFalse(toForget)
        google.clear()
        restarted()
        until("the start asks for a token") { "token" in google }
        assertFalse("forget" in google)
    }

    /** Or the new token would be deleted with the old one. */
    @Test fun aNewTokenWaitsUntilTheOldOneIsForgotten() = runBlocking {
        firebase = true
        one()
        val model = opened()
        until("a token is asked for") { google.size == 1 }
        var slow = CompletableDeferred<Unit>()
        forgets = { slow.await() }
        main { model.setPush(false) }
        until("it is under way") { google.size == 2 }
        // This one would be forgotten next, if alerts stayed off.
        main { model.gotPushToken("late") }
        delay(50)
        main { model.setPush(true) }
        delay(50)
        assertEquals(listOf("token", "forget"), google.toList())
        slow.complete(Unit)
        until("a new one is asked for") { google.size == 3 }
        delay(50)
        assertEquals(listOf("token", "forget", "token"), google.toList())
        // On, and off again before its turn: none is asked for.
        slow = CompletableDeferred()
        main { model.setPush(false) }
        until("it is under way") { google.size == 4 }
        main { model.setPush(true); model.setPush(false) }
        slow.complete(Unit)
        until("forgotten") { !toForget }
        assertEquals(2, google.count { it == "token" })
    }

    /** A token comes while Google forgets the one before it: the first answer does not settle the second. */
    @Test fun aLateTokenIsStillToBeForgotten() = runBlocking {
        firebase = true
        one()
        val model = opened()
        val slow = CompletableDeferred<Unit>()
        forgets = { slow.await() }
        main { model.setPush(false) }
        until("it is under way") { "forget" in google }
        main { model.gotPushToken("late") }
        delay(50)
        var noted = false
        forgets = { noted = toForget; throw IOException("no network") }
        slow.complete(Unit)
        until("the second was tried") { google.count { it == "forget" } == 2 }
        delay(50)
        assertTrue(noted && toForget)
    }

    /** Alerts stay on for whoever comes next; only the last account takes the ID with it. */
    @Test fun theLastAccountToGoIsForgottenAtGoogle() = runBlocking {
        firebase = true
        val ways = mapOf<String, suspend (AppModel) -> Unit>(
            "deleted" to { it.deleteAccount(null) },
            "moved" to { it.refresh() },
        )
        for ((way, go) in ways) for (other in listOf(false, true)) {
            val at = "$way, another one: $other"
            app.clear()
            second.clear()
            if (other) two() else one()
            app.edit().remove("said")
            anna.profile = profile()
            val model = opened()
            until("$at: a token is asked for") { "token" in google }
            google.clear()
            anna.delete = { stateOf("anna").writeText(WIPED) }
            anna.profile = profile(moved = way == "moved")
            forgets = { throw IOException("no network") }
            var noted = false
            app.removing = { key -> if (key == "username") noted = toForget }
            main { go(model) }
            app.removing = {}
            assertEquals("$at: noted before the account is gone", !other, noted)
            delay(50)
            assertEquals("$at: once", if (other) 0 else 1, google.count { it == "forget" })
            assertEquals("$at: the note outlives the account's settings", !other, toForget)
            assertTrue(at, main { model.pushOn })
            if (!other) {
                // A token asked for before does not wait for the next account.
                forgets = {}
                model.gotPushToken("late")
                until("$at: forgotten") { !toForget }
            }
            main { model.wentToBackground() }
            google.clear()
        }
    }

    @Test fun withoutFirebaseGoogleIsNotAsked() = runBlocking {
        one()
        val model = opened()
        main { model.setPush(false) }
        main { model.deleteAccount(null) }
        delay(50)
        assertEquals(emptyList<String>(), google.toList())
        assertFalse(toForget)
    }

    @Test fun aFriendWhoIsGoneStaysWithTheirChat() = runBlocking {
        one()
        val model = opened()
        anna.refusesTo = ClientException.NotFound("no such user")
        main { model.send("hello", to = "x/sam") }
        until("it was not sent") { model.chats.getValue("x/sam").last?.sending == Sending.FAILED }
        assertEquals("We can't reach sam's account. It may have been deleted.",
            main { model.chats.getValue("x/sam").last?.why })
        assertEquals(2, ChatStore(folder.root, "anna").load().getValue("x/sam").lines.size)
    }

    private companion object {
        const val WIPED = "wiped"
        val HOME = "tct_" + "0".repeat(64)
        val ORGANISATION = "tct_" + "1".repeat(64)
        val DELETED = ClientException.AccountDeleted("deleted")
        val APP_WIDE = setOf("second", "push", "askedNotify", "said", "forgetPush")
        val KEY = object : AccountSigner {
            override fun publicKey() = ByteArray(33)
            override fun sign(message: ByteArray) = ByteArray(64)
        }
    }

    private class Server {
        val log = CopyOnWriteArrayList<String>()
        @Volatile var offline = false
        /** What each account's sign-in gives. */
        val accounts = ConcurrentHashMap<String, () -> Client>()
        /** For which account, not in use, it was told that the app was opened, and with which code. */
        val told = CopyOnWriteArrayList<String>()
        val shown = CopyOnWriteArrayList<String>()
        @Volatile var opened: () -> Boolean = { false }

        suspend fun connect(key: String, server: String): Tenant {
            log.add("connect $key")
            if (offline) throw ClientException.Discovery("no network")
            return object : Tenant(NoPointer) {
                override suspend fun signIn(username: String, keep: KeepState): Client {
                    log.add("signIn $username")
                    return accounts.getValue(username)()
                }
                override suspend fun appOpened(username: String, keep: KeepState): Boolean {
                    told.add("$username $key")
                    return opened()
                }
                override suspend fun deletionNoticeShown(username: String, keep: KeepState) { shown.add(username) }
            }
        }
    }
}
