package com.natuvea.tacenta.chat

import com.tacenta.sdk.DeviceNotSecureEnoughReason
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uniffi.tacenta_ffi.Alert
import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.NoPointer
import uniffi.tacenta_ffi.Tenant

/** Joining an organisation with its code, with a made-up server. The same cases as in the iPhone's ModelTest. */
class OrganisationTest {
    @get:Rule val folder = TemporaryFolder()
    private val phone by lazy { FakePhone(folder.root) }
    private val prefs by lazy { phone.getSharedPreferences("app", 0) }
    private val server = FakeServer()
    private val kept get() = folder.root.resolve("no-backup/organisation-code")

    private fun app(buildKey: String = "") = AppModel(phone, buildKey, server::connect)
        .apply { keep = { _, _ -> KeepState(NoPointer) } }

    private suspend fun <T> main(block: suspend () -> T): T = withContext(Dispatchers.Main) { block() }

    private suspend fun started(buildKey: String = "") = app(buildKey).also { model -> main { model.start().join() } }

    private suspend fun joined(code: String) = started().also { model -> main { model.join(code) } }

    private suspend fun refusal(work: suspend () -> Unit): Exception? = try { main(work); null } catch (e: Exception) { e }

    // The code

    @Test fun onlyTheBareKeyIsACode() {
        assertEquals(ONE, organisationCode(ONE))
        assertEquals(ONE, organisationCode(" \t\r\n$ONE\r\n \n"))
        for (wrong in listOf(
            "", " ", "tct_", ONE.dropLast(1), ONE + "0", ONE.dropLast(1) + "g", ONE.dropLast(1) + "A", ONE.uppercase(),
            ONE.replace("tct_", "tct-"), "x$ONE", ONE.chunked(34).joinToString(" "), ONE.chunked(34).joinToString("\n"),
            "$ONE $ONE", "https://tacenta.com/$ONE", "tacenta.com $ONE", "{\"key\":\"$ONE\"}", "\"$ONE\"",
            // Digits and spaces of other alphabets.
            ONE.dropLast(1) + "\u0660", "\u00a0$ONE", "$ONE\u0000",
        )) assertNull(wrong, organisationCode(wrong))
    }

    @Test fun anotherCodeSaysWhatItIs() {
        val friends = "That code is for adding a friend or a computer. Ask your organisation for its own code."
        val other = "That isn't an organisation's code. Check it and try again."
        assertEquals(friends, notACode("TACENTA-VERIFY:ABC"))
        assertEquals(friends, notACode("\n TACENTA-LINK:ABC"))
        assertEquals(other, notACode("https://tacenta.com"))
        assertEquals(other, notACode("tacenta-verify:abc"))
        assertEquals(other, notACode(ONE.dropLast(1)))
    }

    // Joining

    @Test fun aBuildWithAKeyDoesNotAskButOneCanJoinAnother() = runBlocking {
        var model = started(ONE)
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertEquals(listOf("connect $ONE"), server.log.toList())
        assertFalse(main { model.inOrganisation || model.canLeaveOrganisation })
        main { model.useAnotherCode() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        main { model.keepCode() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })

        main { model.useAnotherCode() }
        prefs.edit().putString("signingUp", "anna").commit()
        assertTrue(refusal { model.join(NONE) } is ClientException.UnknownTenant)
        assertFalse(kept.exists() || main { model.inOrganisation })
        assertEquals("anna", prefs.getString("signingUp", null))
        main { model.join(TWO) }
        assertEquals(TWO, kept.readText())
        assertTrue(main { model.inOrganisation })
        assertEquals("what was begun is forgotten", null, prefs.getString("signingUp", null))

        // Also after a restart, and in an app that had no key before.
        server.log.clear()
        model = started(ONE)
        assertEquals(listOf("connect $TWO"), server.log.toList())
        main { model.useAnotherCode() }
        prefs.edit().putString("signingUp", "anna").commit()
        main { model.leaveOrganisation() }
        assertFalse(kept.exists() || main { model.inOrganisation })
        assertEquals(null, prefs.getString("signingUp", null))
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })

        // The build's own code, given by hand, is no other organisation.
        main { model.useAnotherCode(); model.join(ONE) }
        assertFalse(kept.exists() || main { model.inOrganisation })
    }

    @Test fun aBuildWithNoKeyAsksFirstAndTellsNobody() = runBlocking {
        val model = started()
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        assertFalse(main { model.hasCode })
        assertEquals(emptyList<String>(), server.log.toList())
        // Nothing to go back to.
        main { model.keepCode() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
    }

    @Test fun aKnownCodeIsKeptAndNotAskedForAgain() = runBlocking {
        val model = joined(ONE)
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertEquals(ONE, kept.readText())
        assertTrue("not among the settings", prefs.all.isEmpty())
        server.log.clear()
        val again = started()
        assertEquals(AppModel.Phase.SIGNED_OUT, main { again.phase })
        assertEquals(listOf("connect $ONE"), server.log.toList())
    }

    @Test fun aCodeTheServerDoesNotKnowIsNotKept() = runBlocking {
        val model = started()
        assertTrue(refusal { model.join(NONE) } is ClientException.UnknownTenant)
        assertFalse(kept.exists())
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        assertFalse(main { model.hasCode })
    }

    @Test fun aCodeIsNotKeptWithoutTheServersWord() = runBlocking {
        val model = started()
        server.offline = true
        val e = refusal { model.join(ONE) }
        assertEquals("Check your internet and try again.", AppModel.say(e!!))
        // It answers where it is, but not about the code.
        server.offline = false
        server.silent = true
        assertTrue(refusal { model.join(ONE) } is ClientException.Network)
        assertFalse(kept.exists())
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
    }

    @Test fun onAFullPhoneNothingChanges() = runBlocking {
        val model = joined(ONE)
        prefs.edit().putString("signingUp", "anna")
        main { model.useAnotherCode() }
        val tmp = folder.root.resolve("no-backup/organisation-code.tmp").apply { mkdirs() }
        assertTrue(refusal { model.join(TWO) } is java.io.IOException)
        assertEquals(ONE, kept.readText())
        assertEquals("anna", prefs.getString("signingUp", null))
        assertFalse(prefs.contains("changing"))
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        tmp.delete()
        // Written, but it can't take the place of the one before.
        kept.delete()
        kept.resolve("x").mkdirs()
        assertTrue(refusal { model.join(TWO) } is java.io.IOException)
        assertEquals("anna", prefs.getString("signingUp", null))
        assertFalse(prefs.contains("changing"))
        assertTrue("marked before the code was written", "changing" in (prefs as FakePreferences).written)
        kept.deleteRecursively()
        main { model.join(TWO) }
        assertEquals(TWO, kept.readText())
    }

    /** Each says what is wrong and what to do about it. */
    @Test fun aPhoneThatCannotKeepTheKeySaysWhatToDo() {
        val off = AppModel.say(ClientException.DeviceNotSecureEnough(DeviceNotSecureEnoughReason.NO_STRONG_BIOMETRICS))
        assertTrue(off, "Settings" in off && "screen lock" in off && "words" !in off)
        val noChip = AppModel.say(ClientException.DeviceNotSecureEnough(DeviceNotSecureEnoughReason.NO_SECURE_HARDWARE))
        assertTrue(noChip, "another phone" in noChip && "Settings" !in noChip)
        val changed = AppModel.say(ClientException.DeviceLockChanged("x"))
        assertTrue(changed, "changed" in changed && "13 secret words" in changed && "I lost my phone" in changed)
        assertTrue(changed, "If you don't have the words, keep the app." in changed)
    }

    // Another code

    @Test fun beforeAnAccountTheCodeCanBeChanged() = runBlocking {
        val model = joined(ONE)
        main { model.useAnotherCode() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        assertEquals("until there is another", ONE, kept.readText())
        main { model.keepCode() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        main { model.useAnotherCode(); model.join(TWO) }
        assertEquals(TWO, kept.readText())
        // And it is the one used.
        server.log.clear()
        prefs.edit().putString("moving", "anna").putString("movingKey", "key")
        refusal { model.moveHere("anna", listOf()) }
        assertEquals(listOf("signIn $TWO"), server.log.toList())
    }

    @Test fun goingBackWhileJoiningKeepsTheCode() = runBlocking {
        val model = joined(ONE)
        main { model.useAnotherCode() }
        server.slow = CompletableDeferred()
        val join = model.scope.launch { model.join(TWO) }
        withTimeout(5_000) { while (server.log.lastOrNull() != "signUp $TWO") delay(5) }
        main { model.keepCode() }
        server.slow!!.complete(Unit)
        join.join()
        assertEquals(ONE, kept.readText())
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
    }

    @Test fun whatWasBegunWithAnotherCodeIsForgotten() = runBlocking {
        val model = joined(ONE)
        val state = folder.root.resolve("state-anna")
        fun begin() {
            state.writeText("x")
            prefs.edit().putString("signingUp", "anna").putString("moving", "anna").putString("movingKey", "key")
        }
        begin()
        main { model.useAnotherCode(); model.join(ONE) }
        assertTrue("the same code goes on with it", state.exists())
        assertEquals(setOf("signingUp", "moving", "movingKey"), prefs.all.keys)
        main { model.useAnotherCode(); model.join(TWO) }
        assertFalse(state.exists())
        assertTrue(prefs.all.isEmpty())
    }

    @Test fun aMoveThatWasDoneKeepsItsOwnCode() = runBlocking {
        val model = joined(ONE)
        prefs.edit().putString("moving", "anna").putString("movingKey", "key")
        main { model.useAnotherCode() }
        server.phoneOf = FakeClient()
        main { model.join(TWO) }
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertEquals(ONE, kept.readText())
    }

    @Test fun aCodeStaysWhileAnAccountIsBeingMade() = runBlocking {
        val model = joined(ONE)
        prefs.edit().putString("moving", "anna").putString("movingKey", "key")
        server.slow = CompletableDeferred()
        val recovery = model.scope.launch { runCatching { model.recover("anna", List(13) { "word" }) } }
        withTimeout(5_000) { while (server.log.lastOrNull() != "signIn $ONE") delay(5) }
        main { model.useAnotherCode() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        server.phoneOf = FakeClient()
        server.slow!!.complete(Unit)
        recovery.join()
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
    }

    @Test fun anAccountStaysInItsOrganisation() = runBlocking {
        val model = joined(ONE)
        main { model.movedHere("anna", "key", FakeClient()) }
        assertEquals("t", main { model.organisation })
        main { model.useAnotherCode() }
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        runCatching { main { model.join(TWO) } }
        assertEquals(ONE, kept.readText())
    }

    // One account with Tacenta and one in an organisation, under one name

    private fun chats(folder: java.io.File) = ChatStore(folder, "anna").load().keys.sorted()

    @Test fun theOtherAccountIsKeptAndOneCanSwitch() = runBlocking {
        val second = folder.root.resolve("second")
        val firstChats = listOf("tacenta/sam")
        prefs.edit().putString("username", "anna").putInt("agreed", 1).commit()
        server.phoneOf = FakeClient("tacenta/anna")
        var model = started(ONE)
        main { model.openChat("tacenta/sam") }
        assertEquals("Join your organisation", main { model.switchRow })
        assertEquals(null, main { model.otherAccount })

        // From Me: the code is asked for, and the account stays.
        main { model.switchAccount() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        assertEquals("Tacenta", main { model.otherAccount })
        assertFalse(main { model.hasCode || model.canLeaveOrganisation })
        assertEquals("agreed once", 1, phone.getSharedPreferences("second", 0).getInt("agreed", 0))
        assertTrue(main { model.chats.isEmpty() && model.client == null })
        assertEquals(firstChats, chats(folder.root))
        main { model.switchAccount() }
        assertEquals("tacenta", main { model.organisation })
        assertEquals(firstChats, main { model.chats.keys.toList() })

        // Tacenta's own code goes back too.
        main { model.switchAccount(); model.join(ONE) }
        assertEquals("tacenta", main { model.organisation })

        // The same name there is another account.
        main { model.switchAccount(); model.join(TWO) }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertFalse(kept.exists())
        main { model.movedHere("anna", "other", FakeClient("acme/anna")); model.openChat("acme/kim") }
        assertEquals("Switch to Tacenta", main { model.switchRow })
        assertEquals(listOf("acme/kim"), chats(second))

        server.log.clear()
        main { model.switchAccount() }
        assertEquals(listOf("connect $ONE", "signIn $ONE"), server.log.toList())
        assertEquals(firstChats, main { model.chats.keys.toList() })
        assertEquals("Switch to acme", main { model.switchRow })
        assertEquals(listOf("acme/kim"), chats(second))

        // A restart opens the one used last.
        val acme = FakeClient("acme/anna")
        server.phoneOf = acme
        main { model.switchAccount() }
        server.log.clear()
        model = started(ONE)
        assertEquals("acme", main { model.organisation })
        assertEquals(listOf("connect $TWO", "signIn $TWO"), server.log.toList())

        // One that leaves takes nothing of the other.
        acme.profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertEquals(emptyList<String>(), chats(second))
        assertEquals(firstChats, chats(folder.root))
        server.phoneOf = FakeClient("tacenta/anna")
        main { model.switchAccount() }
        assertEquals("tacenta", main { model.organisation })
    }

    /** The SDK keeps a notice only while it is open, and what was typed must go. */
    @Test fun switchingLosesNoNoticeAndNoMessage() = runBlocking {
        prefs.edit().putString("username", "anna").commit()
        val anna = FakeClient("tacenta/anna")
        server.phoneOf = anna
        val model = started(ONE)
        main { model.cameToForeground() }
        withTimeout(5_000) { while (anna.looks == 0) delay(5) }
        anna.slowSend = CompletableDeferred()
        main { model.send("one", "tacenta/sam"); model.send("two", "tacenta/sam") }
        anna.alerts.add(Alert("1", "computerAdded", "tacenta/sam"))
        val switching = launch(Dispatchers.Main) { model.switchAccount() }
        delay(50)
        anna.slowSend!!.complete(Unit)
        switching.join()
        assertEquals(listOf("tacenta/sam", "tacenta/sam"), anna.sentTo.toList())
        val lines = ChatStore(folder.root, "anna").load().getValue("tacenta/sam").lines
        assertEquals(3, lines.size)
        assertEquals("pause, then shutdown", listOf("pause", "shutdown"), anna.log.takeLast(2))
    }

    /** An earlier move is taken up in the place it was begun in, or not at all. */
    @Test fun noSwitchingWhileAnEarlierMoveIsTakenUp() = runBlocking {
        prefs.edit().putString("username", "anna").commit()
        server.phoneOf = FakeClient("tacenta/anna")
        val model = started(ONE)
        main { model.switchAccount(); model.join(TWO) }
        val second = phone.getSharedPreferences("second", 0)
        second.edit().putString("moving", "bob").putString("movingKey", "key").commit()
        main { model.useAnotherCode() }
        server.phoneOf = FakeClient("acme/bob")
        server.slow = CompletableDeferred()
        val before = server.log.size
        val joining = launch(Dispatchers.Main) { model.join(TWO) }
        withTimeout(5_000) { while (server.log.size == before) delay(5) }
        val tried = launch(Dispatchers.Main) { model.keepCode(); model.switchAccount() }
        delay(50)
        val phase = main { model.phase }
        server.slow!!.complete(Unit)
        tried.join()
        assertEquals(AppModel.Phase.SIGNED_OUT, phase)
        joining.join()
        assertEquals("anna", prefs.getString("username", null))
        assertEquals("bob", second.getString("username", null))
        assertEquals("acme", main { model.organisation })
    }

    /** Joined in a build that carried no code: now Tacenta is the other one. */
    @Test fun anAccountInAnOrganisationCanGetOneWithTacenta() = runBlocking {
        folder.root.resolve("no-backup").mkdirs()
        CodeFile(folder.root.resolve("no-backup")).save(TWO)
        prefs.edit().putString("username", "anna").commit()
        server.phoneOf = FakeClient("acme/anna")
        val model = started(ONE)
        assertEquals("Switch to Tacenta", main { model.switchRow })
        server.log.clear()
        main { model.switchAccount() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertFalse(main { model.inOrganisation })
        assertEquals("acme", main { model.otherAccount })
        assertEquals(listOf("connect $ONE"), server.log.toList())
        assertEquals(TWO, kept.readText())
        main { model.switchAccount() }
        assertEquals("acme", main { model.organisation })
        assertEquals("a build with no code of its own has one account", null, main { app().switchRow })
        // An account with Tacenta is there now, and the organisation's leaves.
        phone.getSharedPreferences("second", 0).edit().putString("username", "anna").commit()
        (server.phoneOf as FakeClient).profile = profile(moved = true)
        main { model.refresh(); model.useAnotherCode() }
        server.phoneOf = FakeClient("tacenta/anna")
        main { model.join(ONE) }
        assertEquals("tacenta", main { model.organisation })
        assertEquals("no second account with Tacenta", TWO, kept.readText())
    }

    /** The phone's own key signs in, so a code that is gone locks nobody out. */
    @Test fun anAccountOpensWithoutItsCode() = runBlocking {
        prefs.edit().putString("username", "anna")
        server.phoneOf = FakeClient()
        val model = started()
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertFalse(main { model.hasCode })
        assertEquals(PASSWORD_NEEDS_CODE, main { model.sayPasswordRefused(REFUSED, forgot = false) })
        // It leaves for another phone: this one has no code to go on with.
        (server.phoneOf as FakeClient).profile = profile(moved = true)
        main { model.refresh() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        assertTrue(main { model.startNote } != null)
        main { model.keepCode() }
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
    }

    /** The account may be on a new phone: only the person can say so. */
    @Test fun aRefusedAccountIsGivenUpOnlyByThePerson() = runBlocking {
        prefs.edit().putString("username", "anna")
        state.writeText("x")
        val chats = folder.root.resolve("chats-anna.json").apply { writeText("{}") }
        // A network that fails says nothing about the account.
        server.offline = true
        val model = started(ONE)
        assertFalse(main { model.refused })
        main { model.startAgain() }
        assertEquals("anna", prefs.getString("username", null))
        server.offline = false
        main { model.start().join() }
        assertEquals(AppModel.Phase.FAILED, main { model.phase })
        assertEquals(AppModel.NOT_OPENED, main { model.failure })
        // Kept until they say so: the server may be wrong.
        assertTrue(main { model.refused } && chats.exists() && state.exists())
        main { model.startAgain() }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertFalse(chats.exists() || state.exists() || prefs.contains("username"))
        assertFalse(main { started(ONE).refused })
    }

    @Test fun aNameHasAtLeastThreeLetters() {
        assertEquals(listOf(false, false, true), listOf("jo", " jo ", "joe").map(AppModel::canBeName))
        assertTrue("3 to 32" in AppModel.say(ClientException.InvalidUsername("x")))
    }

    @Test fun whatThePersonCanMendIsSaid() {
        for (e in listOf(
            ClientException.ServerFailure("x"), ClientException.SignInRefused("x"),
            ClientException.NotChecked("x"), ClientException.RateLimited("x"),
        )) assertFalse("$e", AppModel.say(e) == AppModel.say(ClientException.Internal("x")))
    }

    // A build with no key takes the place of one that had it, or the code is lost.

    private val state get() = folder.root.resolve("state-anna")
    private fun begin() {
        state.writeText("x")
        prefs.edit().putString("signingUp", "anna").putString("moving", "anna").putString("movingKey", "key")
    }
    private val begun get() = state.exists() to prefs.all.keys.toSet()
    private val all = true to setOf("signingUp", "moving", "movingKey")

    @Test fun aDoneMoveOpensWithNoCode() = runBlocking {
        begin()
        server.phoneOf = FakeClient()
        val model = started()
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertTrue(state.exists())
    }

    @Test fun aMoveThatCantBeAskedAboutNowWaits() = runBlocking {
        begin()
        server.offline = true
        val model = started()
        assertEquals(AppModel.Phase.FAILED, main { model.phase })
        assertEquals(all, begun)
    }

    @Test fun theFirstCodeGoesOnWithWhatWasBegun() = runBlocking {
        begin()
        val model = started()
        assertEquals(AppModel.Phase.NEEDS_CODE, main { model.phase })
        assertTrue("signIn " in server.log)
        assertEquals(all, begun)
        main { model.join(ONE) }
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertEquals(ONE, kept.readText())
        assertEquals(all, begun)
    }

    @Test fun aMoveDoneJustBeforeACodeIsGivenOpens() = runBlocking {
        begin()
        val model = started()
        server.phoneOf = FakeClient()
        main { model.join(ONE) }
        assertEquals(AppModel.Phase.SIGNED_IN, main { model.phase })
        assertTrue(state.exists())
        assertFalse(kept.exists())
    }

    /** Stopped between the new code and the end of what the old one began. */
    @Test fun aChangeOfCodeCutShortIsFinished() = runBlocking {
        joined(TWO)
        begin()
        prefs.edit().putBoolean("changing", true)
        server.phoneOf = FakeClient()
        val model = started()
        assertEquals(AppModel.Phase.SIGNED_OUT, main { model.phase })
        assertEquals(false to emptySet<String>(), begun)
    }

    // The server refuses a dead code and wrong words in the same way.

    @Test fun aDeadCodeIsNotCalledWrongWords() = runBlocking {
        folder.root.resolve("no-backup").mkdirs()
        CodeFile(folder.root.resolve("no-backup")).save(NONE)
        val model = started()
        assertEquals(CODE_REFUSED, main { model.sayNotOpened(REFUSED) })
        assertEquals(PASSWORD_NEEDS_CODE, main { model.sayPasswordRefused(REFUSED, forgot = true) })
    }

    @Test fun aLiveCodeIsNotCalledDead() = runBlocking {
        val model = joined(ONE)
        val orCode = "Check your name, your words and your organisation's code, and try again."
        assertEquals(orCode, main { model.sayNotOpened(REFUSED) })
        assertEquals(WORDS, main { model.sayNotOpened(ClientException.InvalidArgument("no")) })
        assertEquals("That isn't your password now.", main { model.sayPasswordRefused(REFUSED, forgot = false) })
        // No answer about the code.
        server.silent = true
        assertEquals(orCode, main { model.sayNotOpened(REFUSED) })
    }

    @Test fun aBuildWithAKeySaysWhatItDidBefore() = runBlocking {
        val model = started(NONE)
        assertEquals("$WORDS If your organisation gave you a code, join it first.", main { model.sayNotOpened(REFUSED) })
        assertEquals("That isn't your password now.", main { model.sayPasswordRefused(REFUSED, forgot = false) })
        assertEquals(listOf("connect $NONE"), server.log.toList())
    }

    private companion object {
        val REFUSED = ClientException.SignInRefused("no")
        const val WORDS = "Check your name and your words, and try again."
        val ONE = "tct_" + "0".repeat(64)
        val TWO = "tct_" + "1".repeat(64)
        /** Of the right form, but nobody's. */
        val NONE = "tct_" + "2".repeat(64)
    }

    /** As the real one: connecting asks nothing about the code, and a sign-up looks at it first. */
    private class FakeServer {
        val log = CopyOnWriteArrayList<String>()
        @Volatile var offline = false
        @Volatile var silent = false
        /** The account this phone's own key opens, if any. */
        @Volatile var phoneOf: Client? = null
        @Volatile var slow: CompletableDeferred<Unit>? = null

        suspend fun connect(key: String, server: String): Tenant {
            assertEquals(BuildConfig.TACENTA_SERVER, server)
            log.add("connect $key")
            if (offline) throw ClientException.Discovery("no network")
            return object : Tenant(NoPointer) {
                override suspend fun signUp(
                    username: String, password: String, keep: KeepState?, accountKey: AccountSigner,
                ): Client {
                    log.add("signUp $key")
                    slow?.await()
                    if (silent) throw ClientException.Network("no answer")
                    if (key != ONE && key != TWO) throw ClientException.UnknownTenant("no tenant")
                    if (username.isEmpty()) throw ClientException.InvalidUsername("no name")
                    throw ClientException.UsernameTaken("taken")
                }

                override suspend fun appOpened(username: String, keep: KeepState) = false

                override suspend fun signIn(username: String, keep: KeepState): Client {
                    log.add("signIn $key")
                    slow?.await()
                    return phoneOf ?: throw ClientException.SignInRefused("no")
                }
            }
        }
    }
}
