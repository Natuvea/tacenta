package com.natuvea.tacenta.chat

import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.util.Log
import com.tacenta.sdk.DeviceNotSecureEnoughReason
import com.tacenta.sdk.KeystoreAccountSigner
import com.tacenta.sdk.KeystoreSecureStore
import com.tacenta.sdk.SystemAccountKeyPrompt
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.tacenta_ffi.AccountSigner
import uniffi.tacenta_ffi.Address
import uniffi.tacenta_ffi.Alert
import uniffi.tacenta_ffi.Backup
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
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.LinkOutcome
import uniffi.tacenta_ffi.NewWords
import uniffi.tacenta_ffi.PasswordWith
import uniffi.tacenta_ffi.PhoneMove
import uniffi.tacenta_ffi.PendingLink
import uniffi.tacenta_ffi.PushPlatform
import uniffi.tacenta_ffi.PushToken
import uniffi.tacenta_ffi.Tenant
import uniffi.tacenta_ffi.asFlow
import uniffi.tacenta_ffi.fileStateSink
import java.io.File
import java.io.IOException
import java.util.UUID

/**
 * Everything the screens show, and every call to the SDK. State changes on
 * the main thread only; SDK calls run on the IO threads, because the
 * account key's prompt waits for the main thread.
 */
class AppModel(
    private val context: Context,
    /** The code of the organisation this app is for, if the build carries one: everybody's who joins no other. */
    buildKey: String = BuildConfig.TACENTA_API_KEY,
    private val connect: suspend (String, String) -> Tenant = { key, server -> Tenant.connect(key, server) },
    policyText: () -> String = { context.assets.open("policy.json").bufferedReader().use { it.readText() } },
) {
    /** GONE: the server says that the account was deleted, and this phone did not ask for it. */
    enum class Phase { STARTING, NEEDS_CODE, SIGNED_OUT, SIGNED_IN, FAILED, GONE }

    var phase = Phase.STARTING; private set
    var failure = ""; private set
    /**
     * The server would not open the account: it may be on a new phone. Only
     * the person can know, so only they give it up ([startAgain]).
     */
    var refused = false; private set
    var username = ""; private set
    val chats = mutableMapOf<String, Chat>()
    var friends = listOf<Checked>(); private set
    var backup = BackupState.BACKED_UP; private set
    /** The computer the account's list names, and whether to ask to keep it signed in. */
    var computer: Address? = null; private set
    var renewalDue = false; private set
    /** A line for the start screen, after the account left this phone. */
    var startNote: String? = null; private set
    /** The chat on screen, whose messages are read as they arrive. */
    var openUser: String? = null
    /** Whose message waits for room on the phone, until it is kept or cleared. */
    private var waitsFrom: String? = null
    /** Ends the wait at once: until the next item is asked for, a cleared one could come again. */
    private var cleared = CompletableDeferred<Unit>()

    /** Whether this build can get a token from Google (the Firebase project). */
    var pushAvailable = false
    /** Wake-ups for new messages while the app is closed (Settings). */
    var pushOn: Boolean; private set
    var pushProblem: String? = null; private set
    /** A message waits for room, and so does all that comes after it: a computer's or a new phone's answer too. */
    var waitsForRoom = false; private set
    /**
     * Some of what the person sent from their computer never got here. Kept
     * until they close the line that says so.
     */
    var copiesMissing = false; private set
    private var pushToken: String? = null
    /** Google is asked to delete what it keeps for this app ([forgetPush]). */
    private var forgetting: Job? = null
    /** The last word to the server on alerts, on or off ([tellPush]). */
    private var tellingPush: Job? = null

    /** Called on the main thread after any change. */
    var onChange: () -> Unit = {}

    /** The activity on screen, over which the face or finger prompt shows. */
    var activity: Activity? = null

    var client: Client? = null; private set
    private var tenant: Tenant? = null
    private var store: ChatStore? = null
    private var listening: Job? = null
    /** Runs while the client is connected: on screen, or woken by push. */
    private var polling: Job? = null
    private var starting: Job? = null
    /**
     * The alerts of this client that are in the chats already: two looks at
     * once, or one cut by a pause, may get the same alert.
     */
    private val noticed = mutableSetOf<String>()
    /** Going to the background and back, one at a time. */
    private var lifecycle: Job? = null
    /** No activity started yet, or none on screen: a push wake runs here. */
    private var inBackground = true
    val scope: CoroutineScope = MainScope()
    /** Where the account in use is kept; the other one's place is beside it. */
    private var place = AccountPlace.current(context)
    private val prefs get() = place.settings
    private val codeFile get() = CodeFile(place.noBackup)
    /** For the app, whichever account is in use. */
    private val appPrefs = AccountPlace(context, second = false).settings

    init {
        pushOn = appPrefs.getBoolean("push", true)
    }

    /** Pinned first, then the newest. One with nothing in it does not show; its pin waits for the next message. */
    val sortedChats: List<Chat> get() = chats.values.filter { it.lines.isNotEmpty() }
        .sortedWith(compareByDescending<Chat> { it.pinned }.thenByDescending { it.last?.at ?: 0L })

    /** Unread messages, but for muted chats and the one with [but]. */
    fun unread(but: String? = null) = chats.values.filter { !it.muted && it.user != but }.sumOf { it.unread }

    // Start

    /** Once, even when a screen and a push wake both ask; again after a failure. */
    fun start(): Job {
        starting?.let { if (it.isActive || phase != Phase.FAILED) return it }
        isStarting = true
        return scope.launch {
            startOnce()
            // With an account open, [attach] did it. The other one hears of
            // the opening however this one ends.
            if (client == null) tellOpened()
        }.also { starting = it }
    }

    /** Opening the account, not yet ended either way. */
    var isStarting = false; private set

    private suspend fun startOnce() {
        refused = false
        finishDeleting()
        // It failed, or the app was stopped, the last time.
        if (forgetting == null && appPrefs.getBoolean("forgetPush", false)) forgetPush()
        val saved = place.username
        // The app was stopped as the person changed to another code.
        if (saved == null && prefs.getBoolean("changing", false)) forgetBegun()
        val code = code
        // A move that began in a build with a key may be done.
        if (code == null && saved == null && prefs.getString("moving", null) == null) {
            phase = Phase.NEEDS_CODE
            onChange()
            return
        }
        try {
            // An account signs in with this phone's own key: without the
            // code it still opens.
            tenant = io { connect(code ?: "", BuildConfig.TACENTA_SERVER) }
        } catch (e: Exception) {
            fail(if (place.deleting) unsure(e) else "Can't reach the server. ${say(e)}")
            return
        }
        if (saved == null) {
            try {
                if (takeUpMove()) return
            } catch (e: Exception) {
                fail("Couldn't open your account. ${say(e)}")
                return
            }
            phase = if (hasCode) Phase.SIGNED_OUT else Phase.NEEDS_CODE
            onChange()
            return
        }
        try {
            val c = io { tenant!!.signIn(saved, keep(place, saved)) }
            if (place.deleting) {
                said = policy.say("delete", "notDone")
                place.setDeleting(false)
            }
            signedIn(saved, c)
        } catch (e: ClientException.AccountDeleted) {
            if (isWiped(place)) {
                clearDeleted()
                return startOnce()
            }
            isStarting = false
            phase = Phase.GONE
            onChange()
        } catch (e: ClientException.SignInRefused) {
            // With a deletion asked for, its note stays: a server that refuses
            // for a while may still say that the account is deleted.
            log("refused", e)
            refused = true
            fail(NOT_OPENED)
        } catch (e: Exception) {
            fail(if (place.deleting) unsure(e) else "Couldn't open your account. ${say(e)}")
        }
    }

    /**
     * The account the server refuses is given up, on the person's word: a
     * server that says no may be wrong, and the chats kept here are the
     * only copy.
     */
    fun startAgain() {
        val saved = prefs.getString("username", null)
        if (!refused || phase != Phase.FAILED || saved == null) return
        refused = false
        store = ChatStore(place.files, saved)
        forgetBegun()
        leave(null)
    }

    // The terms

    /** The words for the terms, blocking and reports. */
    val policy by lazy { Policy(policyText()) }

    /** Before anything else, once, and again when the terms change. */
    val mustAgree get() = prefs.getInt("agreed", 0) < policy.version

    fun agree() {
        prefs.edit().putInt("agreed", policy.version).commit()
        onChange()
    }

    // The organisation

    private val homeCode = buildKey.ifEmpty { null }

    /** The code in use: of the organisation the person joined, or the app's own. */
    private val code get() = codeIn(place)
    private fun codeIn(place: AccountPlace) = CodeFile(place.noBackup).load() ?: homeCode.takeUnless { place.asks }

    /**
     * Whether the person needs a code of their own: they joined an
     * organisation, or the build carries no code.
     */
    val inOrganisation get() = homeCode == null || code != homeCode

    /** This person, as others are named: with their organisation. */
    val address get() = client?.address()?.user ?: username

    /** The account's organisation, as its address names it. */
    val organisation get() = client?.address()?.user?.substringBefore('/') ?: ""

    /** Sign-ups, moves and recoveries under way: the code stays until they end. */
    private var making = 0
    val canChangeCode get() = phase == Phase.SIGNED_OUT && making == 0

    private suspend fun <T> making(work: suspend () -> T): T {
        making++
        try { return work() } finally { making--; onChange() }
    }

    /** Before there is an account: the code screen again. */
    fun useAnotherCode() {
        if (!canChangeCode) return
        phase = Phase.NEEDS_CODE
        onChange()
    }

    /** Whether this app holds a code: an account can be open without one. */
    val hasCode get() = code != null

    /** Back from the code screen, with the code as it was. */
    fun keepCode() {
        if (phase != Phase.NEEDS_CODE || !hasCode) return
        phase = Phase.SIGNED_OUT
        onChange()
    }

    /** Back to the app's own organisation, from the one the person joined. */
    suspend fun leaveOrganisation() { homeCode?.let { join(it) } }

    /** Whether there is such a way back. */
    val canLeaveOrganisation get() = homeCode != null && inOrganisation && otherAccount == null

    /**
     * Join the organisation whose [code] the person gave. It is kept only
     * once the server knows it; if this throws, nothing changed.
     */
    suspend fun join(code: String) {
        // An earlier move that turns out to be done is this phone's account,
        // in the organisation it has. No switching meanwhile: it is kept in
        // the place in use when the answer comes.
        if (making { movedAlready() }) return
        val next = io { connect(code, BuildConfig.TACENTA_SERVER).also { it.checkCode() } }
        if (phase != Phase.NEEDS_CODE) return
        // They have an account there already.
        if (code == homeCode && otherAccount != null && codeIn(place.other) == homeCode) return switchAccount()
        if (code == homeCode && place.asks) {
            prefs.edit().putBoolean("changing", true).putBoolean("asks", false).commit()
            try {
                io { codeFile.remove() }
            } catch (e: IOException) {
                prefs.edit().remove("changing").putBoolean("asks", true).commit()
                throw e
            }
            forgetBegun()
            tenant = next
            phase = Phase.SIGNED_OUT
            onChange()
            return
        }
        val before = this.code
        if (code != before) {
            // What was begun with another code can't go on with this one,
            // and would stand in the way of the same name. With no code
            // before (a build that had a key), it may be this one's: it stays.
            if (before != null) prefs.edit().putBoolean("changing", true).commit()
            try {
                io { if (code == homeCode) codeFile.remove() else codeFile.save(code) }
            } catch (e: IOException) {
                prefs.edit().remove("changing").commit()
                throw e
            }
            if (before != null) forgetBegun()
        }
        tenant = next
        phase = Phase.SIGNED_OUT
        onChange()
    }

    // Two accounts

    /** The other account on this phone, as the person knows it, if there is one. */
    val otherAccount: String? get() = if (hasOther) otherOrganisation ?: "your organisation" else null
    private val hasOther get() = place.other.username != null

    /** Its organisation's name, once it was open in a version that keeps it. */
    private val otherOrganisation: String? get() {
        val other = place.other
        return if (homeCode != null && codeIn(other) == homeCode) "Tacenta" else other.settings.getString("organisation", null)
    }

    /** The row in Me: to the other account, or to make one. */
    val switchRow: String? get() = otherAccount?.let { "Switch to $it" }
        ?: if (homeCode == null) null else if (inOrganisation) "Switch to Tacenta" else "Join your organisation"

    private var switching = false
    val canSwitch get() = making == 0 && !switching && !ending && starting?.isActive != true

    /**
     * Close this account and open the other, or the way to make it: an
     * account is in one organisation. Only one is open at a time; what is
     * sent to the other waits at the server.
     */
    suspend fun switchAccount() {
        if (!canSwitch) return
        switching = true
        telling?.cancel()
        try {
            phase = Phase.STARTING
            onChange()
            // Nothing of this account may still be under way in the other's place.
            leaving?.join()
            // What is being sent has a moment to go; what is left then says so.
            withTimeoutOrNull(5_000) { sends.withLock {} }
            close { c ->
                io { c.pause() }
                // The SDK keeps them only while it is open.
                takeAlerts(c)
            }
            val wasInOrganisation = inOrganisation
            forget()
            val other = place.other
            if (other.username == null) {
                val edit = other.settings.edit()
                    // The same person: no need to agree again.
                    .putInt("agreed", prefs.getInt("agreed", 0))
                    .putBoolean("asks", !wasInOrganisation)
                val code = CodeFile(other.noBackup)
                // What was begun there was for that organisation.
                if (wasInOrganisation && code.load() != null) {
                    edit.putBoolean("changing", true)
                    runCatching { code.remove() }
                }
                edit.commit()
            }
            other.use()
            place = other
            startNote = null
            starting = null
            // Nothing of the last account shows while the other opens.
            onChange()
        } finally {
            switching = false
        }
        start().join()
    }

    /** Lets go of the client, after a last word with it. Nothing of this account is under way when this returns. */
    private suspend fun close(last: suspend (Client) -> Unit = {}) {
        telling?.cancel()
        inTurn {
            polling?.cancel()
            client?.let { c ->
                last(c)
                client = null
                io { c.shutdown() }
            }
        }.join()
        sends.withLock {}
        listening?.cancelAndJoin()
        polling = null
        listening = null
        tenant = null
    }

    /**
     * A move to this phone began and was never seen to end: if it was done,
     * this phone is the account, and what it kept is the only copy. So this
     * comes before anything that replaces that, and only another sign-in
     * forgets the move: a server that says no may be wrong. False if there
     * is nothing to take up; throws if it can't be known now.
     */
    private suspend fun takeUpMove(): Boolean {
        val name = prefs.getString("moving", null) ?: return false
        val key = prefs.getString("movingKey", null) ?: return false
        try {
            val c = io { tenant!!.signIn(name, keep(place, name)) }
            movedHere(name, key, c)
            return true
        } catch (e: ClientException) {
            if (passes(e)) throw e
            return false
        }
    }

    /** The move the person left, until it has ended for certain. */
    private var leaving: Job? = null

    /**
     * The person left [move], or it is spent. Nothing of it may go on: it
     * could end after they started again. If it was done just then, this
     * phone is the account.
     */
    fun leaveMove(move: PhoneMove) {
        if (phase != Phase.SIGNED_OUT) return
        val previous = leaving
        leaving = scope.launch {
            previous?.join()
            io { move.stop() }
            // If it can't be known now, the next start or try asks again.
            if (phase == Phase.SIGNED_OUT) runCatching { takeUpMove() }
        }
    }

    /** Before anything that replaces what this phone keeps: an earlier move was done. */
    private suspend fun movedAlready(): Boolean {
        leaving?.join()
        return phase == Phase.SIGNED_IN || takeUpMove()
    }

    /** Every sign-up and move that was begun and did not end. */
    private fun forgetBegun() {
        forgetMove()
        prefs.edit().remove("signingUp").commit()
        place.files.listFiles()?.forEach { if (it.name.startsWith("state-")) it.delete() }
        prefs.edit().remove("changing").commit()
    }

    private fun forgetMove() {
        prefs.edit().remove("moving").remove("movingKey").commit()
    }

    /**
     * Sign-up: the name, the password for a computer, then a finger or face
     * (no words: those come later, at "Back up your account").
     */
    suspend fun signUp(typed: String, password: String) = making { signUpNow(typed, password) }

    private suspend fun signUpNow(typed: String, password: String) {
        val name = nameOf(typed)
        val tenant = tenant ?: throw ClientException.Network("not connected")
        if (movedAlready()) return
        val resuming = prefs.getString("signingUp", null) == name
        val c = io {
            val key: AccountSigner =
                // Only a key that is gone is made again: another failure
                // must not lose the account's own key.
                (if (resuming) try { accountKey(name) } catch (e: ClientException.DeviceLockChanged) { null } else null)
                    ?: newKey(name).let { (key, own) ->
                        prefs.edit().putString(keySlot(name), own).commit()
                        key
                    }
            prefs.edit().putString("signingUp", name).commit()
            if (resuming) {
                try {
                    tenant.resumeSignUp(name, password, keep(place, name), key)
                } catch (e: ClientException.SignInRefused) {
                    // The earlier try never made the account (the server said
                    // no, or it went to another server): start again, same key.
                    try {
                        tenant.signUp(name, password, keep(place, name), key)
                    } catch (e: ClientException.UsernameTaken) {
                        // It made it under another password, or somebody
                        // else has the name: the app can't tell which.
                        throw StartedBefore()
                    }
                }
            } else try {
                tenant.signUp(name, password, keep(place, name), key)
            } catch (e: ClientException.UsernameTaken) {
                // Someone else's: a next try with it is not this one resumed.
                prefs.edit().remove("signingUp").commit()
                throw e
            }
        }
        prefs.edit().remove("signingUp").putString("username", name).commit()
        startNote = null
        signedIn(name, c)
    }

    /** A sign-up that stopped part way is taken up again with another password. */
    class StartedBefore : Exception()

    private fun keySlot(name: String) = "accountKey.$name"

    /**
     * A new key under a name of its own, for a sign-up, a move or a
     * recovery. The chip never makes a second key under one name, so a try
     * that did not finish, or a key that a changed lock ended, would
     * otherwise stop every later try. The name is kept only once the key is
     * the account's.
     */
    private fun newKey(name: String): Pair<AccountSigner, String> {
        val own = "$name-${UUID.randomUUID()}"
        return (DevKey.create(context, own) ?: KeystoreAccountSigner.create(context, own, prompt())) to own
    }

    /**
     * "I have a new phone", the old phone at hand: the name and the 13
     * words bind this phone; the old phone scans the code it shows. Null
     * if an earlier move turns out to be done: signed in.
     */
    suspend fun moveHere(typed: String, words: List<String>) = making { moveHereNow(typed, words) }

    private suspend fun moveHereNow(typed: String, words: List<String>): Pair<PhoneMove, String>? {
        val tenant = tenant ?: throw ClientException.Network("not connected")
        if (movedAlready()) return null
        val name = nameOf(typed)
        return io {
            val (key, own) = newKey(name)
            val move = tenant.moveToThisPhone(name, words, keep(place, name), key)
            prefs.edit().putString("moving", name).putString("movingKey", own).commit()
            move to own
        }
    }

    /** The move is done: this phone holds the account now. */
    fun movedHere(name: String, keyName: String, c: Client) {
        prefs.edit().putString(keySlot(name), keyName).putString("username", name).commit()
        signedIn(name, c)
    }

    /**
     * "I lost my phone": the name and the 13 words move the account here
     * at once. Friends are told, and check again. An earlier move that
     * turns out to be done is taken instead: it has the friends.
     */
    suspend fun recover(typed: String, words: List<String>) = making { recoverNow(typed, words) }

    private suspend fun recoverNow(typed: String, words: List<String>) {
        val tenant = tenant ?: throw ClientException.Network("not connected")
        if (movedAlready()) return
        val name = nameOf(typed)
        val (c, own) = io {
            val (key, own) = newKey(name)
            // What is kept becomes the recovery's, which an earlier move's
            // key does not fit; words that don't read replace nothing.
            val (moving, movingKey) = prefs.getString("moving", null) to prefs.getString("movingKey", null)
            forgetMove()
            try {
                tenant.recoverOnThisPhone(name, words, keep(place, name), key) to own
            } catch (e: ClientException.InvalidArgument) {
                prefs.edit().putString("moving", moving).putString("movingKey", movingKey).commit()
                throw e
            }
        }
        prefs.edit().putString(keySlot(name), own).putString("username", name).commit()
        signedIn(name, c)
    }

    /** Replaced in tests, which have no SDK library. */
    internal var keep: (AccountPlace, String) -> KeepState = { place, name -> KeepState(
        fileStateSink(place.state(name).path),
        KeystoreSecureStore(context, "${place.secrets}.$name"),
    ) }

    private fun prompt() = SystemAccountKeyPrompt(
        activity ?: throw ClientException.State("no screen for the prompt"),
        "Confirm it is you",
        "Cancel",
    )

    /** This account's key, for a call made from a screen. */
    fun accountKeyNow(): AccountSigner = accountKey(username)

    /** Accounts made before each key had its own name use the account's. */
    private fun accountKey(name: String): AccountSigner {
        return loadKey(prefs.getString(keySlot(name), null) ?: name)
    }

    /** Replaced in tests, which have no key store. */
    internal var loadKey: (String) -> AccountSigner = { own ->
        DevKey.load(context, own) ?: KeystoreAccountSigner.load(own, prompt())
    }

    private fun signedIn(name: String, c: Client) {
        forgetMove()
        username = name
        store = ChatStore(place.files, name)
        chats.clear()
        chats.putAll(store!!.load())
        copiesMissing = prefs.getBoolean("copiesMissing", false)
        prefs.edit().putString("organisation", c.address().user.substringBefore('/')).commit()
        phase = Phase.SIGNED_IN
        onChange()
        attach(c)
    }

    private fun attach(c: Client) {
        client = c
        noticed.clear()
        listening = scope.launch { listen(c) }
        connected()
        // The screen went dark before the account was open.
        if (inBackground) wentToBackground()
        else tellOpened()
    }

    private fun connected() {
        polling = scope.launch { poll() }
        startPush()
    }

    // In the background

    /**
     * The app went to the background: disconnect, so the server counts this
     * phone as gone and wakes it by push for the next message. The client
     * itself stays, because a step the person has not finished (a friend's
     * check, the secret words, a computer or a new phone) belongs to it: the
     * screen may only have gone dark.
     */
    fun wentToBackground() {
        inBackground = true
        telling?.cancel()
        // A deletion the person asked for just now gets its answer first. Not
        // for ever: it may wait for another call, which only a pause ends.
        inTurn {
            val inTime = withTimeoutOrNull(answerWait) { asking?.join(); true } ?: false
            // By then the person may be back, and watch it: a pause would cut it.
            if (inTime || inBackground) pause()
        }
    }

    /** Back on screen: connect again. */
    fun cameToForeground() {
        inBackground = false
        openUser?.let { dropAlert(it) }
        if (phase == Phase.FAILED) start()
        inTurn { resume() }
        tellOpened()
    }

    private fun inTurn(step: suspend () -> Unit): Job {
        val previous = lifecycle
        return scope.launch { previous?.join(); step() }.also { lifecycle = it }
    }

    /**
     * Google's push said something waits: connect, take it, and stop again
     * if the app is still in the background. Google allows about 20 seconds,
     * and the pause at the end may take 5 of them. A sign-in still under way
     * then has no client to pause: it disconnects by itself when it ends
     * ([attach]).
     */
    suspend fun wake() {
        withTimeoutOrNull(14_000) {
            withContext(Dispatchers.Main) {
                start().join()
                if (phase == Phase.SIGNED_IN) inTurn { resume() }.join()
            }
            launch(Dispatchers.Main) { warnIfAsked() }
            // Long enough for what waits to arrive and be acknowledged.
            delay(8_000)
        }
        // Also when the time ran out: while the phone counts as connected,
        // the server sends no push for the next message.
        withContext(Dispatchers.Main) {
            inTurn { if (inBackground) pause() }.join()
        }
    }

    private suspend fun pause() {
        val c = client ?: return
        polling?.cancel()
        io { c.pause() }
    }

    private suspend fun resume() {
        val c = client ?: return
        if (polling?.isActive == true) return
        io { c.resume() }
        // Unless the account left this phone meanwhile.
        if (client === c) connected()
    }

    // Push

    /**
     * The notification prompt comes once, when a chat first opens, not at
     * sign-in: by then it is clear what an alert is for. Turning alerts on
     * in Settings asks again.
     */
    fun firstChatAsk(): Boolean {
        if (!pushOn || appPrefs.getBoolean("askedNotify", false)) return false
        appPrefs.edit().putBoolean("askedNotify", true).apply()
        return true
    }

    private fun startPush() {
        if (!pushOn) {
            // The server may not have heard it when they were turned off.
            scope.launch { tellPush() }
            return
        }
        if (pushAvailable) {
            appPrefs.edit().remove("forgetPush").commit()
            scope.launch {
                // Or the new token would be deleted with the old one.
                forgetting?.join()
                if (pushWanted) askForToken()
            }
        } else if (DevKey.onEmulator && pushToken == null) {
            // An emulator, and no Firebase project in this build: a made-up
            // token of the right form, so the dev server records a wake for it.
            pushToken = "debug-" + UUID.randomUUID().toString().replace("-", "")
        }
        scope.launch { tellPush() }
    }

    /** Replaced in tests, which have no Firebase; so is [forgetAtGoogle]. */
    internal var askForToken: () -> Unit = { TacentaApp.askForToken(this) }
    internal var forgetAtGoogle: suspend () -> Unit = { TacentaApp.forgetToken() }

    /** Whether an account on this phone is to be woken. */
    private val pushWanted get() = pushOn && (place.username != null || hasOther)

    /**
     * Alerts are off, or the last account left: Google deletes this app's
     * token and the ID it knows the app by. That needs the network, so a note
     * stays until it is done, for the next start.
     */
    private fun forgetPush() {
        if (!pushAvailable) return
        pushToken = null
        appPrefs.edit().putBoolean("forgetPush", true).commit()
        val previous = forgetting
        forgetting = scope.launch {
            previous?.join()
            if (pushWanted) return@launch
            try {
                io { forgetAtGoogle() }
            } catch (e: Exception) {
                return@launch log("not forgotten at Google", e)
            }
            // Unless it was asked for again meanwhile.
            if (forgetting === coroutineContext[Job]) appPrefs.edit().remove("forgetPush").commit()
        }
    }

    /** From Google, on any thread: this app's token. */
    fun gotPushToken(token: String) {
        scope.launch {
            // Asked for before alerts went off, or the account.
            if (!pushWanted) return@launch forgetPush()
            pushToken = token
            if (!inBackground) return@launch tellPush()
            // The app was left before Google answered. The server may still
            // have "off", and then nothing would wake the app: connect for
            // this, and stop again.
            inTurn {
                val c = client ?: return@inTurn
                // A wake is under way: its own pause ends a call that gets no
                // answer, so that pause must not wait for the call.
                if (polling?.isActive == true) {
                    scope.launch { tellPush() }
                    return@inTurn
                }
                io { c.resume() }
                val told = withTimeoutOrNull(5_000) { tellPush() }
                // With no answer also if the person is back: only this ends
                // the call, and [cameToForeground] waits to connect again.
                if (inBackground || told == null) pause()
            }
        }
    }

    /**
     * After the call before it, or an older "off" could reach the server
     * after a newer token. Each says what the person chose last.
     */
    private suspend fun tellPush() {
        val previous = tellingPush
        scope.launch { previous?.join(); sendPush() }.also { tellingPush = it }.join()
    }

    private suspend fun sendPush() {
        val c = client ?: return
        if (!pushOn) {
            // If the server can't be told now, the next connect tries again.
            runCatching { io { c.setPush(null) } }
            return
        }
        val token = pushToken ?: run {
            if (!pushAvailable) {
                pushProblem = "New-message alerts don't work in this build yet."
                onChange()
            }
            return
        }
        val problem = try {
            io { c.setPush(PushToken(PushPlatform.GOOGLE, token)) }
            null
        } catch (e: Exception) {
            log("push", e)
            // It passes: the token goes again when the app is next back on
            // screen.
            if (e is ClientException && passes(e)) return
            "New-message alerts don't work with this server yet."
        }
        // Not if the account left this phone meanwhile, or alerts went off.
        if (client !== c || !pushOn) return
        pushProblem = problem
        onChange()
    }

    suspend fun setPush(on: Boolean) {
        pushOn = on
        appPrefs.edit().putBoolean("push", on).apply()
        if (on) {
            startPush()
        } else {
            forgetPush()
            pushProblem = null
            onChange()
            tellPush()
        }
    }

    /**
     * A message came while the app was in the background: say who from,
     * never what it says (the lock screen shows it). A wake may still come
     * just after alerts were turned off.
     */
    private fun alertNewMessage(from: String) {
        if (!pushOn || chats[from]?.muted == true) return
        alert(from.hashCode(), "messages", "New messages", "${displayName(from)} sent you a message.")
    }

    /** Whether the phone lets the app show it. */
    private fun alert(id: Int, channel: String, channelName: String, text: String): Boolean {
        if (!mayNotify()) return false
        notify(id, channel, channelName, text)
        return true
    }

    /**
     * Replaced in tests, which have no notifications; so is [notify]. Before
     * Android 13 there is no permission to ask for, only the phone's settings;
     * this answers for both.
     */
    internal var mayNotify: () -> Boolean = {
        context.getSystemService(NotificationManager::class.java)?.areNotificationsEnabled() == true
    }
    internal var notify: (Int, String, String, String) -> Unit = { id, channel, channelName, text ->
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(channel, channelName, NotificationManager.IMPORTANCE_HIGH))
        val open = PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val note = android.app.Notification.Builder(context, channel)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentText(text)
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        manager.notify(id, note)
    }

    private fun fail(text: String) {
        failure = text
        isStarting = false
        phase = Phase.FAILED
        onChange()
    }

    // Messages

    /** For as long as the account is on this phone; quiet in the background. */
    private suspend fun listen(c: Client) {
        while (true) {
            try {
                c.messages().asFlow().collect { item ->
                    withContext(Dispatchers.Main) {
                        // From oneself: not a chat with oneself. `send` refuses
                        // it, but an older version on the computer may not.
                        val me = c.address().user
                        when (item) {
                            is Incoming.Message ->
                                if (item.from == me) setCopiesMissing(true)
                                else arrived(Kind.THEIRS, item.id, item.content, item.from)
                            // The person wrote it on their computer.
                            is Incoming.Sent -> arrived(Kind.MINE, item.id, item.content, item.to)
                            is Incoming.Delivered -> markDelivered(item.to, item.id)
                            is Incoming.Unreadable ->
                                if (item.from == me) setCopiesMissing(true)
                                else add(item.from, notice("A message from ${displayName(item.from)} couldn't be read on this phone."))
                            is Incoming.SessionsReset -> {}
                        }
                    }
                }
                return
            } catch (e: CancellationException) {
                throw e
            } catch (e: ClientException.AccountDeleted) {
                scope.launch { accountGone(c) }
                return
            } catch (e: Exception) {
                // No network, say: the phone may have only just woken.
                log("messages", e)
                delay(5_000)
            }
        }
    }

    /** A message for the chat with [user]: a friend's, or one of ours from the computer. */
    private suspend fun arrived(kind: Kind, id: String, content: Content, user: String) {
        val line = ChatLine(id, kind, text(content), now())
        val kept = add(user, line)
        if (line.isNews && inBackground) alertNewMessage(user)
        if (!kept) waitForRoom(user, line)
    }

    fun setCopiesMissing(missing: Boolean) {
        copiesMissing = missing
        prefs.edit().putBoolean("copiesMissing", missing).apply()
        onChange()
    }

    /**
     * The phone is full: a message that came is only in memory. Asking the SDK
     * for the next item says that this one is stored, and the server drops
     * its copy, so that waits until the message is in the file. If the app
     * is closed first, the SDK hands the message over again at the next start.
     * If the person clears the chat meanwhile, nobody wants it any more.
     */
    private suspend fun waitForRoom(user: String, line: ChatLine) {
        waitsForRoom = true
        waitsFrom = user
        cleared = CompletableDeferred()
        do {
            chats[user]?.lines?.firstOrNull { it.id == line.id }?.why = PHONE_FULL
            onChange()
            withTimeoutOrNull(5_000) { cleared.await() }
        } while (waitsFrom != null && !add(user, line))
        waitsFrom = null
        waitsForRoom = false
        onChange()
    }

    /** Friends, alerts and the backup state, now and every 20 seconds. */
    private suspend fun poll() {
        while (scope.isActive) {
            refresh()
            delay(20_000)
        }
    }

    /** How many times the friends were asked for, and which of those is shown. */
    private var friendsAsked = 0
    private var friendsShown = 0

    /** Asks nothing of the network. An answer older than the one shown is dropped. */
    private suspend fun refreshFriends(c: Client) {
        val asked = ++friendsAsked
        runCatching { io { c.contacts().list() } }.onSuccess { list ->
            if (client !== c || asked < friendsShown) return
            friendsShown = asked
            friends = list.sortedBy { displayName(it.user).lowercase() }
            onChange()
        }
    }

    suspend fun refresh() {
        val c = client ?: return
        // The account may leave this phone during any of these calls: what
        // they answer then is not for the next one.
        // Shown now, and not after the calls below: Chats asks a person with
        // no friends to add one.
        refreshFriends(c)
        if (client !== c) return
        runCatching { io { c.devices().profile() } }.onSuccess {
            if (client !== c) return
            backup = it.backup
            computer = it.computer
            renewalDue = it.renewalDue
            if (it.moved) {
                leave("Your account is on your new phone now.")
                return
            }
        }.onFailure {
            if (it is ClientException.AccountDeleted) scope.launch { accountGone(c) }
        }
        takeAlerts(c)
        onChange()
    }

    /** Into the chats: a friend has a new phone, say. */
    private suspend fun takeAlerts(c: Client) {
        runCatching { io { c.alerts() } }.onSuccess { alerts ->
            for (alert in alerts) {
                if (client !== c) return
                if (noticed.add(alert.id)) add(alert.user, notice(alertText(alert)))
                runCatching { io { c.acknowledgeAlert(alert.id) } }
            }
        }
    }

    /** The message is in the chat, and kept, when this returns; then it is sent. */
    fun send(text: String, to: String) {
        if (text.isEmpty()) return
        val chat = chats.getOrPut(to) { Chat(to) }
        send(chat.typed(text, now()), chat)
    }

    /** The person chose to send [line] again. */
    fun sendAgain(line: ChatLine, to: String) {
        if (line.canSendAgain) send(line, chats[to] ?: return)
    }

    /** One message at a time, so friends get them in the order typed. */
    private val sends = Mutex()

    private fun send(line: ChatLine, chat: Chat) {
        val to = chat.user
        // Undispatched: the message is kept before anything waits.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            chat.send(line, { store?.save(chats) }, { whyNotSent(it, to) }) {
                onChange()
                sends.withLock {
                    lifecycle?.join()
                    // Not if the account left this phone meanwhile.
                    val c = client.takeIf { chats[to] === chat } ?: throw ClientException.Network("not connected")
                    io { c.send(to, Content.Text(line.text)) }
                }
            }
            onChange()
        }
    }

    private fun whyNotSent(e: Exception, to: String) =
        if (e is ClientException.NotChecked) "Check ${displayName(to)} first: scan each other's codes."
        else if (isBlocked(to)) policy.say("block", "chat", displayName(to))
        else if (e is ClientException.NotFound) policy.say("delete", "friendGone", displayName(to))
        else say(e)

    fun openChat(user: String) {
        // Writing every message of long chats takes time: only for a change.
        if (chats[user]?.unread != 0) {
            chats.getOrPut(user) { Chat(user) }.unread = 0
            save()
        }
        dropAlert(user)
    }

    /** "sam sent you a message" goes once the chat is seen, or has nothing in it. */
    private fun dropAlert(user: String) {
        context.getSystemService(NotificationManager::class.java)?.cancel(user.hashCode())
    }

    // Details. Each is true once it is kept; on a full phone nothing changes.

    fun setMuted(user: String, on: Boolean) = keepOrUndo(user, { it.muted }, { chat, to -> chat.muted = to }, on)

    fun isBlocked(user: String) = friends.any { it.user == user && it.blocked }

    /** Kept by the SDK, which then drops what they send, on this phone and on its computer. */
    suspend fun setBlocked(user: String, on: Boolean) {
        change { if (on) it.block(user) else it.unblock(user) }.getOrThrow()
        dropAlert(user)
    }

    /**
     * The SDK forgets them, and their chat goes. On a full phone the SDK has
     * forgotten them all the same and saves it later; the chat may stay, to
     * be cleared by hand.
     */
    suspend fun deleteFriend(user: String) {
        val done = change { it.remove(user) }
        if (friends.any { it.user == user }) done.getOrThrow()
        if (!clearChat(user)) return
        chats.remove(user)
        store?.keepPhotos(chats.values.mapNotNull { it.background }.toSet())
        save()
        onChange()
    }

    /** Changes the friends, and shows how they stand, also after a failure, which it gives back. */
    private suspend fun change(work: suspend (ContactChecks) -> Unit): Result<Unit> {
        val c = client ?: throw ClientException.State("not signed in")
        val done = runCatching { io { work(c.contacts()) } }
        refreshFriends(c)
        return done
    }

    fun setPinned(user: String, on: Boolean) = keepOrUndo(user, { it.pinned }, { chat, to -> chat.pinned = to }, on)

    /** A wallpaper's key, a photo the store has, or nothing. */
    fun setBackground(user: String, to: String?): Boolean =
        keepOrUndo(user, { it.background }, { chat, name -> chat.background = name; chat.choices++ }, to)
            .also { store?.keepPhotos(chats.values.mapNotNull { it.background }.toSet()) }

    /**
     * The person's own picture, which [jpeg] makes away from the screen. It
     * stays on this phone. The last choice counts: a picture that took so
     * long that they chose something else goes, and the answer is null.
     */
    suspend fun setPhoto(user: String, jpeg: () -> ByteArray): Boolean? {
        val kept = store ?: return false
        val chat = chats.getOrPut(user) { Chat(user) }
        val choice = ++chat.choices
        val bytes = try {
            io { jpeg() }
        } catch (e: Exception) {
            if (chat.choices != choice) return null
            throw e
        }
        val written = try {
            io { kept.writePhoto(bytes) }
        } catch (e: IOException) {
            return if (store !== kept || chat.choices != choice) null else false
        }
        // The account may have left meanwhile, and its pictures with it.
        if (store !== kept || chat.choices != choice) return null.also { written.delete() }
        val name = kept.takePhoto(written) ?: return false.also { written.delete() }
        return setBackground(user, name)
    }

    fun photo(name: String) = store?.photo(name)

    private fun <T> keepOrUndo(user: String, now: (Chat) -> T, set: (Chat, T) -> Unit, on: T): Boolean {
        val chat = chats.getOrPut(user) { Chat(user) }
        val before = now(chat)
        set(chat, on)
        return save().also { kept -> if (!kept) set(chat, before); onChange() }
    }

    /** Every message in the chat goes from this phone; the friend keeps theirs. */
    fun clearChat(user: String): Boolean {
        val chat = chats[user] ?: return true
        val (lines, unread) = chat.lines.toList() to chat.unread
        chat.lines.clear()
        chat.unread = 0
        val kept = save()
        if (kept) {
            if (waitsFrom == user) {
                waitsFrom = null
                cleared.complete(Unit)
            }
            dropAlert(user)
        } else {
            chat.lines.addAll(lines)
            chat.unread = unread
        }
        onChange()
        return kept
    }

    /** Whether the chats could be kept; a line that is there already is only kept again. */
    private fun add(user: String, line: ChatLine): Boolean {
        val chat = chats.getOrPut(user) { Chat(user) }
        val there = chat.lines.firstOrNull { it.id == line.id }
        if (there != null) {
            there.why = null
        } else {
            chat.lines.add(line)
            if (line.isNews && openUser != user) chat.unread += 1
        }
        return save().also { onChange() }
    }

    private fun markDelivered(user: String, id: String) {
        val chat = chats[user] ?: return
        chat.delivered(id)
        save()
        onChange()
    }

    private fun notice(text: String) = ChatLine(UUID.randomUUID().toString(), Kind.NOTICE, text, now())

    /** Whether the chats could be kept; on a full phone they stay in memory. */
    private fun save(): Boolean = try {
        store?.save(chats)
        true
    } catch (e: IOException) {
        log("chats not kept", e)
        false
    }

    /** The account left this phone: the SDK has wiped its state; drop the chats too. */
    private fun leave(note: String?) {
        listening?.cancel()
        polling?.cancel()
        client?.let { c -> scope.launch { io { c.shutdown() } } }
        store?.delete()
        forget()
        owed.remove(place.second)
        told.remove(place.second)
        heard.remove(place.second)
        if (!hasOther) forgetPush()
        // The next account here may be another person's: it agrees anew.
        prefs.edit().remove("username").remove("copiesMissing").remove("organisation").remove("agreed").remove("deleting").commit()
        startNote = note
        phase = if (hasCode) Phase.SIGNED_OUT else Phase.NEEDS_CODE
        onChange()
    }

    /** Everything in memory about one account: the next one must see none of it. */
    private fun forget() {
        store = null
        client = null
        chats.clear()
        friends = listOf()
        backup = BackupState.BACKED_UP
        computer = null
        renewalDue = false
        pushProblem = null
        waitsForRoom = false
        copiesMissing = false
        waitsFrom = null
        openUser = null
        // They name the friends who wrote.
        context.getSystemService(NotificationManager::class.java)?.cancelAll()
    }

    // Deleting the account (decision 0177)

    /** What it does, for the screen that asks. */
    val deleteLines get() = policy.deleteLines(username, computer != null, hasOther, otherOrganisation)

    /**
     * How it ended, for the person: once, over whatever is on screen. Kept
     * until then, since a push wake can find out, with nobody there.
     */
    var said: String?
        get() = appPrefs.getString("said", null)
        private set(text) { appPrefs.edit().putString("said", text).commit() }

    /** It is on screen now. */
    fun wasSaid() { said = null }

    /** The account is being deleted, or found to be: one of these at a time. */
    private var ending = false
    /** The server is asked to delete the account, until it answers. */
    private var asking: Job? = null
    /** How long an app that was left waits for that: long enough to connect (10 s) and to be answered (15 s). */
    internal var answerWait = 30_000L

    /**
     * Deletes the account in use, proved [with] the password or the words, or
     * with the account's key if null. Throws if nothing was deleted, and then
     * all is as it was. Otherwise the app goes on by itself: to the other
     * account or the first screen, or, without an answer, to a sign-in that
     * says how it ended.
     */
    suspend fun deleteAccount(with: DeleteWith?) {
        val c = client ?: throw ClientException.State("not signed in")
        if (ending) return
        ending = true
        try {
            // Without it, a deletion cut short would leave the chats here.
            if (!place.setDeleting(true)) throw IOException("the note was not kept")
            try {
                scope.async(Dispatchers.IO) {
                    c.devices().deleteAccount(with ?: DeleteWith.AccountKey(accountKey(username)))
                }.also { asking = it }.await()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("delete", e)
                // The account moved to a new phone meanwhile.
                if (client !== c) return
                if (e is ClientException && isRefusal(e)) {
                    place.setDeleting(false)
                    throw e
                }
                close { c ->
                    // Another call may hold the alerts up: only a pause ends it.
                    io { c.pause() }
                    takeAlerts(c)
                }
                return reopen()
            }
            close()
            clearDeleted()
            reopen()
        } finally {
            ending = false
        }
    }

    /** The server says that the account in use was deleted. If this phone had asked, the SDK has wiped its state. */
    private suspend fun accountGone(c: Client) {
        if (client !== c || ending || switching) return
        ending = true
        try {
            close()
            if (isWiped(place)) {
                clearDeleted()
                reopen()
            } else {
                // Only the server's word: nothing is cleared until the person says so ([clearGone]).
                phase = Phase.GONE
                onChange()
                // Closing stopped it, maybe before the other account was told.
                tellOpened()
            }
        } finally {
            ending = false
        }
    }

    /** The person's tap, on the screen that says the account is gone. */
    suspend fun clearGone() {
        if (phase != Phase.GONE) return
        clear(place)
        reopen()
    }

    /** Deletions that were done, but not yet cleared from this phone. */
    private suspend fun finishDeleting() {
        for (cut in listOf(place, place.other)) if (cut.deleting && isWiped(cut)) clearDeleted(cut)
    }

    private fun clearDeleted(of: AccountPlace = place) {
        said = policy.say("delete", "done")
        clear(of)
    }

    /**
     * Whether the SDK has let go of the account in [of], which it does only
     * for one that this phone deleted or moved. If it can't be known, no.
     */
    private suspend fun isWiped(of: AccountPlace): Boolean = io {
        val name = of.username
        name == null || !of.state(name).exists() || runCatching { keep(of, name).isWiped() }.getOrDefault(false)
    }

    /** Everything the app kept of the account in [of]; the other one, if there is one, is then the one in use. */
    private fun clear(of: AccountPlace) {
        val inUse = of.second == place.second
        // From here on a start ends what is cut short.
        of.setDeleting(true)
        // First, so that nothing is written again.
        if (inUse) forget()
        of.clearFiles()
        owed.remove(of.second)
        told.remove(of.second)
        heard.remove(of.second)
        val other = of.other
        if (inUse && other.username != null) {
            other.use()
            place = other
        }
        // Before the settings: after them, nothing would say that it is still to do.
        if (other.username == null) forgetPush()
        of.clearSettings()
    }

    /** Opens the account in use, or the first screen, from the start. */
    private suspend fun reopen() {
        startNote = null
        starting = null
        phase = Phase.STARTING
        onChange()
        start().join()
    }

    private fun unsure(e: Exception): String {
        log("no answer", e)
        return policy.say("delete", "unsure")
    }

    /** Why the account was not deleted. */
    fun sayNotDeleted(e: Exception) = when (e) {
        is ClientException.RateLimited -> policy.say("delete", "tooMany")
        is ClientException.SignInRefused, is ClientException.InvalidArgument -> policy.say("delete", "refused")
        else -> say(e)
    }

    // Somebody else asked, on the web page

    /** Tells the server that a person opened the app: it stops such a request. */
    private var telling: Job? = null
    /** How long to wait before each next try. */
    internal var tellAgain = listOf(5_000L, 30_000L)
    /** The accounts, by their place, whose person has yet to hear that somebody asked. */
    private val owed = mutableListOf<Boolean>()
    /** Those who heard, before the server knows it. */
    private val told = mutableSetOf<Boolean>()
    /** Where the server heard it since it was last asked: an answer made before that owes nothing. */
    private val heard = mutableSetOf<Boolean>()

    /** Somebody asked to delete the account in this place; [other] names it if it is not the one in use. */
    data class Notice(val second: Boolean, val other: String?)

    val notice: Notice? get() = owed.firstOrNull()?.let { Notice(it, if (it == place.second) null else otherAccount) }

    /** For both accounts, each time the app is on screen; never when a push woke it. */
    private fun tellOpened() {
        telling?.cancel()
        if (inBackground) return
        telling = scope.launch {
            starting?.join()
            lifecycle?.join()
            if (client != null) launch { tellOpened(place.second) }
            if (place.other.username != null) launch { tellOpened(!place.second) }
        }
    }

    private suspend fun tellOpened(second: Boolean) {
        val c = client
        val asked = try {
            untilAnswered {
                heard.remove(second)
                ask(second, { it.appOpened() }, { tenant, name, keep -> tenant.appOpened(name, keep) })
            }
        } catch (e: ClientException.AccountDeleted) {
            // The other one says so when it is opened.
            if (c != null && second == place.second) scope.launch { accountGone(c) }
            return
        } ?: return
        if (second == place.second) context.getSystemService(NotificationManager::class.java)?.cancel(DELETION_ALERT)
        if (!asked) {
            // It has nothing left to hear: a later request is another one.
            told.remove(second)
            return
        }
        if (second in told) return tellShown(second)
        if (second in heard) return
        if (second !in owed) owed.add(second)
        onChange()
    }

    /** [notice] is on screen: the server need not send it again. */
    fun noticeShown(notice: Notice) {
        if (told.add(notice.second)) scope.launch { tellShown(notice.second) }
    }

    private suspend fun tellShown(second: Boolean) {
        val answer = runCatching {
            untilAnswered { ask(second, { it.deletionNoticeShown() }, { tenant, name, keep -> tenant.deletionNoticeShown(name, keep) }) }
        }.getOrNull()
        if (answer == null) return
        told.remove(second)
        heard.add(second)
    }

    /** The person closed it. Whether they [change] the password now, with that account open. */
    suspend fun noticeClosed(notice: Notice, change: Boolean): Boolean {
        owed.remove(notice.second)
        if (change && notice.second != place.second) switchAccount()
        onChange()
        return change && notice.second == place.second && phase == Phase.SIGNED_IN
    }

    /** For the account in use, its client; for the other one, what this phone keeps of it. */
    private suspend fun <T> ask(
        second: Boolean, open: suspend (Devices) -> T, kept: suspend (Tenant, String, KeepState) -> T,
    ): T {
        if (second == place.second) {
            val c = client ?: throw ClientException.State("not signed in")
            return io { open(c.devices()) }
        }
        val other = place.other
        val name = other.username ?: throw ClientException.SignInRefused("no account there")
        return io { kept(connect(codeIn(other) ?: "", BuildConfig.TACENTA_SERVER), name, keep(other, name)) }
    }

    /** Null if there is no answer after a few tries, as from an older server, or never can be. */
    private suspend fun <T> untilAnswered(ask: suspend () -> T): T? {
        for (wait in listOf(0L) + tellAgain) {
            delay(wait)
            try {
                return ask()
            } catch (e: CancellationException) {
                throw e
            } catch (e: ClientException.AccountDeleted) {
                throw e
            } catch (e: Exception) {
                log("opened", e)
                // Nothing usable is kept.
                if (e is ClientException.SignInRefused || e is ClientException.IdentityMismatch) return null
            }
        }
        return null
    }

    /**
     * Woken by push: if somebody asked to delete the account, the person
     * hears of it at most once a day, also with every chat muted. This does
     * not stop the request; opening the app does.
     */
    private suspend fun warnIfAsked() {
        val c = client ?: return
        val state = try {
            io { c.devices().deletionState() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return log("deletion state", e)
        }
        val today = now() / DAY
        if (state !is DeletionState.Waiting || !inBackground || client !== c || prefs.getLong("warned", 0) == today) return
        if (alert(DELETION_ALERT, "account", "Your account", policy.say("delete", "alert")))
            prefs.edit().putLong("warned", today).commit()
    }

    // Why the server refused

    /**
     * The server knows the person's code no more. It refuses a name, words
     * or a password then in the same way as wrong ones, so this asks.
     */
    private suspend fun codeIsDead(): Boolean {
        val tenant = tenant
        if (!inOrganisation || tenant == null) return false
        return try {
            io { tenant.checkCode() }
            false
        } catch (e: ClientException) {
            e is ClientException.UnknownTenant
        }
    }

    /** Why the name and the words didn't open the account. */
    suspend fun sayNotOpened(e: Exception): String {
        val check = "Check your name and your words, and try again."
        if (e is ClientException.AccountDeleted) return policy.say("delete", "gone")
        if (e !is ClientException.InvalidArgument && e !is ClientException.SignInRefused) return say(e)
        log("refused", e)
        return when {
            e is ClientException.InvalidArgument -> check
            !inOrganisation -> "$check If your organisation gave you a code, join it first."
            codeIsDead() -> CODE_REFUSED
            // A code that works can still be another organisation's.
            else -> "Check your name, your words and your organisation's code, and try again."
        }
    }

    /** Why the password wasn't changed, when the server refused it. */
    suspend fun sayPasswordRefused(e: Exception, forgot: Boolean) = when {
        codeIsDead() -> PASSWORD_NEEDS_CODE
        forgot -> say(e)
        else -> "That isn't your password now."
    }

    // Settings

    /** The computer, if there is one, is signed out with it. Whether there was one. */
    suspend fun changePassword(with: PasswordWith, new: String): Boolean {
        val c = client ?: throw ClientException.State("not signed in")
        val had = io { c.devices().changePassword(accountKey(username), with, new) }
        // Not waited for: the answer is in.
        scope.launch { refresh() }
        return had
    }

    suspend fun newWords(old: List<String>): NewWords {
        val c = client ?: throw ClientException.State("not signed in")
        return io { c.devices().newWords(old) }
    }

    suspend fun confirmNewWords(card: NewWords, typed: List<String>) =
        io { card.confirm(typed, accountKey(username)) }

    /** On the old phone, "Move to a new phone": the code the new phone shows. */
    suspend fun moveAway(code: String): PendingLink {
        val c = client ?: throw ClientException.State("not signed in")
        return io { c.devices().moveTo(code) }
    }

    // Computer

    /** The computer whose code the person scanned; then its numbers, typed. */
    suspend fun addComputer(code: String): PendingLink {
        val c = client ?: throw ClientException.State("not signed in")
        return io { c.devices().add(code) }
    }

    suspend fun confirmComputer(link: PendingLink, typed: String): LinkOutcome {
        val outcome = io { link.confirm(typed, accountKey(username)) }
        if (outcome == LinkOutcome.LINKED) refresh()
        return outcome
    }

    suspend fun keepComputerSignedIn() {
        val c = client ?: return
        io { c.devices().keepSignedIn(accountKey(username)) }
        refresh()
    }

    suspend fun removeComputer() {
        val c = client ?: return
        io { c.devices().remove(accountKey(username)) }
        refresh()
    }

    // Words

    suspend fun startBackup(): Backup {
        val c = client ?: throw ClientException.State("not signed in")
        return io { c.devices().backUp(accountKey(username)) }
    }

    suspend fun <T> io(block: suspend () -> T): T = withContext(Dispatchers.IO) { block() }

    companion object {
        const val TAG = "TacentaChat"
        /** The id of the alert that somebody asked to delete the account. */
        private const val DELETION_ALERT = 0
        private const val DAY = 86_400_000L

        /** The answer never came: it may be done. */
        const val PASSWORD_NOT_SURE = "We couldn't finish. Check your internet and try again."
        const val PASSWORD_MAY_BE_NEW = "$PASSWORD_NOT_SURE If your old password doesn't work any more, type the new one in both boxes."

        /** Typed words, split on spaces or commas. */
        fun words(text: String) = text.lowercase().split(Regex("[\\s,]+")).filter { it.isNotEmpty() }

        fun now() = System.currentTimeMillis()

        fun text(content: Content): String = when (content) {
            is Content.Text -> content.text
            is Content.Location -> "📍 " + (content.label ?: "A place")
            is Content.PaymentRequest ->
                "Asks for ${content.amount} ${content.currency}" + (content.memo?.let { ": $it" } ?: "")
            else -> "Something this app can't show yet."
        }

        fun alertText(alert: Alert): String {
            val name = displayName(alert.user)
            return when (alert.kind) {
                "computerAdded" -> "$name added a computer. Not $name? Tell $name."
                "newPhone" -> "$name has a new phone. Scan codes with $name next time you're together, or on a video call."
                else -> "We couldn't get $name's latest update."
            }
        }

        /**
         * The key to the account is gone for good; only the words make a new one,
         * and those are typed on a phone with no account. The chats still open,
         * so without the words nobody should delete the app.
         */
        const val LOCK_CHANGED =
            "The faces, fingers or screen lock on this phone changed, so your account needs your 13 secret words. " +
                "If you have them on paper, delete the app, install it again and tap \"I lost my phone\". " +
                "Your chats on this phone will be gone. If you don't have the words, keep the app."

        /** Adding a computer, moving to a new phone and a new words card all wait until the words are written down. */
        const val BACK_UP_FIRST = "First back up your account: go to Me, then Back up your account."

        /**
         * With "Your computer is added": a friend's phone learns of the
         * computer only with the first message it sends after that.
         */
        const val FIRST_ONLY_HERE = "After this, the first message from each friend may show only on your phone."

        /** The SDK's reason when something waits for the backup. */
        fun waitsForBackup(e: Throwable) =
            e is ClientException.InvalidArgument && e.reason.contains("back up your secret words first")

        /** A name as the server keeps it, whatever the person typed. */
        fun nameOf(typed: String) = typed.trim().lowercase()

        /** Long enough for the server: it says the rest. */
        fun canBeName(typed: String) = nameOf(typed).length >= 3

        const val NOT_OPENED = "This phone can't open your account. If you moved it to a new phone, use that one."
        const val START_AGAIN_ASK =
            "Your chats on this phone will be gone. To use your account here again, you need your 13 secret words. " +
                "If you don't have the words, keep the app."

        /** The same try may work later: nothing is known about the account. */
        fun passes(e: ClientException) = e is ClientException.Network || e is ClientException.Discovery ||
            e is ClientException.RateLimited || e is ClientException.ServerFailure ||
            e is ClientException.StoreUnavailable

        /** A deletion that was refused, or never sent. After any other error, the account may be deleted. */
        private fun isRefusal(e: ClientException) = e is ClientException.SignInRefused ||
            e is ClientException.RateLimited || e is ClientException.InvalidArgument || isKeyLost(e) ||
            e is ClientException.StoreUnavailable

        /** The face or finger can't prove it any more, or never could: the password or the words may. */
        fun isKeyLost(e: Exception) =
            e is ClientException.DeviceLockChanged || e is ClientException.DeviceNotSecureEnough

        /** For the developer's log. An error can name a friend, so an app in use says only its kind. */
        fun log(what: String, e: Any) {
            Log.w(TAG, "$what: ${if (BuildConfig.DEBUG) e else e.javaClass.simpleName}")
        }

        /** Plain words for the screen; the detail goes to the developer's log only. */
        fun say(e: Throwable): String {
            log("error", e)
            if (waitsForBackup(e)) return BACK_UP_FIRST
            return when (e) {
                is StartedBefore -> "That name is taken. If you started with it before, use the same password as then. If not, pick another name."
                is ClientException.UsernameTaken -> "That name is taken. Try another."
                is ClientException.InvalidUsername -> "Use 3 to 32 letters or numbers."
                is ClientException.WeakPassword -> "Pick a longer password."
                is ClientException.Network, is ClientException.Discovery -> "Check your internet and try again."
                is ClientException.StoreUnavailable -> "Try again when you're ready."
                is ClientException.DeviceNotSecureEnough -> when (e.reason) {
                    DeviceNotSecureEnoughReason.NO_SECURE_HARDWARE ->
                        "This phone can't keep your account safe. Use another phone."
                    else -> "Open your phone's Settings and turn on a screen lock and fingerprint or face unlock. Then try again."
                }
                is ClientException.DeviceLockChanged -> LOCK_CHANGED
                is ClientException.RateLimited -> "Too much at once. Wait a little, then try again."
                is ClientException.ServerFailure -> "Our server has a problem. Try again soon."
                is ClientException.SignInRefused ->
                    "That didn't work. Check what you typed. If your account is on a new phone, use that one."
                is ClientException.NotChecked -> "Scan each other's codes first."
                else -> "Something went wrong."
            }
        }
    }
}
