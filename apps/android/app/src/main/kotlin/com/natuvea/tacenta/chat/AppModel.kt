package com.natuvea.tacenta.chat

import android.Manifest
import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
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
import uniffi.tacenta_ffi.Content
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
    /** The organisation's API key, if the build carries one. */
    private val buildKey: String = BuildConfig.TACENTA_API_KEY,
    private val connect: suspend (String, String) -> Tenant = { key, server -> Tenant.connect(key, server) },
) {
    enum class Phase { STARTING, NEEDS_CODE, SIGNED_OUT, SIGNED_IN, FAILED }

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
    private val prefs = context.getSharedPreferences("app", Context.MODE_PRIVATE)
    private val codeFile by lazy { CodeFile(context.noBackupFilesDir) }

    init {
        pushOn = prefs.getBoolean("push", true)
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
        return scope.launch { startOnce() }.also { starting = it }
    }

    /** Opening the account, not yet ended either way. */
    var isStarting = false; private set

    private suspend fun startOnce() {
        refused = false
        val saved = prefs.getString("username", null)
        // The app was stopped as the person changed to another code.
        if (saved == null && prefs.getBoolean("changing", false)) forgetBegun()
        val code = if (asksForCode) codeFile.load() else buildKey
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
            fail("Can't reach the server. ${say(e)}")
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
            val c = io { tenant!!.signIn(saved, keep(saved)) }
            signedIn(saved, c)
        } catch (e: ClientException.SignInRefused) {
            log("refused", e)
            refused = true
            fail(NOT_OPENED)
        } catch (e: Exception) {
            fail("Couldn't open your account. ${say(e)}")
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
        store = ChatStore(context, saved)
        forgetBegun()
        leave(null)
    }

    // The organisation

    /** The build carries no API key, so the person gives their organisation's code. */
    val asksForCode get() = buildKey.isEmpty()

    /** The account's organisation, as its address names it. */
    val organisation get() = client?.address()?.user?.substringBefore('/') ?: ""

    /** Sign-ups, moves and recoveries under way: the code stays until they end. */
    private var making = 0
    val canChangeCode get() = asksForCode && phase == Phase.SIGNED_OUT && making == 0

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
    val hasCode get() = !asksForCode || codeFile.load() != null

    /** Back from the code screen, with the code as it was. */
    fun keepCode() {
        if (phase != Phase.NEEDS_CODE || !hasCode) return
        phase = Phase.SIGNED_OUT
        onChange()
    }

    /**
     * Join the organisation whose [code] the person gave. It is kept only
     * once the server knows it; if this throws, nothing changed.
     */
    suspend fun join(code: String) {
        // An earlier move that turns out to be done is this phone's account,
        // in the organisation it has.
        if (movedAlready()) return
        val next = io { connect(code, BuildConfig.TACENTA_SERVER).also { it.checkCode() } }
        if (phase != Phase.NEEDS_CODE) return
        val before = codeFile.load()
        if (code != before) {
            // What was begun with another code can't go on with this one,
            // and would stand in the way of the same name. With no code
            // before (a build that had a key), it may be this one's: it stays.
            if (before != null) prefs.edit().putBoolean("changing", true).commit()
            try {
                io { codeFile.save(code) }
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
            val c = io { tenant!!.signIn(name, keep(name)) }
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
        context.filesDir.listFiles()?.forEach { if (it.name.startsWith("state-")) it.delete() }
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
                    tenant.resumeSignUp(name, password, keep(name), key)
                } catch (e: ClientException.SignInRefused) {
                    // The earlier try never made the account (the server said
                    // no, or it went to another server): start again, same key.
                    try {
                        tenant.signUp(name, password, keep(name), key)
                    } catch (e: ClientException.UsernameTaken) {
                        // It made it under another password, or somebody
                        // else has the name: the app can't tell which.
                        throw StartedBefore()
                    }
                }
            } else try {
                tenant.signUp(name, password, keep(name), key)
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
            val move = tenant.moveToThisPhone(name, words, keep(name), key)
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
                tenant.recoverOnThisPhone(name, words, keep(name), key) to own
            } catch (e: ClientException.InvalidArgument) {
                prefs.edit().putString("moving", moving).putString("movingKey", movingKey).commit()
                throw e
            }
        }
        prefs.edit().putString(keySlot(name), own).putString("username", name).commit()
        signedIn(name, c)
    }

    /** Replaced in tests, which have no SDK library. */
    internal var keep: (String) -> KeepState = { name -> KeepState(
        fileStateSink(File(context.filesDir, "state-$name").path),
        KeystoreSecureStore(context, "chat.$name"),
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
        val own = prefs.getString(keySlot(name), null) ?: name
        return DevKey.load(context, own) ?: KeystoreAccountSigner.load(own, prompt())
    }

    private fun signedIn(name: String, c: Client) {
        forgetMove()
        username = name
        store = ChatStore(context, name)
        chats.clear()
        chats.putAll(store!!.load())
        copiesMissing = prefs.getBoolean("copiesMissing", false)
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
        inTurn { pause() }
    }

    /** Back on screen: connect again. */
    fun cameToForeground() {
        inBackground = false
        openUser?.let { dropAlert(it) }
        if (phase == Phase.FAILED) start()
        inTurn { resume() }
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
        if (!pushOn || prefs.getBoolean("askedNotify", false)) return false
        prefs.edit().putBoolean("askedNotify", true).apply()
        return true
    }

    private fun startPush() {
        if (!pushOn) return
        if (pushAvailable) {
            TacentaApp.askForToken(this)
        } else if (DevKey.onEmulator && pushToken == null) {
            // An emulator, and no Firebase project in this build: a made-up
            // token of the right form, so the dev server records a wake for it.
            pushToken = "debug-" + UUID.randomUUID().toString().replace("-", "")
        }
        scope.launch { sendPushToken() }
    }

    /** From Google, on any thread: this app's token. */
    fun gotPushToken(token: String) {
        scope.launch {
            pushToken = token
            sendPushToken()
        }
    }

    private suspend fun sendPushToken() {
        val c = client ?: return
        val token = pushToken ?: run {
            if (!pushAvailable) {
                pushProblem = "New-message alerts don't work in this build yet."
                onChange()
            }
            return
        }
        if (!pushOn) return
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
        // Not if the account left this phone meanwhile.
        if (client !== c) return
        pushProblem = problem
        onChange()
    }

    suspend fun setPush(on: Boolean) {
        pushOn = on
        prefs.edit().putBoolean("push", on).apply()
        if (on) {
            startPush()
        } else {
            val c = client
            if (c != null) runCatching { io { c.setPush(null) } }
            pushProblem = null
            onChange()
        }
    }

    /**
     * A message came while the app was in the background: say who from,
     * never what it says (the lock screen shows it).
     */
    private fun alertNewMessage(from: String) {
        if (chats[from]?.muted == true) return
        if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel("messages", "New messages", NotificationManager.IMPORTANCE_HIGH)
        )
        val open = PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val note = android.app.Notification.Builder(context, "messages")
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentText("${displayName(from)} sent you a message.")
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        manager.notify(from.hashCode(), note)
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

    suspend fun refresh() {
        val c = client ?: return
        // The account may leave this phone during any of these calls: what
        // they answer then is not for the next one.
        runCatching { io { c.contacts().list() } }.onSuccess { list ->
            if (client !== c) return
            friends = list.sortedBy { displayName(it.user).lowercase() }
            // Now, and not after the calls below: Chats asks a person with
            // no friends to add one.
            onChange()
        }
        runCatching { io { c.devices().profile() } }.onSuccess {
            if (client !== c) return
            backup = it.backup
            computer = it.computer
            renewalDue = it.renewalDue
            if (it.moved) {
                leave("Your account is on your new phone now.")
                return
            }
        }
        runCatching { io { c.alerts() } }.onSuccess { alerts ->
            for (alert in alerts) {
                if (client !== c) return
                if (noticed.add(alert.id)) add(alert.user, notice(alertText(alert)))
                runCatching { io { c.acknowledgeAlert(alert.id) } }
            }
        }
        onChange()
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
        if (e is ClientException.NotChecked) "Check ${displayName(to)} first: scan each other's codes." else say(e)

    fun openChat(user: String) {
        val chat = chats.getOrPut(user) { Chat(user) }
        chat.unread = 0
        save()
        dropAlert(user)
    }

    /** "sam sent you a message" goes once the chat is seen, or has nothing in it. */
    private fun dropAlert(user: String) {
        context.getSystemService(NotificationManager::class.java)?.cancel(user.hashCode())
    }

    // Details. Each is true once it is kept; on a full phone nothing changes.

    fun setMuted(user: String, on: Boolean) = keepOrUndo(user, { it.muted }, { chat, to -> chat.muted = to }, on)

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
        prefs.edit().remove("username").remove("copiesMissing").commit()
        startNote = note
        phase = if (hasCode) Phase.SIGNED_OUT else Phase.NEEDS_CODE
        onChange()
    }

    // Why the server refused

    /**
     * The server knows the person's code no more. It refuses a name, words
     * or a password then in the same way as wrong ones, so this asks.
     */
    private suspend fun codeIsDead(): Boolean {
        val tenant = tenant
        if (!asksForCode || tenant == null) return false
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
        if (e !is ClientException.InvalidArgument && e !is ClientException.SignInRefused) return say(e)
        log("refused", e)
        return when {
            !asksForCode || e is ClientException.InvalidArgument -> check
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
