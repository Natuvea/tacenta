// The Kotlin head's driver for the cross-language delivery harness
// (harness/PROTOCOL.md at the repository root): one JSON command per line on
// standard input, one JSON reply per line on standard output, in order.
// awaitingReceipt and the phone ops' account key are in Harness.kt: src/harness with TACENTA_HARNESS=1 (bindings
// generated with the harness feature), src/release otherwise.
//
//   ./gradlew -p conformance -q installDist
//   conformance/build/install/tacenta-conformance/bin/tacenta-conformance driver
package com.tacenta.conformance

import org.json.JSONObject
import uniffi.tacenta_ffi.Address
import uniffi.tacenta_ffi.Backup
import uniffi.tacenta_ffi.BackupState
import uniffi.tacenta_ffi.CallCheck
import uniffi.tacenta_ffi.CallOutcome
import uniffi.tacenta_ffi.CheckedBy
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.ComputerLink
import uniffi.tacenta_ffi.ComputerSignIn
import uniffi.tacenta_ffi.ComputerState
import uniffi.tacenta_ffi.Content
import uniffi.tacenta_ffi.DeleteWith
import uniffi.tacenta_ffi.DeletionState
import uniffi.tacenta_ffi.Incoming
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.LinkOutcome
import uniffi.tacenta_ffi.Messages
import uniffi.tacenta_ffi.Met
import uniffi.tacenta_ffi.NewWords
import uniffi.tacenta_ffi.PasswordWith
import uniffi.tacenta_ffi.PendingCheck
import uniffi.tacenta_ffi.PendingLink
import uniffi.tacenta_ffi.PhoneMove
import uniffi.tacenta_ffi.PushPlatform
import uniffi.tacenta_ffi.PushToken
import uniffi.tacenta_ffi.SecureStore
import uniffi.tacenta_ffi.Tenant
import uniffi.tacenta_ffi.fileStateSink
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull

internal class Refused(val kind: String, message: String) : Exception(message)

private fun bad(message: String) = Refused("invalidArgument", message)

/** A command the driver cannot read: told apart from the SDK's own invalidArgument. */
private fun malformed(message: String) = Refused("badCommand", message)

private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

private fun unhex(s: String): ByteArray {
    if (s.length % 2 != 0) throw malformed("data is hex")
    return ByteArray(s.length / 2) { i ->
        s.substring(2 * i, 2 * i + 2).toIntOrNull(16)?.toByte() ?: throw malformed("data is hex")
    }
}

private fun JSONObject.optionalString(name: String): String? = if (isNull(name)) null else getString(name)

/** The protocol's content (PROTOCOL.md), passed on unchecked: every rule is the SDK's to apply. */
private fun contentIn(cmd: JSONObject): Content {
    if (cmd.has("text")) return Content.Text(cmd.getString("text"))
    val c = cmd.optJSONObject("content") ?: throw malformed("send takes text or content")
    return try {
        when (c.getString("kind")) {
            "text" -> Content.Text(c.getString("text"))
            "location" -> Content.Location(
                c.getDouble("latitude"), c.getDouble("longitude"),
                if (c.isNull("accuracyMeters")) null else c.getLong("accuracyMeters").toUInt(),
                c.optionalString("label"),
            )
            "paymentRequest" -> Content.PaymentRequest(
                c.getLong("amount").toULong(), c.getString("currency"),
                c.optionalString("memo"), c.optionalString("reference"),
            )
            "custom" -> Content.Custom(c.getString("name"), unhex(c.getString("data")))
            "unsupported" -> Content.Unsupported
            else -> throw malformed("send takes text or content")
        }
    } catch (e: org.json.JSONException) {
        throw malformed(e.message ?: "content is malformed")
    }
}

private fun contentOut(content: Content): JSONObject = when (content) {
    is Content.Text -> JSONObject().put("kind", "text").put("text", content.text)
    is Content.Location -> JSONObject().put("kind", "location")
        .put("latitude", content.latitude).put("longitude", content.longitude)
        .put("accuracyMeters", content.accuracyMeters?.toLong() ?: JSONObject.NULL)
        .put("label", content.label ?: JSONObject.NULL)
    is Content.PaymentRequest -> JSONObject().put("kind", "paymentRequest")
        .put("amount", content.amount.toLong()).put("currency", content.currency)
        .put("memo", content.memo ?: JSONObject.NULL).put("reference", content.reference ?: JSONObject.NULL)
    is Content.Custom -> JSONObject().put("kind", "custom").put("name", content.name).put("data", content.data.hex())
    is Content.Unsupported -> JSONObject().put("kind", "unsupported")
}

private fun addr(a: Address) = "${a.user}/${a.device}"

/** The text of a text message, for a scenario to compare. */
private fun textOf(content: Content): Any = (content as? Content.Text)?.text ?: JSONObject.NULL

/** The protocol's test store: the key and the counter in one file, which
 *  outlives the driver as a keystore outlives an app. */
private class FileStore(path: String) : SecureStore {
    private val file = File(path)

    init {
        if (!file.exists()) write(ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }, 0uL)
    }

    private fun read(): Pair<ByteArray, ULong> {
        val bytes = file.readBytes()
        return bytes.copyOfRange(0, 32) to ByteBuffer.wrap(bytes, 32, 8).long.toULong()
    }

    private fun write(key: ByteArray, counter: ULong) {
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(key + ByteBuffer.allocate(8).putLong(counter.toLong()).array())
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    override fun wrapKey(): ByteArray = read().first

    override fun rollbackCounter(): ULong = read().second

    @Synchronized override fun bumpRollbackCounter(): ULong {
        val (key, counter) = read()
        write(key, counter + 1u)
        return counter + 1u
    }
}

private class Driver(private val scope: CoroutineScope) {
    var tenant: Tenant? = null
    val clients = HashMap<String, Client>()
    val streams = HashMap<String, Messages>()
    val pending = HashMap<String, Deferred<Result<Incoming?>>>()
    /** A phone's backup waiting for its words, and checks begun, per client id. */
    val backups = HashMap<String, Backup>()
    val checks = HashMap<Pair<String, String>, PendingCheck>()
    val calls = HashMap<Pair<String, String>, CallCheck>()
    /** A computer waiting for its phone, and a computer being added, per client id. */
    val computers = HashMap<String, ComputerLink>()
    val links = HashMap<String, PendingLink>()
    /** A new phone taking the account over, per client id. */
    val moves = HashMap<String, PhoneMove>()
    val cards = HashMap<String, NewWords>()

    fun connected() = tenant ?: throw bad("not connected")

    /** The optional keep of signIn and signUpPhone. */
    fun keepFrom(cmd: JSONObject) = cmd.optJSONObject("keep")?.let {
        KeepState(fileStateSink(it.getString("path")), FileStore(it.getString("store")))
    }

    fun adopt(id: String, c: Client): JSONObject {
        clients[id] = c
        streams[id] = c.messages()
        return JSONObject().put("address", addr(c.address()))
    }
    fun client(cmd: JSONObject) = clients[cmd.getString("id")] ?: throw bad("no client ${cmd.getString("id")}")

    suspend fun forget(id: String) {
        pending.remove(id)
        streams.remove(id)
        backups.remove(id)
        checks.keys.removeAll { it.first == id }
        calls.keys.removeAll { it.first == id }
        computers.remove(id)
        links.remove(id)
        moves.remove(id)
        cards.remove(id)
        clients.remove(id)?.shutdown()
    }

    suspend fun run(cmd: JSONObject): JSONObject = when (val op = cmd.getString("op")) {
        "connect" -> {
            tenant = Tenant.connect(cmd.getString("apiKey"), cmd.getString("server"))
            JSONObject()
        }
        "signUp" -> { signUpWithoutPhone(connected(), cmd.getString("user"), cmd.getString("password")); JSONObject() }
        "signIn" -> {
            val id = cmd.getString("id")
            forget(id)
            adopt(id, signInWithoutPhone(connected(), cmd.getString("user"), cmd.getString("password"), keepFrom(cmd)))
        }
        "signUpPhone" -> {
            val id = cmd.getString("id")
            forget(id)
            val key = accountKey(unhex(cmd.getString("scalar")))
            adopt(id, connected().signUp(cmd.getString("user"), cmd.getString("password"), keepFrom(cmd), key))
        }
        "resumePhone" -> {
            val id = cmd.getString("id")
            forget(id)
            val key = accountKey(unhex(cmd.getString("scalar")))
            adopt(id, connected().resumeSignUp(cmd.getString("user"), cmd.getString("password"), keepFrom(cmd), key))
        }
        "backupState" -> {
            val state = when (client(cmd).devices().profile().backup) {
                BackupState.DUE -> "due"
                BackupState.READY -> "ready"
                BackupState.BACKED_UP -> "backedUp"
            }
            JSONObject().put("state", state)
        }
        "changePassword" -> {
            changePassword(client(cmd), cmd.getString("current"), cmd.getString("new"))
            JSONObject()
        }
        "setPush" -> {
            val push = if (cmd.has("platform")) {
                val platform = when (cmd.getString("platform")) {
                    "apple" -> PushPlatform.APPLE
                    "google" -> PushPlatform.GOOGLE
                    else -> throw malformed("platform is apple or google")
                }
                PushToken(platform, cmd.getString("token"))
            } else {
                null
            }
            client(cmd).setPush(push)
            JSONObject()
        }
        "changePasswordByPhone" -> {
            client(cmd).devices().changePassword(
                accountKey(unhex(cmd.getString("scalar"))),
                PasswordWith.Current(cmd.getString("current")),
                cmd.getString("new"),
            )
            JSONObject()
        }
        "resetPassword" -> {
            val a = cmd.getJSONArray("words")
            client(cmd).devices().changePassword(
                accountKey(unhex(cmd.getString("scalar"))),
                PasswordWith.Words(List(a.length()) { a.getString(it) }),
                cmd.getString("new"),
            )
            JSONObject()
        }
        "deleteAccount" -> {
            val with = when {
                cmd.has("password") -> DeleteWith.Current(cmd.getString("password"))
                cmd.has("words") -> {
                    val a = cmd.getJSONArray("words")
                    DeleteWith.Words(List(a.length()) { a.getString(it) })
                }
                else -> DeleteWith.AccountKey(accountKey(unhex(cmd.getString("scalar"))))
            }
            client(cmd).devices().deleteAccount(with)
            JSONObject()
        }
        "appOpened" -> {
            val keep = keepFrom(cmd)
            val notice =
                if (keep == null) client(cmd).devices().appOpened()
                else connected().appOpened(cmd.getString("user"), keep)
            JSONObject().put("notice", notice)
        }
        "deletionNoticeShown" -> {
            val keep = keepFrom(cmd)
            if (keep == null) client(cmd).devices().deletionNoticeShown()
            else connected().deletionNoticeShown(cmd.getString("user"), keep)
            JSONObject()
        }
        "deletionState" -> when (val state = client(cmd).devices().deletionState()) {
            is DeletionState.None -> JSONObject().put("state", "none")
            is DeletionState.Waiting -> JSONObject().put("state", "waiting").put("due", state.due)
            is DeletionState.Stopped -> JSONObject().put("state", "stopped")
        }
        "isWiped" -> {
            val keep = keepFrom(cmd) ?: throw malformed("isWiped takes keep")
            JSONObject().put("wiped", keep.isWiped())
        }
        "backUp" -> {
            val backup = client(cmd).devices().backUp(accountKey(unhex(cmd.getString("scalar"))))
            backups[cmd.getString("id")] = backup
            JSONObject().put("words", org.json.JSONArray(backup.words()))
        }
        "confirmBackup" -> {
            val id = cmd.getString("id")
            val backup = backups[id] ?: throw malformed("no backup $id")
            val a = cmd.getJSONArray("words")
            backup.confirm(List(a.length()) { a.getString(it) })
            backups.remove(id)
            JSONObject()
        }
        "verifyCode" -> {
            val check = client(cmd).contacts().check(cmd.getString("user"))
            checks[cmd.getString("id") to cmd.getString("user")] = check
            JSONObject().put("code", check.code())
        }
        "checked" -> {
            val out = org.json.JSONArray()
            for (c in client(cmd).contacts().list()) {
                out.put(
                    JSONObject()
                        .put("user", c.user)
                        .put("by", c.by?.let { if (it == CheckedBy.CALL) "call" else "scan" } ?: JSONObject.NULL)
                        .put("met", c.met?.let { if (it == Met.VIDEO) "video" else "inPerson" } ?: JSONObject.NULL)
                        .put("on", c.on ?: JSONObject.NULL)
                        .put("held", c.held),
                )
            }
            JSONObject().put("checked", out)
        }
        "signInComputer" -> {
            val id = cmd.getString("id")
            forget(id)
            when (val r = connected().signInComputer(cmd.getString("user"), cmd.getString("password"), keepFrom(cmd))) {
                is ComputerSignIn.Ready -> adopt(id, r.client)
                is ComputerSignIn.Link -> {
                    computers[id] = r.link
                    JSONObject().put("code", r.link.code())
                }
            }
        }
        "moveToThisPhone" -> {
            val id = cmd.getString("id")
            forget(id)
            val key = accountKey(unhex(cmd.getString("scalar")))
            val a = cmd.getJSONArray("words")
            val m = connected().moveToThisPhone(cmd.getString("user"), List(a.length()) { a.getString(it) }, keepFrom(cmd), key)
            moves[id] = m
            JSONObject().put("code", m.code())
        }
        "moveToPhone" -> {
            links[cmd.getString("id")] = client(cmd).devices().moveTo(cmd.getString("code"))
            JSONObject()
        }
        "movedAway" -> JSONObject().put("moved", client(cmd).devices().profile().moved)
        "newWords" -> {
            val a = cmd.getJSONArray("words")
            val card = client(cmd).devices().newWords(List(a.length()) { a.getString(it) })
            cards[cmd.getString("id")] = card
            JSONObject().put("words", org.json.JSONArray(card.words()))
        }
        "confirmNewWords" -> {
            val id = cmd.getString("id")
            val card = cards[id] ?: throw malformed("no new card $id")
            val a = cmd.getJSONArray("words")
            card.confirm(List(a.length()) { a.getString(it) }, accountKey(unhex(cmd.getString("scalar"))))
            cards.remove(id)
            JSONObject()
        }
        "signInPhone" -> {
            val id = cmd.getString("id")
            forget(id)
            val keep = keepFrom(cmd) ?: throw malformed("signInPhone takes keep")
            adopt(id, connected().signIn(cmd.getString("user"), keep))
        }
        "recoverOnThisPhone" -> {
            val id = cmd.getString("id")
            forget(id)
            val key = accountKey(unhex(cmd.getString("scalar")))
            val a = cmd.getJSONArray("words")
            adopt(id, connected().recoverOnThisPhone(cmd.getString("user"), List(a.length()) { a.getString(it) }, keepFrom(cmd), key))
        }
        "newLinkCode", "linkNumbers", "finishLink" -> {
            val id = cmd.getString("id")
            val m = moves[id]
            if (m != null) {
                when (op) {
                    "newLinkCode" -> JSONObject().put("code", m.newCode())
                    "linkNumbers" -> JSONObject().put("numbers", m.numbers() ?: JSONObject.NULL)
                    else -> {
                        val c = m.finish()
                        if (c == null) {
                            JSONObject().put("address", JSONObject.NULL)
                        } else {
                            moves.remove(id)
                            adopt(id, c)
                        }
                    }
                }
            } else {
                val link = computers[id] ?: throw malformed("signInComputer first")
                when (op) {
                    "newLinkCode" -> JSONObject().put("code", link.newCode())
                    "linkNumbers" -> JSONObject().put("numbers", link.numbers() ?: JSONObject.NULL)
                    else -> {
                        val c = link.finish()
                        if (c == null) {
                            JSONObject().put("address", JSONObject.NULL)
                        } else {
                            computers.remove(id)
                            adopt(id, c)
                        }
                    }
                }
            }
        }
        "addComputer" -> {
            links[cmd.getString("id")] = client(cmd).devices().add(cmd.getString("code"))
            JSONObject()
        }
        "computerState" -> {
            val state = when (client(cmd).devices().profile().computerState) {
                ComputerState.SIGNED_IN -> "signedIn"
                ComputerState.ENDING_SOON -> "endingSoon"
                ComputerState.SIGNED_OUT -> "signedOut"
                ComputerState.REMOVED -> "removed"
                ComputerState.SIGNED_OUT_HERE -> "signedOutHere"
                null -> null
            }
            JSONObject().put("state", state ?: JSONObject.NULL)
        }
        "renewalDue" -> JSONObject().put("due", client(cmd).devices().profile().renewalDue)
        "keepSignedIn" -> {
            client(cmd).devices().keepSignedIn(accountKey(unhex(cmd.getString("scalar"))))
            JSONObject()
        }
        "removeComputer" -> {
            client(cmd).devices().remove(accountKey(unhex(cmd.getString("scalar"))))
            JSONObject()
        }
        "signOutComputer" -> {
            client(cmd).devices().signOut()
            JSONObject()
        }
        "advanceClock" -> {
            advanceClock(client(cmd), cmd.getLong("minutes").toULong())
            JSONObject()
        }
        "linkedComputer" -> {
            val found = client(cmd).devices().profile().computer
            JSONObject().put("address", found?.let { addr(it) } ?: JSONObject.NULL)
        }
        "linkReady" -> {
            val link = links[cmd.getString("id")] ?: throw malformed("addComputer first")
            JSONObject().put("ready", link.ready())
        }
        "confirmLink" -> {
            val link = links[cmd.getString("id")] ?: throw malformed("addComputer first")
            val key = accountKey(unhex(cmd.getString("scalar")))
            val outcome = when (link.confirm(cmd.getString("numbers"), key)) {
                LinkOutcome.LINKED -> "linked"
                LinkOutcome.TRY_AGAIN -> "tryAgain"
                LinkOutcome.STOPPED -> "stopped"
            }
            JSONObject().put("outcome", outcome)
        }
        "checkByCall" -> {
            calls[cmd.getString("id") to cmd.getString("user")] = client(cmd).contacts().checkByCall(cmd.getString("user"))
            JSONObject()
        }
        "callNumbers" -> {
            val call = calls[cmd.getString("id") to cmd.getString("user")] ?: throw malformed("checkByCall first")
            JSONObject().put("numbers", call.numbers() ?: JSONObject.NULL)
        }
        "confirmCall" -> {
            val call = calls[cmd.getString("id") to cmd.getString("user")] ?: throw malformed("checkByCall first")
            val outcome = when (call.confirm(cmd.getString("numbers"))) {
                CallOutcome.CHECKED -> "checked"
                CallOutcome.TRY_AGAIN -> "tryAgain"
                CallOutcome.NO_MATCH -> "noMatch"
            }
            JSONObject().put("outcome", outcome)
        }
        "alerts" -> {
            val out = org.json.JSONArray()
            for (a in client(cmd).alerts()) {
                out.put(JSONObject().put("id", a.id).put("kind", a.kind).put("user", a.user))
            }
            JSONObject().put("alerts", out)
        }
        "publishNextList" -> {
            publishNextList(client(cmd), accountKey(unhex(cmd.getString("scalar"))))
            JSONObject()
        }
        "acknowledgeAlert" -> {
            client(cmd).acknowledgeAlert(cmd.getString("alert"))
            JSONObject()
        }
        "check" -> {
            val key = cmd.getString("id") to cmd.getString("user")
            val check = checks[key] ?: throw malformed("verifyCode first")
            check.scan(cmd.getString("code"))
            check.confirm(
                when (cmd.getString("met")) {
                    "inPerson" -> Met.IN_PERSON
                    "video" -> Met.VIDEO
                    else -> throw malformed("met: inPerson or video")
                },
            )
            checks.remove(key)
            JSONObject()
        }
        "find" -> JSONObject().put("person", find(client(cmd), cmd.getString("user")) ?: JSONObject.NULL)
        // Passed on unchecked, so a refusal is the SDK's own.
        "send" -> JSONObject().put("sent", client(cmd).send(cmd.getString("to"), contentIn(cmd)))
        "next" -> {
            val id = cmd.getString("id")
            client(cmd)
            val stream = streams[id] ?: throw bad("no stream $id")
            // One call in flight per client, kept across timeouts so what it
            // takes is handed to the next call rather than lost. Its failure
            // is caught inside, so it is a reply, not the end of the driver
            // (a failed child would cancel runBlocking).
            val task = pending.getOrPut(id) { scope.async { runCatching { stream.next() } } }
            val done = withTimeoutOrNull(cmd.optLong("timeoutMs", 1000)) { task.await() }
            if (done == null) {
                JSONObject().put("item", JSONObject.NULL)
            } else {
                pending.remove(id)
                val item = when (val got = done.getOrThrow()) {
                    null -> JSONObject.NULL
                    is Incoming.Message -> JSONObject().put("kind", "message").put("from", got.from)
                        .put("id", got.id).put("content", contentOut(got.content))
                        .put("text", textOf(got.content))
                    is Incoming.Sent -> JSONObject().put("kind", "sent").put("to", got.to)
                        .put("id", got.id).put("content", contentOut(got.content))
                        .put("text", textOf(got.content))
                    is Incoming.Unreadable -> JSONObject().put("kind", "unreadable").put("from", got.from)
                    is Incoming.Delivered -> JSONObject().put("kind", "delivered").put("to", got.to)
                        .put("id", got.id)
                    is Incoming.SessionsReset -> JSONObject().put("kind", "sessionsReset")
                }
                JSONObject().put("item", item)
            }
        }
        "awaitingReceipt" -> JSONObject().put("count", awaitingReceipt(client(cmd)))
        "shutdown" -> { forget(cmd.getString("id")); JSONObject() }
        else -> throw bad("unknown op $op")
    }
}

fun driverMain() = runBlocking {
    val driver = Driver(this)
    val input = System.`in`.bufferedReader()
    while (true) {
        val line = input.readLine() ?: break
        val reply = try {
            driver.run(JSONObject(line)).put("ok", true)
        } catch (e: Refused) {
            JSONObject().put("ok", false).put("kind", e.kind).put("message", e.message)
        } catch (e: ClientException) {
            // The subclass name, lowerCamel: SignInRefused -> signInRefused.
            val kind = (e::class.simpleName ?: "internal").replaceFirstChar { it.lowercase() }
            JSONObject().put("ok", false).put("kind", kind).put("message", e.message ?: kind)
        } catch (e: org.json.JSONException) {
            JSONObject().put("ok", false).put("kind", "invalidArgument").put("message", e.message)
        }
        println(reply.toString())
        System.out.flush()
    }
    for (id in driver.clients.keys.toList()) driver.forget(id)
}
