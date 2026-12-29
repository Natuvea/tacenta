// The conversation every check of the Kotlin head runs: two users sign up and
// in, find each other, message both ways, send while a receive waits, resume
// from kept state, recover from an older copy of it, and stop. The same
// steps, line for line, as the TypeScript head's
// sdk/typescript/conformance/conversation.mjs and the Swift head's
// bindings/swift/conformance/Conversation.swift; tooling/check-conformance-lines.sh
// keeps the three saying the same thing. Kept apart from the JVM entry point
// so a device run can compile the same file.
package com.tacenta.conformance

import uniffi.tacenta_ffi.Address
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.Content
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.Incoming
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.SecureStore
import uniffi.tacenta_ffi.Tenant
import uniffi.tacenta_ffi.fileStateSink
import java.io.File
import java.nio.file.Files
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeoutOrNull

class Mismatch(message: String) : Exception(message)

private fun suffix() = UUID.randomUUID().toString().replace("-", "").take(8)

private fun show(address: Address) = "${address.user}/${address.device}"

private fun expect(ok: Boolean, message: () -> String) {
    if (!ok) throw Mismatch(message())
}

/** The kind a call fails with, as the other heads spell it, or "accepted"
 *  if it did not fail. */
private suspend fun kindOf(call: suspend () -> Unit): String {
    return try {
        call()
        "accepted"
    } catch (e: ClientException) {
        // The subclass name, lowerCamel: SignInRefused -> signInRefused.
        val name = e::class.simpleName ?: "unknown"
        name.replaceFirstChar { it.lowercase() }
    } catch (e: Throwable) {
        "an untyped error: $e"
    }
}

/** The ids of the messages taken so far, as an app that stores by id keeps
 *  them: the last message a client was handed before it stopped comes again
 *  to the next sign-in, with the same id, and is skipped as already stored. */
private val stored: MutableSet<String> = ConcurrentHashMap.newKeySet()

/** The ids of delivered notices the run was given (decision 0166). */
private val notices: MutableSet<String> = ConcurrentHashMap.newKeySet()

/** The next item to arrive at [client] that is not already stored, within
 *  thirty seconds. */
private suspend fun next(client: Client, what: String): Incoming {
    val messages = client.messages()
    while (true) {
        val item = withTimeoutOrNull(30_000) { messages.next() ?: throw Mismatch("$what: the client was shut down") }
            ?: throw Mismatch("$what: nothing within 30 s")
        if (item is Incoming.Message && !stored.add(item.id)) continue
        if (item is Incoming.Delivered) { notices.add(item.id); continue }
        return item
    }
}

/** One short ask at [client]. A delivered notice is recorded; anything
 *  else here is a fault. */
private suspend fun pollOnce(client: Client, what: String) {
    val item = withTimeoutOrNull(500) { client.messages().next() } ?: return
    if (item !is Incoming.Delivered) throw Mismatch("$what: $item while waiting for a receipt")
    notices.add(item.id)
}

/** Decision 0166: the message [sent] (the id `send` returned) comes back to
 *  the sender as a delivered notice, once the recipient has asked again. */
private suspend fun expectDelivered(sender: Client, recipient: Client, sent: String, what: String) {
    expect(sent.length == 32 && sent.all { it in '0'..'9' || it in 'a'..'f' }) { "$what: send returned $sent" }
    repeat(60) {
        if (sent in notices) return
        pollOnce(recipient, what)
        pollOnce(sender, what)
    }
    throw Mismatch("$what: no delivered notice for $sent")
}

private suspend fun nextMessage(client: Client, what: String): Incoming.Message {
    val item = next(client, what)
    if (item !is Incoming.Message) throw Mismatch("$what: $item, expected a message")
    return item
}

private fun expectText(message: Incoming.Message, text: String, what: String) {
    val got = (message.content as? Content.Text)?.text
    expect(got == text) { "$what ${message.content}, expected \"$text\"" }
}

/** Run the conversation on [tenant], reporting each step through [log].
 *  Throws on the first mismatch. */
suspend fun conversation(tenant: Tenant, log: (String) -> Unit) {
    val a = "conform-a-${suffix()}"
    val b = "conform-b-${suffix()}"
    val password = "p-${suffix()}-${suffix()}"
    val dir = Files.createTempDirectory("tacenta-conformance-").toFile()
    try {
        val statePath = File(dir, "alice.state")
        val keep = KeepState(fileStateSink(statePath.path), MemoryStore())

        signUpWithoutPhone(tenant, a, password)
        signUpWithoutPhone(tenant, b, password)
        log("signed up $a and $b")

        var alice = signInWithoutPhone(tenant, a, password, keep)
        val bob = signInWithoutPhone(tenant, b, password)
        log("signed in as ${show(alice.address())} and ${show(bob.address())}")

        val refused = kindOf { signInWithoutPhone(tenant, a, "$password-wrong") }
        expect(refused == "signInRefused") { "a wrong password was refused as $refused" }
        log("a wrong password was refused as $refused")
        val taken = kindOf { signUpWithoutPhone(tenant, a, password) }
        expect(taken == "usernameTaken") { "a second sign-up was refused as $taken" }
        log("a second sign-up was refused as $taken")

        // People, not devices: what `send` takes, and what an item names.
        val toAlice = alice.address().user
        val toBob = find(alice, b) ?: throw Mismatch("find($b) gave null, expected ${bob.address().user}")
        expect(toBob == bob.address().user) { "find($b) gave $toBob, expected ${bob.address().user}" }
        expect(find(alice, "nobody-${suffix()}") == null) { "find of a stranger was not null" }
        log("found $b at $toBob")

        val tenantName = toBob.substringBefore("/")
        val nobody = kindOf { alice.send("$tenantName/nobody-${suffix()}", Content.Text("to no one")) }
        expect(nobody == "notFound") { "a send to an unregistered address was refused as $nobody" }
        log("a send to an unregistered address was refused as $nobody")

        val firstId = alice.send(toBob, Content.Text("conformance: first contact"))
        val first = nextMessage(bob, "$b received")
        expectText(first, "conformance: first contact", "$b received")
        expect(first.from == toAlice) { "from was ${first.from}" }
        log("$b received the first message from ${first.from}")

        bob.send(toAlice, Content.Text("conformance: reply"))
        expectText(nextMessage(alice, "$a received"), "conformance: reply", "$a received")
        expectDelivered(alice, bob, firstId, "$a told of delivery")
        log("$a was told the first message was delivered ($firstId)")
        log("$a received the reply")

        // Content other than text arrives as sent, and content that breaks a
        // rule is refused before anything goes out (decision 0159).
        val place = Content.Location(51.5007292, -0.1246254, 12u, "conformance")
        val request = Content.PaymentRequest(1250uL, "EUR", "conformance", null)
        val outOfRange = kindOf { bob.send(toAlice, Content.Location(91.0, -0.1246254, 12u, "conformance")) }
        expect(outOfRange == "invalidArgument") { "a location out of range was refused as $outOfRange" }
        log("a location out of range was refused as $outOfRange")
        bob.send(toAlice, place)
        bob.send(toAlice, request)
        for (want in listOf(place, request)) {
            val got = nextMessage(alice, "$a received").content
            expect(got == want) { "$a received $got, expected $want" }
        }
        log("$a received a location and a payment request as sent")

        // A receive left waiting does not hold the client: a send goes
        // through meanwhile, and the waiting receive gets the reply it provokes.
        coroutineScope {
            val current = alice
            val waiting = async { nextMessage(current, "the waiting receive of $a") }
            alice.send(toBob, Content.Text("conformance: while receiving"))
            expectText(nextMessage(bob, "$b received while $a was receiving"), "conformance: while receiving",
                "$b received while $a was receiving")
            bob.send(toAlice, Content.Text("conformance: to the waiting receive"))
            expectText(waiting.await(), "conformance: to the waiting receive", "the waiting receive of $a")
        }
        log("$a sent while its own receive was waiting, and that receive got the reply")

        // Kept state: a new sign-in resumes the same device and its sessions.
        alice.shutdown()
        alice = signInWithoutPhone(tenant, a, password, keep)
        bob.send(toAlice, Content.Text("conformance: after resume"))
        expectText(nextMessage(alice, "resumed $a received"), "conformance: after resume", "resumed $a received")
        log("$a resumed from ${statePath.length()} bytes of state and received again")

        // An older copy of the state put back is caught by the store's
        // counter: the client recovers by itself, and what it can no longer
        // read is reported once.
        val older = statePath.readBytes()
        alice.send(toBob, Content.Text("conformance: kept"))
        expectText(nextMessage(bob, "$b received from $a"), "conformance: kept", "$b received from $a")
        alice.shutdown()
        statePath.writeBytes(older)
        alice = signInWithoutPhone(tenant, a, password, keep)
        bob.send(toAlice, Content.Text("conformance: to the older copy"))
        val reset = next(alice, "$a after the older copy")
        expect(reset is Incoming.SessionsReset) { "$a after the older copy took $reset first" }
        log("an older copy reported its sessions reset before anything else")
        val notice = next(alice, "$a after the older copy")
        expect(notice is Incoming.Unreadable && notice.from == toBob) { "$a after the older copy took $notice" }
        log("an older copy was recovered from, and the message lost with it was reported as unreadable from ${(notice as Incoming.Unreadable).from}")
        alice.send(toBob, Content.Text("conformance: after recovery"))
        expectText(nextMessage(bob, "$b after recovery"), "conformance: after recovery", "$b after recovery")
        bob.send(toAlice, Content.Text("conformance: healed"))
        expectText(nextMessage(alice, "$a after recovery"), "conformance: healed", "$a after recovery")
        log("the conversation continued both ways after recovery")

        // A password change needs the current password, and the old one then
        // stops signing in; the client carries on (decision 0169).
        val wrongCurrent = kindOf { changePassword(bob, "$password-wrong", "$password-new") }
        expect(wrongCurrent == "signInRefused") { "a password change with a wrong current one was refused as $wrongCurrent" }
        val weakNew = kindOf { changePassword(bob, password, "short") }
        expect(weakNew == "weakPassword") { "a password change to a weak one was refused as $weakNew" }
        changePassword(bob, password, "$password-new")
        val oldPassword = kindOf { signInWithoutPhone(tenant, b, password) }
        expect(oldPassword == "signInRefused") { "the old password after a change was refused as $oldPassword" }
        bob.send(toAlice, Content.Text("conformance: after a password change"))
        expectText(nextMessage(alice, "$a after the password change"), "conformance: after a password change", "$a after the password change")
        log("a password change with a wrong current one was refused as $wrongCurrent, to a weak one as $weakNew, and after the change the old one was refused as $oldPassword")

        // Stopping ends a waiting loop, and later calls are refused.
        coroutineScope {
            val messages = alice.messages()
            val loop = async { messages.next() }
            alice.shutdown()
            expect(loop.await() == null) { "the loop of $a went on after shutdown" }
        }
        val stopped = alice
        val after = kindOf { stopped.send(toBob, Content.Text("never")) }
        expect(after == "invalidArgument") { "a send after shutdown was refused as $after" }
        log("after shutdown the loop ended and a send was refused as $after")
        bob.shutdown()
    } finally {
        dir.deleteRecursively()
    }
}

/** A secure store held in memory: a stand-in for the Keystore an app uses. */
class MemoryStore : SecureStore {
    private val key = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
    private var counter: ULong = 0u

    override fun wrapKey(): ByteArray = key

    @Synchronized override fun rollbackCounter(): ULong = counter

    @Synchronized override fun bumpRollbackCounter(): ULong {
        counter += 1u
        return counter
    }
}
