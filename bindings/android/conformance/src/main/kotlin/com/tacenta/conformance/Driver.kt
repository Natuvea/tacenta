// The Kotlin head's driver for the cross-language delivery harness
// (harness/PROTOCOL.md at the repository root): one JSON command per line on
// standard input, one JSON reply per line on standard output, in order.
// awaitingReceipt is in Harness.kt: src/harness with TACENTA_HARNESS=1 (bindings
// generated with the harness feature), src/release otherwise.
//
//   ./gradlew -p conformance -q installDist
//   conformance/build/install/tacenta-conformance/bin/tacenta-conformance driver
package com.tacenta.conformance

import org.json.JSONObject
import uniffi.tacenta_ffi.Address
import uniffi.tacenta_ffi.Client
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.Content
import uniffi.tacenta_ffi.Incoming
import uniffi.tacenta_ffi.KeepState
import uniffi.tacenta_ffi.Messages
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

private fun parse(s: String): Address {
    val slash = s.lastIndexOf('/')
    val device = s.substring(slash + 1).toUIntOrNull()
    if (slash < 0 || device == null) throw bad("an address is user/device")
    return Address(s.substring(0, slash), device)
}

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

    fun connected() = tenant ?: throw bad("not connected")
    fun client(cmd: JSONObject) = clients[cmd.getString("id")] ?: throw bad("no client ${cmd.getString("id")}")

    suspend fun forget(id: String) {
        pending.remove(id)
        streams.remove(id)
        clients.remove(id)?.shutdown()
    }

    suspend fun run(cmd: JSONObject): JSONObject = when (val op = cmd.getString("op")) {
        "connect" -> {
            tenant = Tenant.connect(cmd.getString("apiKey"), cmd.getString("server"))
            JSONObject()
        }
        "signUp" -> { connected().signUp(cmd.getString("user"), cmd.getString("password")); JSONObject() }
        "signIn" -> {
            val id = cmd.getString("id")
            forget(id)
            val keep = cmd.optJSONObject("keep")?.let {
                KeepState(fileStateSink(it.getString("path")), FileStore(it.getString("store")))
            }
            val c = connected().signIn(cmd.getString("user"), cmd.getString("password"), keep)
            clients[id] = c
            streams[id] = c.messages()
            JSONObject().put("address", addr(c.address()))
        }
        "find" -> JSONObject().put("address", client(cmd).find(cmd.getString("user"))?.let { addr(it) } ?: JSONObject.NULL)
        "send" -> JSONObject().put("sent", client(cmd).send(parse(cmd.getString("to")), contentIn(cmd)))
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
                    is Incoming.Message -> JSONObject().put("kind", "message").put("from", addr(got.from))
                        .put("id", got.id).put("content", contentOut(got.content))
                        .put("text", (got.content as? Content.Text)?.text ?: JSONObject.NULL)
                    is Incoming.Unreadable -> JSONObject().put("kind", "unreadable").put("from", addr(got.from))
                    is Incoming.Delivered -> JSONObject().put("kind", "delivered").put("to", addr(got.to))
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
