// The Kotlin head's conformance run (decision 0090, choice 6): the conversation
// in Conversation.kt, through the generated Kotlin bindings, against whichever
// server TACENTA_SERVER names (hosted Tacenta by default), printing a
// transcript a reader can check line by line. Exit status is the verdict.
// Not a test: it needs a real tenant.
//
//   TACENTA_API_KEY=tct_... ./gradlew -p conformance -q run
//   TACENTA_SERVER=127.0.0.1:4780 ...
package com.tacenta.conformance

import uniffi.tacenta_ffi.Tenant
import kotlin.system.exitProcess
import kotlinx.coroutines.runBlocking

private val started = System.currentTimeMillis()

private fun log(line: String) {
    println("${(System.currentTimeMillis() - started).toString().padStart(6)}ms  $line")
}

fun main(args: Array<String>) {
    // `driver`: the cross-language harness's driver (Driver.kt) instead.
    if (args.firstOrNull() == "driver") {
        driverMain()
        exitProcess(0)
    }
    val apiKey = System.getenv("TACENTA_API_KEY")
    if (apiKey.isNullOrEmpty()) {
        System.err.println("TACENTA_API_KEY is not set")
        exitProcess(2)
    }
    val server = System.getenv("TACENTA_SERVER") ?: "tacenta.com"
    // The verdict is the exit status; the process ends after the coroutine
    // has returned, so the SDK's handles are released rather than killed.
    val verdict = runBlocking {
        try {
            log("server $server")
            val tenant = Tenant.connect(apiKey, server)
            conversation(tenant, ::log)
            log("PASS")
            0
        } catch (e: Throwable) {
            // Throwable, not Exception: a library that fails to load is an Error,
            // and the transcript must show that as a FAIL line too.
            log("FAIL ${e.message ?: e.toString()}")
            1
        }
    }
    exitProcess(verdict)
}
