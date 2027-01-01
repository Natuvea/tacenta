package com.natuvea.tacenta.chat

import java.io.File
import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The report every app writes, against the answers they share. */
class PolicyTest {
    @Test fun reportsAreAsEveryAppWritesThem() {
        val apps = File("../..")
        val policy = Policy(apps.resolve("policy.json").readText())
        val cases = JSONArray(apps.resolve("policy-cases.json").readText())
        assertTrue(cases.length() > 0)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val said = c.getJSONArray("messages")
            val text = policy.reportText(c.getString("user"), c.getString("me"), c.getInt("reason"),
                List(said.length()) { said.getJSONObject(it).run { getLong("at") to getString("text") } })
            assertEquals(c.getString("body"), text)
            assertEquals(c.getString("link"), policy.reportLink(c.getString("user"), text))
        }
    }
}
