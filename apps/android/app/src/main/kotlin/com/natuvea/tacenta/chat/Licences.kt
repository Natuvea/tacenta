package com.natuvea.tacenta.chat

import android.content.res.AssetManager

/** The licences of the software in the app, as they ask to be shown: the build puts the texts in `licences/`. */
object Licences {
    val files = listOf("NOTICE", "LICENSE", "NOTICES", "THIRD_PARTY_NOTICES", "MPL-SOURCE-OFFER.txt")

    /** Every text there is, cut at the empty lines, so a long one opens at once. */
    fun read(assets: AssetManager): List<String> = files.flatMap { name ->
        assets.open("licences/$name").bufferedReader().use { it.readText() }.split("\n\n")
    }.filter { it.isNotBlank() }
}
