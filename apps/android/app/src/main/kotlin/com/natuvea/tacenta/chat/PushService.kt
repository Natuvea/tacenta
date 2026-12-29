package com.natuvea.tacenta.chat

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.runBlocking

/**
 * Google's push: a new token, and the wake that says something waits. The
 * wake carries nothing; the app connects and fetches over its own channel.
 */
class PushService : FirebaseMessagingService() {
    private val model get() = (application as TacentaApp).model

    override fun onNewToken(token: String) {
        model.gotPushToken(token)
    }

    /** On a background thread, which waits until the wake is over. */
    override fun onMessageReceived(message: RemoteMessage) {
        runBlocking { model.wake() }
    }
}
