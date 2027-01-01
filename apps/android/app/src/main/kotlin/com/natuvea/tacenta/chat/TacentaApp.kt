package com.natuvea.tacenta.chat

import android.app.Activity
import android.app.Application
import android.os.Bundle
import com.google.android.gms.tasks.Tasks
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.installations.FirebaseInstallations
import com.google.firebase.messaging.FirebaseMessaging

/**
 * The app: one model for the screens and for a push wake, which can start
 * the app with no screen. It tells the model when the app goes to the
 * background and comes back, by counting started activities.
 */
class TacentaApp : Application() {
    lateinit var model: AppModel
        private set
    private var started = 0

    override fun onCreate() {
        super.onCreate()
        model = AppModel(this)
        registerActivityLifecycleCallbacks(object : ActivityLifecycleCallbacks {
            override fun onActivityStarted(activity: Activity) {
                if (started++ == 0) model.cameToForeground()
            }
            override fun onActivityStopped(activity: Activity) {
                if (--started == 0) model.wentToBackground()
            }
            override fun onActivityCreated(activity: Activity, state: Bundle?) {}
            override fun onActivityResumed(activity: Activity) {}
            override fun onActivityPaused(activity: Activity) {}
            override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) {}
            override fun onActivityDestroyed(activity: Activity) {}
        })
        model.pushAvailable = firebase()
    }

    /** Google's push, when the build carries the Firebase project. */
    private fun firebase(): Boolean {
        if (BuildConfig.FCM_APP_ID.isEmpty()) return false
        return runCatching {
            FirebaseApp.initializeApp(
                this,
                FirebaseOptions.Builder()
                    .setProjectId(BuildConfig.FCM_PROJECT)
                    .setApplicationId(BuildConfig.FCM_APP_ID)
                    .setApiKey(BuildConfig.FCM_API_KEY)
                    .setGcmSenderId(BuildConfig.FCM_SENDER)
                    .build(),
            )
            true
        }.getOrElse {
            AppModel.log("no Firebase", it)
            false
        }
    }

    companion object {
        /** Asks Google for this app's token; the model sends it on. */
        fun askForToken(model: AppModel) {
            FirebaseMessaging.getInstance().token
                .addOnSuccessListener { model.gotPushToken(it) }
                .addOnFailureListener { AppModel.log("no push token", it) }
        }

        /**
         * Asks Google to delete this app's token, and then the Firebase
         * installation ID. Waits for the network, so not on the main thread;
         * throws if either was not done.
         */
        fun forgetToken() {
            Tasks.await(FirebaseMessaging.getInstance().deleteToken())
            Tasks.await(FirebaseInstallations.getInstance().delete())
        }
    }
}
