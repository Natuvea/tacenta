package com.natuvea.tacenta.chat

import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.MainCoroutineDispatcher
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.internal.MainDispatcherFactory
import java.util.concurrent.Executors
import kotlin.coroutines.CoroutineContext

/**
 * Dispatchers.Main for tests on the computer, where Android's main thread is
 * only a stub: one thread, found through META-INF/services.
 */
@OptIn(InternalCoroutinesApi::class)
class TestMain : MainDispatcherFactory {
    override val loadPriority = Int.MAX_VALUE

    override fun createDispatcher(allFactories: List<MainDispatcherFactory>) = object : MainCoroutineDispatcher() {
        private val thread = Executors.newSingleThreadExecutor { Thread(it, "main").apply { isDaemon = true } }
        override val immediate get() = this
        override fun dispatch(context: CoroutineContext, block: Runnable) = thread.execute(block)
    }
}
