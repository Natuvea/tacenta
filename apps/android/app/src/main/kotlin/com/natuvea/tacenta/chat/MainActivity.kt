package com.natuvea.tacenta.chat

import android.Manifest
import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ValueAnimator
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.Outline
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.MediaStore
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.text.format.DateFormat
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.ViewOutlineProvider
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.animation.DecelerateInterpolator
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.tacenta_ffi.Backup
import uniffi.tacenta_ffi.BackupState
import uniffi.tacenta_ffi.Checked
import uniffi.tacenta_ffi.CheckedBy
import uniffi.tacenta_ffi.ClientException
import uniffi.tacenta_ffi.LinkOutcome
import uniffi.tacenta_ffi.Met
import uniffi.tacenta_ffi.NewWords
import uniffi.tacenta_ffi.PasswordWith
import uniffi.tacenta_ffi.PhoneMove
import uniffi.tacenta_ffi.PendingCheck
import uniffi.tacenta_ffi.PendingLink
import java.io.IOException
import java.time.ZoneId
import java.util.Date

/**
 * The reference chat app: Chats, Friends and Me, a chat, adding a friend by
 * their code, and backing up with the secret words. Plain views, one
 * activity, a stack of screens.
 */
class MainActivity : Activity() {
    private lateinit var model: AppModel
    private lateinit var root: FrameLayout
    private val stack = mutableListOf<Screen>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        root = object : FrameLayout(this) {
            // A tap while screens move could land on the one that leaves.
            override fun onInterceptTouchEvent(event: MotionEvent) = settle != null
        }.apply {
            // The words and passwords typed here are never offered to a
            // password app, which may keep them on its own servers.
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        // Above every screen: one that waits for an answer would not say why.
        val room = label(MAKE_ROOM, 14f, RED).apply {
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(8), dp(16), dp(8))
            visibility = View.GONE
        }
        val missing = label("$COPIES_MISSING  ✕", 14f, SECONDARY).apply {
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(12), dp(16), dp(12))
            contentDescription = "$COPIES_MISSING Tap to close."
            visibility = View.GONE
            setOnClickListener { model.setCopiesMissing(false) }
        }
        outer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(room)
            addView(missing)
            addView(root, LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        // Android 15 draws under the bars: keep the screens clear of them.
        outer.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        setContentView(outer)
        look()
        model = (application as TacentaApp).model
        model.activity = this
        model.onChange = {
            room.visibility = if (model.waitsForRoom) View.VISIBLE else View.GONE
            missing.visibility = if (model.copiesMissing) View.VISIBLE else View.GONE
            // Made before the day or night look was known.
            missing.setTextColor(SECONDARY)
            phaseChanged()
            stack.lastOrNull()?.update()
        }
        show(Starting())
        model.start()
        // Signed in already (a push wake started the app, or the activity
        // was made again): show where the model is.
        model.onChange()
    }

    /** The system prompt for new-message alerts (first chat, or the Settings switch). */
    private fun askToNotify() {
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFY)
        }
    }

    // Day and night

    private lateinit var outer: LinearLayout

    /** Take the phone's day or night look, for the screens made from here on. */
    private fun look() {
        night = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        theme.rebase()
        outer.setBackgroundColor(BACKGROUND)
        // The clock and the battery: dark on our light page, light on the dark one.
        val bars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
            WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (night) 0 else bars, bars)
        // From Android 15 the page shows through them; before, they are black.
        if (Build.VERSION.SDK_INT < 35) {
            @Suppress("DEPRECATION")
            window.statusBarColor = BACKGROUND
            @Suppress("DEPRECATION")
            window.navigationBarColor = BACKGROUND
        }
    }

    /**
     * The phone went from day to night, or back: the three tabs are made
     * again. A screen further in may hold a step the person has not
     * finished, so it keeps its look until they come back from it.
     */
    private fun lookAgain(): Boolean {
        val tabs = stack.singleOrNull() as? Tabs ?: return false
        val now = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        if ((now == Configuration.UI_MODE_NIGHT_YES) == night) return false
        look()
        show(Tabs(tabs.tab).apply { goOnFrom(tabs) })
        return true
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        lookAgain()
    }

    override fun onDestroy() {
        settle?.invoke()
        stack.forEach { it.closed() }
        if (model.activity === this) {
            model.activity = null
            model.onChange = {}
        }
        super.onDestroy()
    }

    @Deprecated("Activity's own result handling")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == PICK || requestCode == TAKE) {
            val taken = ScanActivity.taken
            ScanActivity.taken = null
            val screen = stack.lastOrNull() as? BackgroundScreen
            if (resultCode != RESULT_OK || screen == null) return
            if (requestCode == TAKE) taken?.let { screen.use { it } }
            else data?.data?.let { picked -> screen.use { smaller(picked) } }
            return
        }
        val text = data?.getStringExtra(ScanActivity.TEXT)
        if (requestCode == SCAN && resultCode == RESULT_OK && text != null) {
            when (val top = stack.lastOrNull()) {
                is AddFriendScreen -> top.scan(text)
                is AddComputerScreen -> top.add(text)
                is MoveAwayScreen -> top.add(text)
                is JoinScreen -> top.join(text)
                else -> {}
            }
        }
    }

    @Deprecated("Activity's own back handling")
    override fun onBackPressed() {
        if (stack.size > 1) back()
        else if (model.phase == AppModel.Phase.NEEDS_CODE && model.hasCode) model.keepCode()
        else if ((stack.lastOrNull() as? Tabs)?.leaveSearch() != true) super.onBackPressed()
    }

    private var shownPhase: AppModel.Phase? = null

    private fun phaseChanged() {
        if (model.phase == shownPhase) return
        shownPhase = model.phase
        look()
        when (model.phase) {
            AppModel.Phase.STARTING -> {}
            AppModel.Phase.NEEDS_CODE -> show(JoinScreen())
            AppModel.Phase.SIGNED_OUT -> show(StartScreen())
            AppModel.Phase.SIGNED_IN -> show(Tabs())
            AppModel.Phase.FAILED -> show(Failed())
        }
    }

    // The stack of screens

    abstract inner class Screen {
        abstract val view: View
        /** It has the secret words on it: the list of open apps shows no picture of it. */
        open val secret = false
        /** Something is under way whose end the person must see here. */
        open val holdsBack get() = false
        open fun update() {}
        open fun shown() {}
        open fun closed() {}
        /** Another screen opened over it, and later went away again. */
        open fun covered() {}
        open fun uncovered() {}
    }

    /** Replaces every screen with [screen]. */
    private fun show(screen: Screen) {
        stack.forEach { it.closed() }
        stack.clear()
        push(screen)
    }

    /** Over the one before it, if there is one: in from the right. */
    private fun push(screen: Screen) {
        val from = stack.lastOrNull()
        from?.covered()
        stack.add(screen)
        display(screen)
        if (from != null) slide(over = screen, under = from, opens = true)
        screen.shown()
        screen.update()
    }

    /** The person goes back, unless the screen has to say how something ended. */
    private fun back() { if (!stack.last().holdsBack) pop() }

    private fun pop() {
        val left = stack.removeAt(stack.lastIndex)
        left.closed()
        if (lookAgain()) return
        val top = stack.last()
        display(top)
        slide(over = left, under = top, opens = false)
        top.uncovered()
        top.update()
    }

    private fun display(screen: Screen) {
        settle?.invoke()
        keepSecret(screen.secret)
        root.removeAllViews()
        root.addView(screen.view)
    }

    /** Ends the slide under way at once; null when nothing moves. */
    private var settle: (() -> Unit)? = null

    /**
     * [over] comes in from the right, or goes back there, and [under] moves a
     * little with it. One of them is displayed already; the other is here only
     * for the slide. A phone set to show no animations shows none.
     */
    private fun slide(over: Screen, under: Screen, opens: Boolean) {
        val width = root.width.toFloat()
        if (width == 0f) return
        hideKeyboard()
        val leaves = if (opens) under else over
        val stays = if (opens) over else under
        root.addView(leaves.view, if (opens) 0 else 1)
        // Words on the one that leaves are still in view.
        keepSecret(over.secret || under.secret)
        // The one below must not show through.
        if (over.view.background == null) over.view.setBackgroundColor(BACKGROUND)
        fun at(open: Float) {
            over.view.translationX = width * (1 - open)
            under.view.translationX = -width / 4 * open
        }
        val move = ValueAnimator.ofFloat(if (opens) 0f else 1f, if (opens) 1f else 0f).apply {
            duration = 280
            interpolator = DecelerateInterpolator(1.5f)
            addUpdateListener { at(it.animatedValue as Float) }
        }
        settle = {
            settle = null
            move.cancel()
            root.removeView(leaves.view)
            over.view.translationX = 0f
            under.view.translationX = 0f
            keepSecret(stays.secret)
        }
        move.addListener(object : AnimatorListenerAdapter() {
            override fun onAnimationEnd(animation: Animator) { settle?.invoke() }
        })
        at(if (opens) 0f else 1f)
        move.start()
    }

    // Screens

    inner class Starting : Screen() {
        override val view = centred(label("Tacenta", 28f, bold = true))
    }

    inner class Failed : Screen() {
        private val why = label("", 17f).apply { gravity = Gravity.CENTER }
        private val again = filled("Try again") {
            model.start()
            update()
        }
        private val afresh = plain("Start again on this phone") {
            AlertDialog.Builder(this@MainActivity)
                .setMessage("Start again on this phone? ${AppModel.START_AGAIN_ASK}")
                .setPositiveButton("Start again") { _, _ -> model.startAgain() }
                .setNegativeButton("Cancel", null)
                .show()
        }
        override val view = centred(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(why)
            addView(again, LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = dp(16) })
            addView(afresh, LinearLayout.LayoutParams(MATCH, WRAP))
        })

        override fun update() {
            why.text = model.failure
            afresh.visibility = if (model.refused) View.VISIBLE else View.GONE
            again.on(!model.isStarting)
            again.text = if (model.isStarting) "Trying…" else "Try again"
        }
    }

    /** In a build with no API key, before anything else: the organisation's code. */
    inner class JoinScreen : Screen() {
        /** The list of open apps shows no picture of a code in the field. */
        override val secret = true
        private var busy = false
        private val pasted = field("Or paste the code here").apply {
            // As a password that can be read: no keyboard learns or suggests it.
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            typeface = Typeface.DEFAULT
            imeOptions = EditorInfo.IME_ACTION_DONE or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        }
        private val problem = label("", 15f, RED)
        private val scan = filled("Scan code") {
            @Suppress("DEPRECATION")
            startActivityForResult(Intent(this@MainActivity, ScanActivity::class.java)
                .putExtra(ScanActivity.WHOSE, ScanActivity.ORGANISATION), SCAN)
        }
        private val join = filled("Join") { join(pasted.value) }
        private val back = plain("Back") { model.keepCode() }
        override val view = page().apply {
            (getChildAt(0) as LinearLayout).run {
                // The account left this phone, which has no code.
                if (!model.hasCode) model.startNote?.let { addView(noteCard(it)) }
                addView(title("Join your organisation"))
                addView(label("Scan the code your organisation gave you.", 16f, SECONDARY))
                addView(scan)
                addView(pasted, LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = dp(24) })
                addView(join)
                if (model.hasCode) addView(back)
                addView(problem.pad(top = 12))
                addView(label("This is an early version. Outside experts have not checked it yet.", 13f, SECONDARY).pad(top = 24))
            }
        }

        init {
            pasted.onText { enable() }
            enable()
        }

        private fun enable() {
            scan.on(!busy)
            join.on(!busy && pasted.value.isNotBlank())
            join.text = if (busy) "Joining…" else "Join"
        }

        fun join(text: String) {
            if (busy) return
            val code = organisationCode(text)
            if (code == null) {
                problem.text = notACode(text)
                return
            }
            hideKeyboard()
            busy = true
            problem.text = ""
            enable()
            model.scope.launch {
                try {
                    model.join(code)
                } catch (e: ClientException.UnknownTenant) {
                    problem.text = CODE_REFUSED
                } catch (e: IOException) {
                    problem.text = NOT_KEPT
                } catch (e: Exception) {
                    problem.text = AppModel.say(e)
                }
                busy = false
                enable()
            }
        }
    }

    /** Sign-up: a name, then a password (for a computer), then a finger or face. */
    inner class StartScreen : Screen() {
        private var step = 0
        private var busy = false
        private val name = field("Name")
        private val password = field("Password", secret = true)
        private val problem = label("", 15f, RED)
        override val view = page()
        private val body = view.getChildAt(0) as LinearLayout

        private val next = filled("Next") { step = 1; problem.text = ""; render() }
        private val make = filled("Make my account") { make() }
        private val back = plain("Back") { step = 0; render() }
        private val another = plain("Use another code") { model.useAnotherCode() }

        init {
            name.onText { enable() }
            password.onText { enable() }
        }

        /** Only the buttons change as someone types: rebuilding would lose the field. */
        private fun enable() {
            next.on(AppModel.canBeName(name.value))
            make.on(!busy && password.value.length >= 8)
            make.text = if (busy) "Making your account…" else "Make my account"
            back.isEnabled = !busy
            another.isEnabled = model.canChangeCode
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() else enable() }

        fun render() {
            body.removeAllViews()
            if (step == 0) {
                model.startNote?.let { body.addView(noteCard(it)) }
                body.addView(title("Pick a name"))
                body.addView(label("Friends find you by it.", 16f, SECONDARY).pad(bottom = 16))
                body.addView(name)
                body.addView(next)
                body.addView(label("Already use Tacenta?", 15f, SECONDARY).pad(top = 32, bottom = 4))
                body.addView(plain("I have a new phone") { push(MoveHereScreen()) })
                body.addView(plain("I lost my phone") { push(LostPhoneScreen()) })
                if (model.asksForCode) body.addView(another)
            } else {
                body.addView(title("Pick a password"))
                body.addView(password)
                body.addView(make)
                body.addView(back)
            }
            body.addView(problem)
            enable()
        }

        private fun make() {
            busy = true
            render()
            model.scope.launch {
                try {
                    model.signUp(name.value, password.value)
                } catch (e: ClientException.UsernameTaken) {
                    problem.text = AppModel.say(e); step = 0
                } catch (e: ClientException.InvalidUsername) {
                    problem.text = AppModel.say(e); step = 0
                } catch (e: ClientException.UnknownTenant) {
                    // Replaced since the person joined.
                    problem.text = if (model.asksForCode) CODE_REFUSED else AppModel.say(e)
                    step = 0
                } catch (e: Exception) {
                    problem.text = AppModel.say(e)
                }
                busy = false
                if (stack.lastOrNull() === this@StartScreen) render()
            }
        }
    }

    /** Chats, Friends and Me, with a bar at the bottom. */
    inner class Tabs(var tab: Int = 0) : Screen() {
        private val content = FrameLayout(this@MainActivity)
        private val bar = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(SURFACE)
            elevation = dp(8).toFloat()
        }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(content, LinearLayout.LayoutParams(MATCH, 0, 1f))
            addView(bar, LinearLayout.LayoutParams(MATCH, WRAP))
        }

        // These two pages stay while their lists are drawn again: a message
        // that comes must not take the search, or the place in the list, away.
        private val findChat = searchField()
        private val chatList = column()
        private val chatsPage = page().apply {
            (getChildAt(0) as LinearLayout).run {
                addView(header("Chats", "+", "New chat or friend") { plus(it) })
                addView(findChat)
                addView(chatList)
            }
        }
        private val findFriend = searchField()
        private val friendList = column()
        private val friendsPage = page().apply {
            (getChildAt(0) as LinearLayout).run {
                addView(header("Friends", "+", "Add a friend") { push(AddFriendScreen()) })
                addView(findFriend)
                addView(friendList)
            }
        }
        /** Each letter's heading in the list, for the letters down the side. */
        private val headings = linkedMapOf<String, View>()
        private val letters = LettersBar(this@MainActivity, ACCENT) { letter ->
            headings[letter]?.let { friendsPage.scrollTo(0, friendList.top + it.top) }
        }
        private val friendsWithLetters = FrameLayout(this@MainActivity).apply {
            addView(friendsPage)
            addView(letters, FrameLayout.LayoutParams(dp(28), WRAP, Gravity.END or Gravity.CENTER_VERTICAL))
        }

        init {
            findChat.onText { fillChats() }
            findFriend.onText { fillFriends() }
        }

        /** The same searches and places in the lists as [old], in the new look. */
        fun goOnFrom(old: Tabs) {
            findChat.setText(old.findChat.value)
            findFriend.setText(old.findFriend.value)
            val (chats, friends) = old.chatsPage.scrollY to old.friendsPage.scrollY
            view.post { chatsPage.scrollY = chats; friendsPage.scrollY = friends }
        }

        /** Back leaves a search first. */
        fun leaveSearch(): Boolean {
            val field = when (tab) { 0 -> findChat; 1 -> findFriend; else -> return false }
            if (field.value.isEmpty()) return false
            field.setText("")
            return true
        }

        override fun update() {
            bar.removeAllViews()
            val unread = model.unread()
            val due = model.backup == BackupState.DUE || model.renewalDue
            tabButton(0, "Chats", R.drawable.tab_chats, if (unread > 99) "99+" else "$unread".takeIf { unread > 0 }, "$unread unread")
            tabButton(1, "Friends", R.drawable.tab_friends, null, "")
            tabButton(2, "Me", R.drawable.tab_me, if (due) "!" else null, "something to do")
            val page = when (tab) {
                0 -> chatsPage.also { fillChats() }
                1 -> friendsWithLetters.also { fillFriends() }
                else -> me()
            }
            if (content.getChildAt(0) !== page) {
                content.removeAllViews()
                content.addView(page)
            }
        }

        private fun tabButton(i: Int, name: String, icon: Int, badge: String?, badgeSays: String) {
            val color = if (i == tab) ACCENT else TAB_OFF
            bar.addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(0, dp(6), 0, dp(6))
                addView(FrameLayout(this@MainActivity).apply {
                    addView(ImageView(this@MainActivity).apply {
                        setImageResource(icon)
                        setColorFilter(color)
                    }, FrameLayout.LayoutParams(dp(28), dp(28), Gravity.CENTER))
                    if (badge != null) addView(label(badge, 11f, Color.WHITE, bold = true).apply {
                        gravity = Gravity.CENTER
                        background = rounded(BADGE, 9)
                        minWidth = dp(18)
                        setPadding(dp(4), 0, dp(4), 0)
                    }, FrameLayout.LayoutParams(WRAP, dp(18), Gravity.TOP or Gravity.CENTER_HORIZONTAL).apply {
                        leftMargin = dp(24)
                    })
                }, LinearLayout.LayoutParams(dp(72), dp(32)))
                addView(label(name, 12f, color, bold = i == tab), LinearLayout.LayoutParams(WRAP, WRAP))
                contentDescription = if (badge != null) "$name, $badgeSays" else name
                isSelected = i == tab
                setOnClickListener { goTo(i) }
            }, LinearLayout.LayoutParams(0, WRAP, 1f))
        }

        private fun goTo(i: Int) {
            tab = i
            hideKeyboard()
            update()
        }

        private fun plus(at: View) = PopupMenu(this@MainActivity, at, Gravity.END).run {
            menu.add("New chat").setOnMenuItemClickListener { findFriend.setText(""); goTo(1); true }
            menu.add("Add a friend").setOnMenuItemClickListener { push(AddFriendScreen()); true }
            show()
        }

        private fun fillChats() {
            chatList.removeAllViews()
            val query = findChat.value
            val all = model.sortedChats
            findChat.visibility = if (all.isEmpty()) View.GONE else View.VISIBLE
            if (all.isEmpty()) {
                // Words left in a field that is gone would hide the next chat.
                if (query.isNotEmpty()) return findChat.setText("")
                val hint = if (model.friends.isEmpty()) "No chats yet. Tap + to add a friend." else "No messages. Tap + to start a chat."
                chatList.addView(label(hint, 16f, SECONDARY).pad(top = 48)
                    .apply { gravity = Gravity.CENTER })
                return
            }
            val found = if (query.isBlank()) all.map { Found(it, null) } else findChats(all, query)
            if (found.isEmpty()) return chatList.addView(nothing("No chats with \u201c${query.trim()}\u201d"))
            chatList.addView(card(found.map { f ->
                val line = f.line ?: f.chat.last
                personRow(f.chat.name, f.line?.let { coloured(around(it.text, query), query) } ?: line?.preview ?: "",
                    line?.at?.let { day(it) }, f.chat.unread, f.chat.muted, f.chat.pinned) { open(ChatScreen(f.chat.user, f.line)) }
            }))
        }

        private fun fillFriends() {
            friendList.removeAllViews()
            headings.clear()
            letters.letters = emptyList()
            val query = findFriend.value
            findFriend.visibility = if (model.friends.isEmpty()) View.GONE else View.VISIBLE
            val found = model.friends.filter { nameMatches(displayName(it.user), query) }
            if (found.isEmpty()) {
                friendList.addView(nothing(
                    if (model.friends.isEmpty()) "Add a friend by scanning each other's codes."
                    else "No friends with that name"))
                friendList.addView(card(listOf(actionRow("Add a friend") { open(AddFriendScreen()) })))
                return
            }
            byLetter(found) { displayName(it.user) }.forEach { (letter, group) ->
                val heading = section(letter).apply { isAccessibilityHeading = true }
                headings[letter] = heading
                friendList.addView(heading)
                friendList.addView(card(group.map { f ->
                    personRow(displayName(f.user), checkedLine(f), null, 0) { open(ChatScreen(f.user)) }
                }))
            }
            // With a few friends, the whole list is in view already.
            if (query.isBlank() && found.size >= 10) letters.letters = headings.keys.toList()
        }

        private fun open(screen: Screen) { hideKeyboard(); push(screen) }

        private fun me(): View {
            val page = page()
            val body = page.getChildAt(0) as LinearLayout
            body.addView(header("Me"))
            body.addView(card(listOf(
                personRow(model.username, "Tacenta name: ${model.username}", null, 0, big = true) {
                    push(AddFriendScreen())
                }
            )))
            body.addView(card(listOf(
                menuRow("Back up your account", R.drawable.me_key, KEY, when (model.backup) {
                    BackupState.DUE -> "●"
                    BackupState.BACKED_UP -> "Done"
                    else -> null
                }) { push(BackupScreen()) },
                menuRow("Computer", R.drawable.me_computer, AVATAR, when {
                    model.renewalDue -> "●"
                    model.computer != null -> "Added"
                    else -> null
                }, dotSays = "Keep your computer signed in") { push(ComputerScreen()) },
            )), LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = dp(16) })
            body.addView(card(listOf(
                menuRow("Settings", R.drawable.me_settings, ACCENT) { push(SettingsScreen()) }
            )), LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = dp(16) })
            return page
        }
    }

    /** One chat: ours on the right, theirs on the left, notices in the middle. */
    inner class ChatScreen(private val user: String, private var found: ChatLine? = null) : Screen() {
        /** How many messages were drawn last; null before the first time. */
        private var drawn: Int? = null
        private val otherUnread = label("", 13f, TEXT, bold = true).apply {
            gravity = Gravity.CENTER
            background = rounded(BACKGROUND, 12)
            minWidth = dp(24)
            setPadding(dp(6), 0, dp(6), 0)
        }
        private val lines = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(8), dp(8), dp(8), dp(8))
        }
        private val scroll = ScrollView(this@MainActivity).apply { addView(lines) }
        private val draft = field("Message", oneLine = false).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES or
                InputType.TYPE_TEXT_FLAG_MULTI_LINE
            maxLines = 5
            background = rounded(BACKGROUND, 8)
            setPadding(dp(12), dp(9), dp(12), dp(9))
        }
        private val sendButton = plain("Send") {
            val text = draft.value.trim()
            model.send(text, to = user)
            draft.setText("")
        }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar(displayName(user)).apply {
                addView(otherUnread, FrameLayout.LayoutParams(WRAP, dp(24), Gravity.START or Gravity.CENTER_VERTICAL)
                    .apply { leftMargin = dp(44) })
                addView(label("•••", 15f).apply {
                    contentDescription = "Details"
                    gravity = Gravity.CENTER
                    setPadding(dp(16), 0, dp(16), 0)
                    setOnClickListener { hideKeyboard(); push(DetailsScreen(user, this@ChatScreen)) }
                }, FrameLayout.LayoutParams(WRAP, dp(48), Gravity.END or Gravity.CENTER_VERTICAL))
            })
            addView(scroll, LinearLayout.LayoutParams(MATCH, 0, 1f))
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundColor(SURFACE)
                setPadding(dp(12), dp(8), dp(12), dp(8))
                addView(draft, LinearLayout.LayoutParams(0, WRAP, 1f))
                addView(sendButton)
            })
        }

        init {
            // Send is there once there is something to send.
            draft.onText { sendButton.visibility = if (draft.value.isBlank()) View.GONE else View.VISIBLE }
            sendButton.visibility = View.GONE
            // The keyboard comes up: a reader at the end stays there. One still
            // closing after a search leaves the reader at the message found.
            scroll.addOnLayoutChangeListener { _, _, top, _, bottom, _, oldTop, _, oldBottom ->
                val before = oldBottom - oldTop
                if (draft.hasFocus() && bottom - top < before && scroll.scrollY + before >= lines.height) {
                    scroll.post { scroll.scrollTo(0, lines.height) }
                }
            }
        }

        override fun shown() {
            model.openUser = user
            model.openChat(user)
            if (model.firstChatAsk()) askToNotify()
        }

        override fun closed() {
            if (model.openUser == user) model.openUser = null
        }

        // A message that comes meanwhile was not seen.
        override fun covered() = closed()

        override fun uncovered() {
            model.openUser = user
            model.openChat(user)
        }

        /** The next drawing opens at [line]. */
        fun goTo(line: ChatLine) {
            found = line
            drawn = null
        }

        /** The background now drawn. */
        private var background: String? = null

        /** On a wallpaper, small words get a plain patch behind them. */
        private fun readable(words: TextView) = words.apply {
            if (scroll.background == null) return@apply
            background = rounded(SURFACE and 0xFFFFFF or (205 shl 24), 8)
            setPadding(dp(8), dp(3), dp(8), dp(3))
        }

        override fun update() {
            val behind = model.chats[user]?.background
            if (behind != background) {
                background = behind
                scroll.background = chatBack(behind)
            }
            val unread = model.unread(but = user)
            otherUnread.visibility = if (unread > 0) View.VISIBLE else View.GONE
            otherUnread.text = if (unread > 99) "99+" else "$unread"
            otherUnread.contentDescription = "$unread unread in other chats"
            val atEnd = scroll.scrollY + scroll.height >= lines.height
            lines.removeAllViews()
            val all = model.chats[user]?.lines ?: emptyList()
            var at: View? = null
            all.forEachIndexed { i, line ->
                if (i == 0 || line.at - all[i - 1].at > 5 * 60_000) {
                    lines.addView(readable(label(dayAndTime(line.at), 12f, SECONDARY)), LinearLayout.LayoutParams(WRAP, WRAP)
                        .apply { gravity = Gravity.CENTER; topMargin = dp(8); bottomMargin = dp(4) })
                }
                val bubble = bubble(line)
                lines.addView(bubble)
                if (line === found) at = bubble
            }
            // Open at the message a search found, or at the end; go to the end
            // for a new one. Any other drawing leaves the reader where they are.
            val first = drawn == null
            val more = all.size != drawn
            drawn = all.size
            if (first || more || atEnd) scroll.post {
                val to = at.takeIf { first }
                if (to != null) scroll.scrollTo(0, to.top - dp(80))
                else scroll.scrollTo(0, lines.height)
            }
        }

        private fun bubble(line: ChatLine): View {
            if (line.kind == Kind.NOTICE) {
                return readable(label(line.text, 13f, SECONDARY).apply { gravity = Gravity.CENTER }).apply {
                    layoutParams = LinearLayout.LayoutParams(WRAP, WRAP).apply {
                        gravity = Gravity.CENTER
                        setMargins(dp(24), dp(4), dp(24), dp(4))
                    }
                }
            }
            val mine = line.kind == Kind.MINE
            val text = label(line.text, 16f).apply {
                background = BubbleBack(if (mine) MINE_BUBBLE else SURFACE, mine, dp(1).toFloat())
                setPadding(dp(if (mine) 12 else 18), dp(9), dp(if (mine) 18 else 12), dp(9))
                minHeight = dp(40)
                gravity = Gravity.CENTER_VERTICAL
                contentDescription = if (mine && line.delivered) "${line.text}, delivered" else line.text
                if (line.canSendAgain) setOnClickListener { sendAgain(line) }
            }
            val status = line.status
            val side = if (mine) Gravity.END else Gravity.START
            val said = column().apply {
                gravity = side
                addView(text, LinearLayout.LayoutParams(WRAP, WRAP))
                if (status != null) addView(readable(label(status, 13f, SECONDARY)).apply {
                    gravity = side
                    if (line.canSendAgain) setOnClickListener { sendAgain(line) }
                }, LinearLayout.LayoutParams(WRAP, WRAP))
            }
            val who = picture(if (mine) model.username else displayName(user), 40).apply {
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            return LinearLayout(this@MainActivity).apply {
                setPadding(if (mine) dp(48) else 0, dp(6), if (mine) 0 else dp(48), dp(6))
                // The words take what the picture leaves, and no more than they need.
                val rest = LinearLayout.LayoutParams(0, WRAP, 1f)
                    .apply { if (mine) rightMargin = dp(4) else leftMargin = dp(4) }
                if (mine) { addView(said, rest); addView(who) } else { addView(who); addView(said, rest) }
            }
        }

        /** At once if it was never sent; if nobody knows, the person decides. */
        private fun sendAgain(line: ChatLine) {
            if (line.sending != Sending.UNKNOWN) return model.sendAgain(line, to = user)
            AlertDialog.Builder(this@MainActivity)
                .setMessage("Send it again? ${displayName(user)} might get it twice.")
                .setPositiveButton("Send again") { _, _ -> model.sendAgain(line, to = user) }
                .setNegativeButton("Cancel", null)
                .show()
        }
    }

    /** One chat: who it is with, how they were checked, and what to do with the chat. */
    inner class DetailsScreen(private val user: String, private val chat: ChatScreen) : Screen() {
        private val checked = label("", 15f, SECONDARY)
        private val mute = switch("Mute notifications", { it.muted }) { model.setMuted(user, it) }
        private val pin = switch("Pin to top", { it.pinned }) { model.setPinned(user, it) }
        private val problem = label("", 15f, RED).pad(left = 16, top = 12, right = 16)
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Details"))
            addView(page().apply {
                (getChildAt(0) as LinearLayout).run {
                    addView(card(listOf(
                        LinearLayout(this@MainActivity).apply {
                            gravity = Gravity.CENTER_VERTICAL
                            setPadding(dp(16), dp(14), dp(16), dp(14))
                            addView(picture(displayName(user), 60))
                            addView(column().apply {
                                setPadding(dp(14), 0, 0, 0)
                                addView(label(displayName(user), 20f, bold = true))
                                addView(checked)
                            }, LinearLayout.LayoutParams(0, WRAP, 1f))
                        },
                        menuRow("Scan codes again") { push(AddFriendScreen(displayName(user))) },
                    )))
                    addView(card(listOf(
                        menuRow("Search this chat") { push(ChatSearchScreen(user, chat)) },
                    )), below())
                    addView(card(listOf(mute, pin)), below())
                    addView(card(listOf(menuRow("Background") { push(BackgroundScreen(user)) })), below())
                    addView(card(listOf(
                        label("Clear chat", 17f, RED).apply {
                            setPadding(dp(16), dp(14), dp(16), dp(14))
                            setOnClickListener { askToClear() }
                        },
                    )), below())
                    addView(problem)
                }
            }, LinearLayout.LayoutParams(MATCH, 0, 1f))
        }

        private fun below() = LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = dp(16) }

        private fun switch(text: String, now: (Chat) -> Boolean, keep: (Boolean) -> Boolean) = Switch(this@MainActivity).apply {
            this.text = text
            textSize = 17f
            setTextColor(TEXT)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            // A tap or a drag by the person; update() only shows what is kept.
            setOnCheckedChangeListener { _, on ->
                if (on != (model.chats[user]?.let(now) == true)) said(keep(on))
            }
        }

        private fun said(kept: Boolean) {
            problem.text = if (kept) "" else NOT_KEPT
            update()
        }

        private fun askToClear() {
            AlertDialog.Builder(this@MainActivity)
                .setMessage("Clear this chat? Its messages go from this phone. ${displayName(user)} still has theirs.")
                .setPositiveButton("Clear") { _, _ -> said(model.clearChat(user)) }
                .setNegativeButton("Cancel", null)
                .show()
        }

        override fun update() {
            checked.text = model.friends.find { it.user == user }?.let { checkedLine(it) } ?: "Not checked yet"
            mute.isChecked = model.chats[user]?.muted == true
            pin.isChecked = model.chats[user]?.pinned == true
        }
    }

    /** What is behind the messages of one chat, on this phone only. A tap sets it. */
    inner class BackgroundScreen(private val user: String) : Screen() {
        private val problem = label("", 15f, RED).pad(left = 16, top = 12, right = 16)
        private val tiles = column()
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Background"))
            addView(page().apply {
                (getChildAt(0) as LinearLayout).run {
                    addView(card(listOfNotNull(
                        menuRow("Choose from photos") { pick() },
                        menuRow("Take a photo") {
                            startActivityForResult(Intent(this@MainActivity, ScanActivity::class.java)
                                .putExtra(ScanActivity.PHOTO, true), TAKE)
                        }.takeIf { packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY) },
                    )))
                    addView(problem)
                    addView(section("Wallpapers"))
                    addView(tiles)
                    addView(label("Only you see this background.", 14f, SECONDARY).apply { gravity = Gravity.CENTER }
                        .pad(top = 12), LinearLayout.LayoutParams(MATCH, WRAP))
                }
            }, LinearLayout.LayoutParams(MATCH, 0, 1f))
        }

        /** The phone's own picker: the app gets the one picture, and no permission for others. */
        private fun pick() {
            val ask = if (Build.VERSION.SDK_INT >= 33) Intent(MediaStore.ACTION_PICK_IMAGES)
                else Intent(Intent.ACTION_GET_CONTENT).addCategory(Intent.CATEGORY_OPENABLE)
            try {
                startActivityForResult(ask.setType("image/*"), PICK)
            } catch (e: ActivityNotFoundException) {
                problem.text = "This phone can't show your photos here."
            }
        }

        /** Saved again as a plain picture: where and when it was taken stays out. */
        fun use(picture: () -> Bitmap) = model.scope.launch {
            problem.text = ""
            val said = try {
                val kept = model.setPhoto(user) {
                    ByteArrayOutputStream().also { picture().compress(Bitmap.CompressFormat.JPEG, 85, it) }.toByteArray()
                }
                // Null: a later choice counts, and has said its own.
                kept?.let { if (it) "" else NOT_KEPT }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                AppModel.log("background", e)
                "That picture can't be used. Try another one."
            }
            if (said != null) problem.text = said
            update()
        }

        /** Each tile's background, the tile and its tick. */
        private var shown = listOf<Triple<String?, View, View>>()

        /**
         * The person's photo, if it is that; then the plain look and the
         * drawings. The same tiles stay, so a screen reader keeps its place.
         */
        override fun update() {
            val now = model.chats[user]?.background
            if (shown.none { it.first == now }) {
                val photo = now?.takeIf { name -> WALLPAPERS.none { it.key == name } }
                shown = listOfNotNull(photo?.let { it to "Your photo" }, null to "None").map { tile(it.first, it.second) } +
                    WALLPAPERS.map { tile(it.key, it.name) }
                tiles.removeAllViews()
                shown.map { it.second }.chunked(3).forEach { row ->
                    tiles.addView(LinearLayout(this@MainActivity).apply {
                        (row + List(3 - row.size) { View(this@MainActivity) }).forEach {
                            addView(it, LinearLayout.LayoutParams(0, WRAP, 1f).apply { setMargins(dp(4), dp(4), dp(4), dp(4)) })
                        }
                    })
                }
            }
            for ((name, tile, tick) in shown) {
                tile.isSelected = name == now
                tick.visibility = if (name == now) View.VISIBLE else View.GONE
                // A photo not chosen any more is gone from the phone.
                if (name != now && name != null && WALLPAPERS.none { it.key == name }) tile.visibility = View.INVISIBLE
            }
        }

        private fun tile(name: String?, says: String): Triple<String?, View, View> {
            val tick = label("✓", 15f, Color.WHITE, bold = true).apply {
                gravity = Gravity.CENTER
                setBackgroundColor(ACCENT_BACK)
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            val tile = object : FrameLayout(this@MainActivity) {
                override fun onMeasure(width: Int, height: Int) = super.onMeasure(width, width)
            }.apply {
                background = chatBack(name) ?: rounded(SURFACE, 0)
                if (name == null) {
                    addView(label("None", 15f, SECONDARY), FrameLayout.LayoutParams(WRAP, WRAP, Gravity.CENTER))
                }
                rounding(this, 8)
                contentDescription = says
                addView(tick, FrameLayout.LayoutParams(MATCH, dp(26), Gravity.BOTTOM))
                setOnClickListener {
                    // Also the one there already: it counts over a photo still on its way.
                    problem.text = if (model.setBackground(user, name)) "" else NOT_KEPT
                }
            }
            return Triple(name, tile, tick)
        }
    }

    /** Finding a message in one chat; a tap opens the chat there. */
    inner class ChatSearchScreen(private val user: String, private val chat: ChatScreen) : Screen() {
        private val find = searchField().apply { hint = "Search this chat" }
        private val clear = label("✕", 15f, SECONDARY).apply {
            contentDescription = "Clear"
            gravity = Gravity.CENTER
            setOnClickListener { find.setText("") }
        }
        private val results = column()
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(LinearLayout(this@MainActivity).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(16), dp(8), 0, dp(4))
                addView(FrameLayout(this@MainActivity).apply {
                    addView(find, FrameLayout.LayoutParams(MATCH, WRAP))
                    addView(clear, FrameLayout.LayoutParams(dp(44), MATCH, Gravity.END))
                }, LinearLayout.LayoutParams(0, WRAP, 1f))
                addView(plain("Cancel") { back() })
            })
            addView(page().apply { (getChildAt(0) as LinearLayout).addView(results) }, LinearLayout.LayoutParams(MATCH, 0, 1f))
        }

        init {
            find.setPadding(dp(16), dp(10), dp(44), dp(10))
            find.onText { update() }
        }

        override fun shown() {
            find.requestFocus()
            find.post { getSystemService(InputMethodManager::class.java).showSoftInput(find, 0) }
        }

        override fun update() {
            results.removeAllViews()
            val query = find.value
            clear.visibility = if (query.isEmpty()) View.GONE else View.VISIBLE
            if (query.isBlank()) return
            val found = model.chats[user]?.let { findLines(it, query) } ?: emptyList()
            if (found.isEmpty()) return results.addView(nothing("No messages with \u201c${query.trim()}\u201d"))
            results.addView(card(found.take(MOST_FOUND).map { row(it, query) }))
            if (found.size > MOST_FOUND) results.addView(nothing("These are the newest $MOST_FOUND. Type more to find others."))
        }

        /** Who wrote it and when, small; what they wrote, with the words found in colour. */
        private fun row(line: ChatLine, query: String) = LinearLayout(this@MainActivity).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(12), dp(16), dp(12))
            val who = if (line.kind == Kind.MINE) model.username else displayName(user)
            addView(picture(who, 40))
            addView(column().apply {
                setPadding(dp(12), 0, 0, 0)
                addView(LinearLayout(this@MainActivity).apply {
                    addView(label(who, 13f, SECONDARY), LinearLayout.LayoutParams(0, WRAP, 1f))
                    addView(label(day(line.at), 13f, SECONDARY))
                })
                addView(label("", 16f).apply {
                    text = coloured(around(line.text, query), query)
                    maxLines = 1
                    ellipsize = android.text.TextUtils.TruncateAt.END
                })
            }, LinearLayout.LayoutParams(0, WRAP, 1f))
            setOnClickListener { open(line) }
        }

        /** Back in the chat that is open already, so nothing typed there is lost. */
        private fun open(line: ChatLine) {
            hideKeyboard()
            chat.goTo(line)
            // This screen is the one that slides away: take out those between.
            while (stack[stack.lastIndex - 1] !== chat) stack.removeAt(stack.lastIndex - 1).closed()
            pop()
        }
    }

    /** Checking a friend: both people show their code and scan the other's. */
    inner class AddFriendScreen(who: String = "") : Screen() {
        private val name = field("Your friend's name")
        private val pasted = field("Or paste their code")
        private val problem = label("", 15f, RED)
        private var pending: PendingCheck? = null
        private var scanned = false
        private val next = filled("Next") { begin() }
        private val use = plain("Use the pasted code") { scan(pasted.value) }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Add a friend"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            name.setText(who)
            name.onText { next.on(name.value.isNotBlank()) }
            pasted.onText { use.isEnabled = pasted.value.isNotBlank() }
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() }

        fun render() {
            body.removeAllViews()
            val pending = pending
            if (pending == null) {
                body.addView(name)
                body.addView(next.apply { on(name.value.isNotBlank()) })
                body.addView(label("Do this together, or on a video call.", 14f, SECONDARY).pad(top = 8))
            } else {
                val who = displayName(pending.user())
                body.addView(section("1. Let $who scan your code"))
                body.addView(card(listOfNotNull(
                    ImageView(this@MainActivity).apply {
                        setImageBitmap(qr(pending.code(), dp(240)))
                        setPadding(dp(16), dp(16), dp(16), dp(16))
                    },
                    if (DevKey.onEmulator) actionRow("Copy my code") { copy(pending.code()) } else null,
                )))
                body.addView(section("2. Scan $who's code"))
                if (scanned) {
                    body.addView(card(listOf(actionRow("✓  Scanned") {})))
                } else {
                    val camera = actionRow("Scan with the camera") {
                        @Suppress("DEPRECATION")
                        startActivityForResult(Intent(this@MainActivity, ScanActivity::class.java), SCAN)
                    }
                    // An emulator's camera can't see a screen, so a code can be pasted there.
                    body.addView(card(if (DevKey.onEmulator) listOf(
                        camera,
                        pasted.pad(left = 16, right = 16),
                        use.apply { isEnabled = pasted.value.isNotBlank() },
                    ) else listOf(camera)))
                }
                if (scanned) {
                    body.addView(section("3. Where are you?"))
                    body.addView(card(listOf(
                        actionRow("We're together") { confirm(Met.IN_PERSON) },
                        actionRow("We're on a video call") { confirm(Met.VIDEO) },
                    )))
                }
            }
            body.addView(problem.pad(top = 12))
        }

        private fun begin() = model.scope.launch {
            try {
                val who = name.value.trim()
                pending = model.io { model.client!!.contacts().check(who) }
                problem.text = ""
            } catch (e: Exception) {
                problem.text = "Couldn't find ${name.value}. ${AppModel.say(e)}"
            }
            render()
        }

        fun scan(text: String) = model.scope.launch {
            if (organisationCode(text) != null) {
                problem.text = "$ORGANISATIONS_CODE Ask your friend to show theirs."
                return@launch
            }
            try {
                model.io { pending!!.scan(text.trim()) }
                scanned = true
                problem.text = ""
            } catch (e: ClientException.InvalidArgument) {
                problem.text = "That code isn't right."
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            render()
        }

        private fun confirm(met: Met) = model.scope.launch {
            try {
                model.io { pending!!.confirm(met) }
                model.refresh()
                AlertDialog.Builder(this@MainActivity)
                    .setMessage("${displayName(pending!!.user())} is your friend now")
                    .setPositiveButton("OK") { _, _ -> if (stack.lastOrNull() === this@AddFriendScreen) pop() }
                    .setCancelable(false)
                    .show()
            } catch (e: ClientException.InvalidArgument) {
                // This code can't be used, so tapping again can't help.
                AppModel.log("check", e)
                scanned = false
                problem.text = "That didn't work. Scan their code again."
                render()
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
                render()
            }
        }
    }

    /** The computer: add one, keep it signed in, or sign it out. One at a time. */
    inner class ComputerScreen : Screen() {
        private val problem = label("", 15f, RED)
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Computer"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        override fun update() {
            body.removeAllViews()
            if (model.computer == null) {
                body.addView(card(listOf(
                    label("Use Tacenta on a computer too. Your phone stays the account.", 16f)
                        .pad(left = 16, right = 16, top = 12, bottom = 12),
                    if (model.backup == BackupState.BACKED_UP) actionRow("Add a computer") { push(AddComputerScreen()) }
                    else label(AppModel.BACK_UP_FIRST, 15f, SECONDARY).pad(left = 16, right = 16, top = 12, bottom = 12),
                )))
            } else {
                body.addView(card(listOfNotNull(
                    label("A computer is added", 17f).pad(left = 16, right = 16, top = 14, bottom = 14),
                    if (model.renewalDue) actionRow("Keep it signed in") { act { model.keepComputerSignedIn() } } else null,
                )))
                body.addView(label("Your friends see that you added a computer.", 13f, SECONDARY).pad(top = 6))
                body.addView(card(listOf(
                    actionRow("Add a different computer") { push(AddComputerScreen()) },
                    actionRow("Sign the computer out") {
                        AlertDialog.Builder(this@MainActivity)
                            .setMessage("Sign the computer out?")
                            .setPositiveButton("Sign it out") { _, _ -> act { model.removeComputer() } }
                            .setNegativeButton("Cancel", null)
                            .show()
                    }.apply { (getChildAt(0) as? TextView)?.setTextColor(RED) },
                )), LinearLayout.LayoutParams(MATCH, WRAP).apply { topMargin = dp(16) })
            }
            body.addView(problem.pad(top = 12))
        }

        private fun act(work: suspend () -> Unit) = model.scope.launch {
            try {
                work()
                problem.text = ""
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            update()
        }
    }

    /** Adding a computer: scan its code, then type the six numbers it shows. */
    inner class AddComputerScreen : Screen() {
        private var link: PendingLink? = null
        private var busy = false
        private var ready = false
        private var waiting: Job? = null
        private val pasted = field("Or paste the code")
        private val numbers = field("123 456").apply { inputType = InputType.TYPE_CLASS_NUMBER }
        private val problem = label("", 15f, RED)
        private val use = plain("Use the pasted code") { add(pasted.value) }
        private val addIt = filled("Add this computer") { confirm() }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Add a computer"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            pasted.onText { use.isEnabled = pasted.value.isNotBlank() }
            numbers.onText { addIt.on(numbers.value.count { it.isDigit() } == 6) }
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() }

        override fun closed() { waiting?.cancel() }

        fun render() {
            body.removeAllViews()
            if (link == null) {
                body.addView(section("1. On your computer"))
                body.addView(card(listOf(
                    label("Open Tacenta and sign in with your name and password. It shows a code.", 16f)
                        .pad(left = 16, right = 16, top = 12, bottom = 12),
                )))
                body.addView(section("2. Scan the code on your computer"))
                val camera = actionRow("Scan the code") {
                    @Suppress("DEPRECATION")
                    startActivityForResult(Intent(this@MainActivity, ScanActivity::class.java), SCAN)
                }
                // An emulator's camera can't see a screen, so a code can be pasted there.
                body.addView(card(if (DevKey.onEmulator) listOf(
                    camera,
                    pasted.pad(left = 16, right = 16),
                    use.apply { isEnabled = pasted.value.isNotBlank() },
                ) else listOf(camera)))
                body.addView(label("Scan only the code on your own computer's screen. Only add a computer that only you use.", 13f, SECONDARY).pad(top = 6))
            } else if (!ready) {
                body.addView(card(listOf(
                    label("Waiting for your computer…", 16f).pad(left = 16, right = 16, top = 14, bottom = 14),
                )))
            } else {
                body.addView(section("3. Type the six numbers your computer shows"))
                body.addView(card(listOf(
                    numbers.pad(left = 16, right = 16),
                    addIt.apply { on(numbers.value.count { it.isDigit() } == 6) },
                )))
            }
            body.addView(problem.pad(top = 12))
        }

        fun add(code: String) = model.scope.launch {
            if (organisationCode(code) != null) {
                problem.text = "$ORGANISATIONS_CODE Scan the code on your computer."
                return@launch
            }
            try {
                val pending = model.addComputer(code.trim())
                link = pending
                problem.text = ""
                // The computer answers through the messages the app receives.
                waiting = model.scope.launch {
                    while (!ready) {
                        ready = runCatching { model.io { pending.ready() } }.getOrDefault(false)
                        if (ready) render() else delay(1000)
                    }
                }
            } catch (e: ClientException.InvalidArgument) {
                problem.text = if (AppModel.waitsForBackup(e)) AppModel.BACK_UP_FIRST
                else "That isn't a computer code for your account."
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            render()
        }

        private fun confirm() = model.scope.launch {
            val pending = link ?: return@launch
            // A second tap would be told the link is over, when it worked.
            if (busy) return@launch
            busy = true
            try {
                when (model.confirmComputer(pending, numbers.value)) {
                    LinkOutcome.LINKED -> {
                        problem.text = ""
                        AlertDialog.Builder(this@MainActivity)
                            .setMessage("Your computer is added. ${AppModel.FIRST_ONLY_HERE}")
                            .setPositiveButton("OK") { _, _ -> if (stack.lastOrNull() === this@AddComputerScreen) pop() }
                            .setCancelable(false)
                            .show()
                    }
                    LinkOutcome.TRY_AGAIN -> {
                        numbers.setText("")
                        problem.text = "Those aren't the numbers. Look at your computer and try again."
                    }
                    LinkOutcome.STOPPED -> startAgain()
                }
            } catch (e: ClientException.InvalidArgument) {
                // The link is gone, so typing again can't help.
                AppModel.log("computer", e)
                startAgain()
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            busy = false
        }

        private fun startAgain() {
            link = null
            ready = false
            numbers.setText("")
            problem.text = "The numbers didn't match, or it took too long. Start again on your computer."
            render()
        }
    }

    /** Backing up: the secret words, then typed back. */
    inner class BackupScreen : Screen() {
        override val secret = true
        private var backup: Backup? = null
        private val typed = wordsBox()
        private val count = label("", 13f, SECONDARY)
        private val done = plain("Done") { confirm() }
        private val problem = label("", 15f, RED)
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Back up"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            typed.onText { counted() }
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() }

        fun render() {
            body.removeAllViews()
            val backup = backup
            if (backup == null && model.backup == BackupState.BACKED_UP) {
                body.addView(label("Your account is backed up.", 17f))
            } else if (backup == null) {
                body.addView(card(listOf(
                    label("Your secret words let you get your account back if you lose this phone.", 16f)
                        .pad(left = 16, right = 16, top = 12, bottom = 12),
                    actionRow("Show my words") { start() },
                )))
            } else {
                body.addView(section("Write these words on paper"))
                body.addView(card(backup.words().mapIndexed { i, w ->
                    label("${i + 1}.  $w", 17f).apply { typeface = Typeface.MONOSPACE }
                        .pad(left = 16, right = 16, top = 10, bottom = 10)
                }))
                body.addView(label("Keep the paper safe. Anyone with these words can take your account. You need them if you lose this phone.", 13f, SECONDARY).pad(top = 6))
                body.addView(section("Now type them back"))
                body.addView(card(listOf(typed.pad(left = 16, right = 16), done)))
                body.addView(count.pad(top = 6))
                counted()
            }
            body.addView(problem.pad(top = 12))
        }

        private fun words(text: String) = AppModel.words(text)

        private fun counted() {
            val need = backup?.words()?.size ?: 0
            val have = words(typed.value).size
            count.text = "In order, with a space between. The first four letters of each are enough. $have of $need"
            done.isEnabled = need > 0 && have == need
        }

        private fun start() = model.scope.launch {
            try {
                backup = model.startBackup()
                typed.setText("")
                problem.text = ""
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            render()
        }

        private fun confirm() = model.scope.launch {
            try {
                val b = backup!!
                model.io { b.confirm(words(typed.value)) }
                model.refresh()
                AlertDialog.Builder(this@MainActivity)
                    .setMessage("Backed up")
                    .setPositiveButton("OK") { _, _ -> if (stack.lastOrNull() === this@BackupScreen) pop() }
                    .setCancelable(false)
                    .show()
            } catch (e: ClientException.InvalidArgument) {
                problem.text = "Some words don't match. Look at the paper and try again."
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
        }
    }

    /** Settings: the organisation, the password, a new words card, moving to a new phone. */
    inner class SettingsScreen : Screen() {
        private val alerts = Switch(this@MainActivity).apply {
            text = "New message alerts"
            textSize = 17f
            setPadding(dp(16), dp(14), dp(16), dp(14))
            isChecked = model.pushOn
            setOnCheckedChangeListener { _, on ->
                if (on) askToNotify()
                model.scope.launch { model.setPush(on) }
            }
        }
        private val footer = label("", 13f, SECONDARY).apply { setPadding(dp(16), dp(6), dp(16), dp(16)) }

        init { update() }

        override fun update() {
            footer.text = model.pushProblem
                ?: "When the app is closed, Google wakes it to fetch new messages. Google learns when, but not who from or what they say."
        }

        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Settings"))
            addView(page().apply {
                (getChildAt(0) as LinearLayout).run {
                    addView(section("Account"))
                    addView(card(listOf(
                        factRow("Organisation", model.organisation),
                        menuRow("Change password") { push(PasswordScreen()) },
                        menuRow("Make a new secret words card") { push(NewWordsScreen()) },
                        menuRow("Move to a new phone") { push(MoveAwayScreen()) },
                    )))
                    addView(section("Notifications"))
                    addView(card(listOf(alerts)))
                    addView(footer)
                    addView(section("About"))
                    addView(card(listOf(
                        factRow("Version", "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"),
                        menuRow("Licences") { push(LicencesScreen()) },
                    )))
                }
            }, LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
    }

    /** The licences of the software in the app, in a list that makes only the rows on the screen. */
    inner class LicencesScreen : Screen() {
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Licences"))
            addView(android.widget.ListView(this@MainActivity).apply {
                divider = null
                val parts = Licences.read(assets)
                adapter = object : android.widget.BaseAdapter() {
                    override fun getCount() = parts.size
                    override fun getItem(at: Int) = parts[at]
                    override fun getItemId(at: Int) = at.toLong()
                    override fun isEnabled(at: Int) = false
                    override fun getView(at: Int, old: View?, parent: android.view.ViewGroup) =
                        ((old as? TextView) ?: label("", 12f, SECONDARY).apply { setPadding(dp(16), dp(6), dp(16), dp(6)) })
                            .apply { text = parts[at] }
                }
            }, LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
    }

    /** The password a computer signs in with: changed with the old one, or with the words. */
    inner class PasswordScreen : Screen() {
        override val secret = true
        private var forgot = false
        private var busy = false
        override val holdsBack get() = busy
        private val computer = label("Your computer signs out too. To use it again, add it again.", 13f, SECONDARY)
        private val current = field("Password now", secret = true)
        private val words = wordsBox()
        private val count = label("", 13f, SECONDARY)
        private val new = field("New password", secret = true)
        private val problem = label("", 15f, RED)
        private val change = filled("Change password") { change() }
        private val swap = plain("Forgot your password?") { forgot = !forgot; problem.text = ""; render() }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Change password"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            current.onText { enable() }
            words.onText { enable() }
            new.onText { enable() }
        }

        private fun enable() {
            count.text = wordsCount(words.value)
            change.text = if (busy) "Changing…" else "Change password"
            swap.isEnabled = !busy
            change.on(!busy && new.value.length >= 8 &&
                (if (forgot) AppModel.words(words.value).size == 13 else current.value.isNotEmpty()))
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() {
            if (body.childCount == 0) render()
            computer.visibility = if (model.computer != null) View.VISIBLE else View.GONE
        }

        fun render() {
            body.removeAllViews()
            if (forgot) {
                body.addView(section("Your 13 secret words"))
                body.addView(words)
                body.addView(count.pad(top = 4))
            } else {
                body.addView(section("Your password now"))
                body.addView(current)
            }
            body.addView(section("New password"))
            body.addView(new)
            body.addView(change)
            body.addView(swap.apply { text = if (forgot) "I know my password" else "Forgot your password?" })
            body.addView(computer.pad(top = 6))
            body.addView(problem.pad(top = 12))
            enable()
        }

        private fun notSure() {
            problem.text = if (forgot) AppModel.PASSWORD_NOT_SURE else AppModel.PASSWORD_MAY_BE_NEW
        }

        private fun change() = model.scope.launch {
            if (busy) return@launch
            busy = true
            enable()
            try {
                val had = model.changePassword(
                    if (forgot) PasswordWith.Words(AppModel.words(words.value)) else PasswordWith.Current(current.value),
                    new.value,
                )
                problem.text = ""
                AlertDialog.Builder(this@MainActivity)
                    .setMessage(if (had) "Password changed. Your computer is signed out." else "Password changed")
                    .setPositiveButton("OK") { _, _ -> if (stack.lastOrNull() === this@PasswordScreen) pop() }
                    .setCancelable(false)
                    .show()
            } catch (e: ClientException.Network) {
                notSure()
            } catch (e: ClientException.ServerFailure) {
                notSure()
            } catch (e: ClientException.SignInRefused) {
                problem.text = model.sayPasswordRefused(e, forgot)
            } catch (e: ClientException.InvalidArgument) {
                problem.text = wrongWords()
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            } finally {
                busy = false
                enable()
            }
        }
    }

    /** A new secret words card, made with the old one; then only the new one works. */
    inner class NewWordsScreen : Screen() {
        override val secret = true
        private var card: NewWords? = null
        private val old = wordsBox()
        private val typed = wordsBox()
        private val count = label("", 13f, SECONDARY)
        private val problem = label("", 15f, RED)
        private val next = filled("Next") { start() }
        private val done = filled("Done") { confirm() }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("New words card"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            old.onText { count.text = wordsCount(old.value); next.on(AppModel.words(old.value).size == 13) }
            typed.onText { count.text = wordsCount(typed.value); done.on(AppModel.words(typed.value).size == 13) }
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() }

        fun render() {
            body.removeAllViews()
            val card = card
            if (card == null) {
                body.addView(section("Type your old words"))
                body.addView(old)
                body.addView(count.apply { text = wordsCount(old.value) }.pad(top = 4))
                body.addView(label("You need your old card to make a new one.", 13f, SECONDARY).pad(top = 4))
                body.addView(next.apply { on(AppModel.words(old.value).size == 13) })
            } else {
                body.addView(section("Write your new words on paper"))
                body.addView(card(card.words().mapIndexed { i, w ->
                    label("${i + 1}.  $w", 17f).apply { typeface = Typeface.MONOSPACE }
                        .pad(left = 16, right = 16, top = 10, bottom = 10)
                }))
                body.addView(label("Keep the paper safe. After this, your old words don't work any more.", 13f, SECONDARY).pad(top = 6))
                body.addView(section("Now type them back"))
                body.addView(typed)
                body.addView(count.apply { text = wordsCount(typed.value) }.pad(top = 4))
                body.addView(done.apply { on(AppModel.words(typed.value).size == 13) })
            }
            body.addView(problem.pad(top = 12))
        }

        private fun start() = model.scope.launch {
            try {
                card = model.newWords(AppModel.words(old.value))
                problem.text = ""
            } catch (e: ClientException.InvalidArgument) {
                problem.text = wrongWords()
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            render()
        }

        private fun confirm() = model.scope.launch {
            try {
                model.confirmNewWords(card!!, AppModel.words(typed.value))
                problem.text = ""
                AlertDialog.Builder(this@MainActivity)
                    .setMessage("Your new card is ready")
                    .setPositiveButton("OK") { _, _ -> if (stack.lastOrNull() === this@NewWordsScreen) pop() }
                    .setCancelable(false)
                    .show()
            } catch (e: ClientException.InvalidArgument) {
                problem.text = "Some words don't match. Look at the paper and try again."
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
        }
    }

    /** On the old phone: scan the code on the new phone, type its numbers. */
    inner class MoveAwayScreen : Screen() {
        private var link: PendingLink? = null
        private var busy = false
        private var ready = false
        private var done = false
        private var waiting: Job? = null
        private val pasted = field("Or paste the code")
        private val numbers = field("123 456").apply { inputType = InputType.TYPE_CLASS_NUMBER }
        private val problem = label("", 15f, RED)
        private val use = plain("Use the pasted code") { add(pasted.value) }
        private val move = filled("Move my account") { confirm() }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("Move to a new phone"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            pasted.onText { use.isEnabled = pasted.value.isNotBlank() }
            numbers.onText { move.on(numbers.value.count { it.isDigit() } == 6) }
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() }

        override fun closed() { waiting?.cancel() }

        fun render() {
            body.removeAllViews()
            when {
                done -> body.addView(card(listOf(
                    label("Your account is moving to your new phone. This phone signs out when it's done.", 16f)
                        .pad(left = 16, right = 16, top = 12, bottom = 12),
                )))
                link == null && model.backup != BackupState.BACKED_UP -> body.addView(card(listOf(
                    label("Your new phone needs your secret words.", 16f).pad(left = 16, right = 16, top = 12),
                    label(AppModel.BACK_UP_FIRST, 15f, SECONDARY).pad(left = 16, right = 16, top = 6, bottom = 12),
                )))
                link == null -> {
                    body.addView(section("1. On your new phone"))
                    body.addView(card(listOf(
                        label("Open Tacenta, tap \"I have a new phone\", and type your name and secret words. It shows a code.", 16f)
                            .pad(left = 16, right = 16, top = 12, bottom = 12),
                    )))
                    body.addView(section("2. Scan the code on your new phone"))
                    val camera = actionRow("Scan the code") {
                        @Suppress("DEPRECATION")
                        startActivityForResult(Intent(this@MainActivity, ScanActivity::class.java), SCAN)
                    }
                    // An emulator's camera can't see a screen, so a code can be pasted there.
                    body.addView(card(if (DevKey.onEmulator) listOf(
                        camera,
                        pasted.pad(left = 16, right = 16),
                        use.apply { isEnabled = pasted.value.isNotBlank() },
                    ) else listOf(camera)))
                    body.addView(label("Your chats stay on this phone. Your friends come with you.", 13f, SECONDARY).pad(top = 6))
                }
                !ready -> body.addView(card(listOf(
                    label("Waiting for your new phone…", 16f).pad(left = 16, right = 16, top = 14, bottom = 14),
                )))
                else -> {
                    body.addView(section("3. Type the six numbers your new phone shows"))
                    body.addView(card(listOf(
                        numbers.pad(left = 16, right = 16),
                        move.apply { on(numbers.value.count { it.isDigit() } == 6) },
                    )))
                }
            }
            body.addView(problem.pad(top = 12))
        }

        fun add(code: String) = model.scope.launch {
            if (organisationCode(code) != null) {
                problem.text = "$ORGANISATIONS_CODE Scan the code on your new phone."
                return@launch
            }
            try {
                val pending = model.moveAway(code.trim())
                link = pending
                problem.text = ""
                waiting = model.scope.launch {
                    while (!ready) {
                        ready = runCatching { model.io { pending.ready() } }.getOrDefault(false)
                        if (ready) render() else delay(1000)
                    }
                }
            } catch (e: ClientException.InvalidArgument) {
                problem.text = "That isn't a new phone's code."
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            render()
        }

        private fun confirm() = model.scope.launch {
            val pending = link ?: return@launch
            // A second tap would be told the link is over, when it worked.
            if (busy) return@launch
            busy = true
            try {
                when (model.io { pending.confirm(numbers.value, model.accountKeyNow()) }) {
                    LinkOutcome.LINKED -> { problem.text = ""; done = true; render() }
                    LinkOutcome.TRY_AGAIN -> {
                        numbers.setText("")
                        problem.text = "Those aren't the numbers. Look at your new phone and try again."
                    }
                    LinkOutcome.STOPPED -> startAgain()
                }
            } catch (e: ClientException.InvalidArgument) {
                // The link is gone, so typing again can't help.
                AppModel.log("move", e)
                startAgain()
            } catch (e: Exception) {
                problem.text = AppModel.say(e)
            }
            busy = false
        }

        private fun startAgain() {
            link = null
            ready = false
            numbers.setText("")
            problem.text = "The numbers didn't match, or it took too long. Start again on your new phone."
            render()
        }
    }

    /** "I have a new phone": the name and the words, then the old phone scans the code shown here. */
    inner class MoveHereScreen : Screen() {
        override val secret = true
        private var move: PhoneMove? = null
        private var shown: String? = null
        private var waiting: Job? = null
        private var busy = false
        private val name = field("Name")
        private val words = wordsBox()
        private val count = label("", 13f, SECONDARY)
        private val numbers = label("", 40f, bold = true).apply { typeface = Typeface.MONOSPACE }
        private val problem = label("", 15f, RED)
        private val next = filled("Next") { start() }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("I have a new phone"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            name.onText { enable() }
            words.onText { enable() }
        }

        private fun enable() {
            count.text = wordsCount(words.value)
            next.on(!busy && AppModel.canBeName(name.value) && AppModel.words(words.value).size == 13)
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() }

        override fun closed() {
            waiting?.cancel()
            move?.let { model.leaveMove(it) }
        }

        fun render() {
            body.removeAllViews()
            val move = move
            if (move == null) {
                body.addView(section("Your Tacenta name"))
                body.addView(name)
                body.addView(section("Your 13 secret words"))
                body.addView(words)
                body.addView(count.pad(top = 4))
                body.addView(next)
                enable()
            } else {
                body.addView(section("On your old phone, open Me, then Settings, then Move to a new phone, and scan this code"))
                body.addView(card(listOfNotNull(
                    ImageView(this@MainActivity).apply {
                        setImageBitmap(qr(move.code(), dp(240)))
                        setPadding(dp(16), dp(16), dp(16), dp(16))
                    },
                    if (DevKey.onEmulator) actionRow("Copy the code") { copy(move.code()) } else null,
                )))
                shown?.let {
                    body.addView(section("Type these numbers on your old phone"))
                    body.addView(numbers.apply { text = if (it.length == 6) it.chunked(3).joinToString(" ") else it }.pad(left = 16))
                }
            }
            body.addView(problem.pad(top = 12))
        }

        private fun start() = model.scope.launch {
            busy = true
            enable()
            val who = AppModel.nameOf(name.value)
            try {
                val (m, keyName) = model.moveHere(who, AppModel.words(words.value)) ?: return@launch
                move = m
                problem.text = ""
                waiting = model.scope.launch { wait(who, keyName, m) }
            } catch (e: Exception) {
                problem.text = model.sayNotOpened(e)
            }
            busy = false
            render()
        }

        /** The numbers once the old phone scanned; the account once it approved. */
        private suspend fun wait(who: String, keyName: String, m: PhoneMove) {
            while (true) {
                val n = runCatching { model.io { m.numbers() } }.getOrNull()
                if (n != null && n != shown) { shown = n; render() }
                try {
                    // Leaving the screen as the move is published must not
                    // lose the account it gives.
                    val done = withContext(NonCancellable) {
                        model.io { m.finish() }?.also {
                            // Unless starting again has taken this move up already.
                            if (model.phase != AppModel.Phase.SIGNED_IN) model.movedHere(who, keyName, it)
                        } != null
                    }
                    if (done) return
                } catch (e: ClientException.InvalidArgument) {
                    // The old phone stopped (the numbers didn't match), or the
                    // time ran out: this one is spent.
                    model.leaveMove(m)
                    move = null
                    shown = null
                    problem.text = "The numbers didn't match, or it took too long. Start again."
                    render()
                    return
                } catch (e: Exception) {
                    problem.text = AppModel.say(e)
                }
                delay(1000)
            }
        }
    }

    /** "I lost my phone": the name and the words move the account here. */
    inner class LostPhoneScreen : Screen() {
        override val secret = true
        private var busy = false
        private val name = field("Name")
        private val words = wordsBox()
        private val count = label("", 13f, SECONDARY)
        private val problem = label("", 15f, RED)
        private val go = filled("Move my account to this phone") { go() }
        override val view = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            addView(topBar("I lost my phone"))
            addView(page(), LinearLayout.LayoutParams(MATCH, 0, 1f))
        }
        private val body = ((view as LinearLayout).getChildAt(1) as ScrollView).getChildAt(0) as LinearLayout

        init {
            name.onText { enable() }
            words.onText { enable() }
        }

        private fun enable() {
            count.text = wordsCount(words.value)
            go.on(!busy && AppModel.canBeName(name.value) && AppModel.words(words.value).size == 13)
            go.text = if (busy) "Moving your account…" else "Move my account to this phone"
        }

        /** Form screens draw on their own actions only: a redraw would take the typing away. */
        override fun update() { if (body.childCount == 0) render() }

        fun render() {
            body.removeAllViews()
            body.addView(section("Your Tacenta name"))
            body.addView(name)
            body.addView(section("Your 13 secret words"))
            body.addView(words)
            body.addView(count.pad(top = 4))
            body.addView(go)
            body.addView(label("Your old phone stops working. Your friends are told you have a new phone, and you scan codes with each of them again. Your old chats stay on the old phone.", 13f, SECONDARY).pad(top = 6))
            body.addView(problem.pad(top = 12))
            enable()
        }

        private fun go() = model.scope.launch {
            busy = true
            enable()
            try {
                model.recover(name.value.trim(), AppModel.words(words.value))
            } catch (e: Exception) {
                problem.text = model.sayNotOpened(e)
            }
            busy = false
            enable()
        }
    }

    // Building blocks

    /** Why the account is not on this phone any more. */
    private fun noteCard(note: String) =
        card(listOf(label(note, 16f).pad(left = 16, right = 16, top = 12, bottom = 12)))

    /** The 13 secret words, typed in one box. */
    private fun wordsBox() = field("word word word …", oneLine = false).apply {
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        minLines = 3
        gravity = Gravity.TOP or Gravity.START
    }

    private fun wordsCount(text: String) =
        "In order, with a space between. The first four letters of each are enough. ${AppModel.words(text).size} of 13"

    private fun wrongWords() = if (model.backup == BackupState.BACKED_UP)
        "Those words don't match your card. Look at the paper and try again."
    else "Back up your account first."

    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    private fun <V : View> V.pad(left: Int = 0, top: Int = 0, right: Int = 0, bottom: Int = 0): V =
        apply { setPadding(dp(left), dp(top), dp(right), dp(bottom)) }

    /** How a friend was checked, in one line. */
    private fun checkedLine(f: Checked): String {
        val how = if (f.by == CheckedBy.CALL) "Checked by a call" else "Checked by scanning"
        return if (f.held) "Has a new phone: check again" else f.on?.let { "$how, $it" } ?: how
    }

    /** A person's picture: the first letter of their name, [size] dp wide. */
    private fun picture(name: String, size: Int) =
        label(name.take(1).uppercase(), size * 0.4f, Color.WHITE, bold = true).apply {
            gravity = Gravity.CENTER
            background = rounded(AVATAR, size / 6)
            layoutParams = LinearLayout.LayoutParams(dp(size), dp(size))
        }

    private fun rounded(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radius).toFloat()
    }

    private fun label(text: String, size: Float, color: Int = TEXT, bold: Boolean = false) =
        TextView(this).apply {
            this.text = text
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(null, Typeface.BOLD)
        }

    /** A wallpaper or photo to draw behind a chat; null for the plain look. */
    private fun chatBack(name: String?): ChatBack? {
        WALLPAPERS.find { it.key == name }?.let { return ChatBack(it, null, night) }
        val photo = name?.let { model.photo(it) }?.let { BitmapFactory.decodeFile(it.path) } ?: return null
        return ChatBack(null, photo, night)
    }

    /** A picture no bigger than a screen needs, the right way up. */
    private fun smaller(picked: Uri): Bitmap =
        ImageDecoder.decodeBitmap(ImageDecoder.createSource(contentResolver, picked)) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            val scale = 1600f / maxOf(info.size.width, info.size.height)
            if (scale < 1) decoder.setTargetSize(
                (info.size.width * scale).toInt().coerceAtLeast(1), (info.size.height * scale).toInt().coerceAtLeast(1))
        }

    private fun rounding(view: View, radius: Int) = view.apply {
        clipToOutline = true
        outlineProvider = object : ViewOutlineProvider() {
            override fun getOutline(view: View, outline: Outline) =
                outline.setRoundRect(0, 0, view.width, view.height, dp(radius).toFloat())
        }
    }

    private fun coloured(text: String, query: String): CharSequence = SpannableString(text).apply {
        for (found in matches(text, query))
            setSpan(ForegroundColorSpan(ACCENT), found.first, found.last + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }

    private fun nothing(text: String) = label(text, 16f, SECONDARY).pad(top = 32, bottom = 16)
        .apply { gravity = Gravity.CENTER }

    private fun title(text: String) = label(text, 30f, bold = true).pad(top = 24, bottom = 8)

    private fun section(text: String) = label(text, 14f, SECONDARY, bold = true).pad(left = 16, top = 20, bottom = 6)

    /** A scrolling page with a column inside. */
    private fun page() = ScrollView(this).apply {
        isFillViewport = true
        addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(24))
        })
    }

    private fun centred(child: View) = FrameLayout(this).apply {
        addView(child, FrameLayout.LayoutParams(WRAP, WRAP, Gravity.CENTER).apply {
            setMargins(dp(32), 0, dp(32), 0)
        })
    }

    /** A large title, with an optional button at the right. */
    private fun header(text: String, button: String? = null, says: String = "", onClick: (View) -> Unit = {}) =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(title(text), LinearLayout.LayoutParams(0, WRAP, 1f))
            if (button != null) addView(label(button, 30f, ACCENT).apply {
                contentDescription = says
                setPadding(dp(16), dp(16), dp(8), dp(4))
                setOnClickListener { onClick(it) }
            })
        }

    /** Back, and the name in the middle. */
    private fun topBar(text: String) = FrameLayout(this).apply {
        setBackgroundColor(SURFACE)
        addView(label("‹", 34f, ACCENT).apply {
            contentDescription = "Back"
            setPadding(dp(16), 0, dp(24), dp(4))
            setOnClickListener { back() }
        }, FrameLayout.LayoutParams(WRAP, WRAP, Gravity.START or Gravity.CENTER_VERTICAL))
        addView(label(text, 17f, bold = true), FrameLayout.LayoutParams(WRAP, WRAP, Gravity.CENTER))
        minimumHeight = dp(52)
    }

    /** Rows in a white rounded box, with thin lines between. */
    private fun card(rows: List<View>) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(SURFACE, 14)
        clipToOutline = true
        rows.forEachIndexed { i, row ->
            if (i > 0) addView(View(this@MainActivity).apply { setBackgroundColor(DIVIDER) },
                LinearLayout.LayoutParams(MATCH, 1).apply { leftMargin = dp(16) })
            // A screen that draws again reuses its fields: take each out of the old card.
            (row.parent as? ViewGroup)?.removeView(row)
            addView(row, LinearLayout.LayoutParams(MATCH, WRAP))
        }
    }

    private fun actionRow(
        text: String,
        trailing: String? = null,
        enabled: Boolean = true,
        dotSays: String = "Not backed up yet",
        onClick: () -> Unit,
    ) =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            addView(label(text, 17f, if (enabled) ACCENT else SECONDARY), LinearLayout.LayoutParams(0, WRAP, 1f))
            if (trailing != null) addView(label(trailing, if (trailing == "●") 14f else 15f,
                if (trailing == "●") RED else SECONDARY).apply {
                    if (trailing == "●") contentDescription = dotSays
                })
            isEnabled = enabled
            if (enabled) setOnClickListener { onClick() }
        }

    /** A row that only says something. */
    private fun factRow(text: String, value: String) = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(16), dp(14), dp(16), dp(14))
        addView(label(text, 17f))
        addView(label(value, 15f, SECONDARY).apply { gravity = Gravity.END },
            LinearLayout.LayoutParams(0, WRAP, 1f).apply { leftMargin = dp(16) })
    }

    /** A row that opens another screen, with a small picture if it has one. */
    private fun menuRow(
        text: String,
        icon: Int? = null,
        tint: Int = 0,
        trailing: String? = null,
        dotSays: String = "Not backed up yet",
        onClick: () -> Unit,
    ) = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(16), dp(14), dp(16), dp(14))
        if (icon != null) addView(ImageView(this@MainActivity).apply {
            setImageResource(icon)
            setColorFilter(tint)
        }, LinearLayout.LayoutParams(dp(24), dp(24)).apply { rightMargin = dp(14) })
        addView(label(text, 17f), LinearLayout.LayoutParams(0, WRAP, 1f))
        val dot = trailing == "●"
        if (trailing != null) addView(label(trailing, if (dot) 14f else 15f, if (dot) RED else SECONDARY).apply {
            if (dot) contentDescription = dotSays
        })
        addView(label("›", 22f, SECONDARY).apply {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            includeFontPadding = false
            setPadding(dp(10), 0, 0, dp(3))
        })
        setOnClickListener { onClick() }
    }

    /** A picture, a name with a line under it, a time and an unread count. */
    private fun personRow(
        name: String, line: CharSequence, time: String?, unread: Int, muted: Boolean = false, pinned: Boolean = false,
        big: Boolean = false, onClick: () -> Unit,
    ) = LinearLayout(this).apply {
        if (pinned) setBackgroundColor(PINNED)
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(12), dp(12), dp(16), dp(12))
        addView(picture(name, if (big) 60 else 46))
        addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, dp(8), 0)
            addView(LinearLayout(this@MainActivity).apply {
                addView(label(name, if (big) 22f else 17f, bold = true).apply {
                    if (pinned) contentDescription = "$name, pinned"
                }, LinearLayout.LayoutParams(0, WRAP, 1f))
                if (muted) addView(ImageView(this@MainActivity).apply {
                    setImageResource(R.drawable.muted)
                    setColorFilter(SECONDARY)
                    contentDescription = "Muted"
                }, LinearLayout.LayoutParams(dp(16), dp(16)).apply { rightMargin = dp(6); gravity = Gravity.CENTER_VERTICAL })
                if (time != null) addView(label(time, 13f, SECONDARY))
            })
            addView(label("", 15f, SECONDARY).apply { text = line; maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END })
        }, LinearLayout.LayoutParams(0, WRAP, 1f))
        if (unread > 0) addView(label("$unread", 12f, Color.WHITE, bold = true).apply {
            gravity = Gravity.CENTER
            background = GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(if (muted) MUTED_BADGE else BADGE) }
            contentDescription = "$unread unread"
        }, LinearLayout.LayoutParams(dp(24), dp(24)))
        setOnClickListener { onClick() }
    }

    private fun field(hint: String, secret: Boolean = false, oneLine: Boolean = true) = EditText(this).apply {
        this.hint = hint
        textSize = 17f
        // Before the input type: single-line resets how the text is shown,
        // which would undo the password's dots.
        isSingleLine = oneLine
        inputType = if (secret) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        // Asks the keyboard not to learn a password.
        if (secret) imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
    }

    /** Finds only what is on this phone; the keyboard is asked not to learn from it. */
    private fun searchField() = field("Search").apply {
        imeOptions = EditorInfo.IME_ACTION_SEARCH or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        background = rounded(SURFACE, 10)
        setPadding(dp(16), dp(10), dp(16), dp(10))
        layoutParams = LinearLayout.LayoutParams(MATCH, WRAP).apply { bottomMargin = dp(12) }
        setOnEditorActionListener { _, _, _ -> hideKeyboard(); true }
    }

    private fun column() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

    private val EditText.value get() = text.toString()

    private fun EditText.onText(action: () -> Unit) = addTextChangedListener(object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
        override fun afterTextChanged(s: Editable?) = action()
    })

    private fun filled(text: String, onClick: () -> Unit) = Button(this).apply {
        this.text = text
        isAllCaps = false
        textSize = 17f
        setTextColor(Color.WHITE)
        on(true)
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(MATCH, dp(50)).apply { topMargin = dp(16) }
    }

    /** Turns a filled button on or off, with its colour. */
    private fun Button.on(enabled: Boolean) {
        isEnabled = enabled
        background = rounded(if (enabled) FILLED else DISABLED, 12)
    }

    private fun plain(text: String, enabled: Boolean = true, onClick: () -> Unit) = Button(this).apply {
        this.text = text
        isAllCaps = false
        textSize = 17f
        isEnabled = enabled
        setBackgroundColor(Color.TRANSPARENT)
        setTextColor(android.content.res.ColorStateList(
            arrayOf(intArrayOf(android.R.attr.state_enabled), intArrayOf()),
            intArrayOf(ACCENT, DISABLED)))
        setOnClickListener { onClick() }
    }

    private fun time(at: Long): String = DateFormat.getTimeFormat(this).format(Date(at))

    /** When, in one short word: the time today, then the day, then the date. */
    private fun day(at: Long): String = when (daysAgo(at, System.currentTimeMillis(), ZoneId.systemDefault())) {
        0L -> time(at)
        1L -> "Yesterday"
        in 2L..6L -> DateFormat.format("EEEE", at).toString()
        else -> DateFormat.getDateFormat(this).format(Date(at))
    }

    private fun dayAndTime(at: Long) = day(at).let { if (it == time(at)) it else "$it ${time(at)}" }

    private fun hideKeyboard() {
        getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(root.windowToken, 0)
    }

    private fun copy(text: String) {
        (getSystemService(CLIPBOARD_SERVICE) as ClipboardManager)
            .setPrimaryClip(ClipData.newPlainText("code", text))
    }

    private fun qr(text: String, size: Int): Bitmap {
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val pixels = IntArray(size * size) { i -> if (matrix[i % size, i / size]) Color.BLACK else Color.WHITE }
        return Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
    }

    companion object {
        private const val SCAN = 1
        private const val NOTIFY = 2
        private const val PICK = 3
        private const val TAKE = 4
        private const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
        private const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT
        /** The look the screens are made in ([look]). */
        private var night = false
        private fun shade(day: Int, dark: Int) = if (night) dark else day
        private val BACKGROUND get() = shade(Color.rgb(242, 242, 247), Color.BLACK)
        private val SURFACE get() = shade(Color.WHITE, Color.rgb(28, 28, 30))
        private val TEXT get() = shade(Color.BLACK, Color.WHITE)
        private val ACCENT get() = shade(Color.rgb(0, 98, 215), Color.rgb(64, 156, 255))
        /** Under white words, by day and by night. */
        private val FILLED = Color.rgb(0, 98, 215)
        private val BADGE = Color.rgb(215, 0, 21)
        private val SECONDARY get() = shade(Color.rgb(108, 108, 112), Color.rgb(152, 152, 157))
        private val TAB_OFF get() = shade(Color.DKGRAY, Color.rgb(174, 174, 178))
        private val RED get() = shade(Color.rgb(215, 0, 21), Color.rgb(255, 69, 58))
        private val AVATAR = Color.rgb(0, 128, 145)
        private val KEY = Color.rgb(201, 130, 0)
        /** Under a white tick. */
        private val ACCENT_BACK = Color.rgb(0, 128, 145)
        private val MUTED_BADGE = Color.rgb(110, 110, 115)
        /** Most results drawn for one search. */
        private const val MOST_FOUND = 100
        private const val NOT_KEPT = "Your phone is full, so nothing changed. Make some room first."
        private val MINE_BUBBLE get() = shade(Color.rgb(180, 235, 240), Color.rgb(0, 84, 96))
        private val PINNED get() = shade(Color.rgb(240, 240, 243), Color.rgb(44, 44, 46))
        private val DIVIDER get() = shade(Color.rgb(225, 225, 230), Color.rgb(56, 56, 58))
        private val DISABLED get() = shade(Color.rgb(190, 190, 195), Color.rgb(72, 72, 74))
    }
}
