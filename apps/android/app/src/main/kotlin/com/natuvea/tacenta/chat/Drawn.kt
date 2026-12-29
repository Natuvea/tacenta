package com.natuvea.tacenta.chat

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.view.MotionEvent
import android.view.View

/** The back of a message, with a small point towards the picture beside it. */
class BubbleBack(color: Int, private val mine: Boolean, private val dp: Float) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { this.color = color }

    override fun draw(canvas: Canvas) {
        val b = bounds
        val (left, top, right) = Triple(b.left.toFloat(), b.top.toFloat(), b.right.toFloat())
        val point = 6 * dp
        val from = if (mine) right - point else left + point
        val to = if (mine) right else left
        canvas.drawRoundRect(if (mine) left else from, top, if (mine) from else right, b.bottom.toFloat(),
            6 * dp, 6 * dp, paint)
        canvas.drawPath(Path().apply {
            moveTo(from, top + 14 * dp)
            lineTo(to, top + 20 * dp)
            lineTo(from, top + 26 * dp)
            close()
        }, paint)
    }

    override fun setAlpha(alpha: Int) { paint.alpha = alpha }
    override fun setColorFilter(filter: ColorFilter?) { paint.colorFilter = filter }
    @Deprecated("Drawable's own") override fun getOpacity() = PixelFormat.TRANSLUCENT
}

/**
 * The letters down the side: touch or slide to go to one. They sit closer
 * together when there is little room, so that each can always be touched.
 */
@SuppressLint("ViewConstructor")
class LettersBar(context: Context, color: Int, private val go: (String) -> Unit) : View(context) {
    private val dp = resources.displayMetrics.density
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        textAlign = Paint.Align.CENTER
        typeface = Typeface.DEFAULT_BOLD
    }

    var letters: List<String> = emptyList()
        set(value) { field = value; requestLayout(); invalidate() }

    init {
        // A screen reader goes by the headings instead.
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    override fun onMeasure(width: Int, height: Int) =
        setMeasuredDimension(MeasureSpec.getSize(width), resolveSize((letters.size * 18 * dp).toInt(), height))

    override fun onDraw(canvas: Canvas) {
        if (letters.isEmpty()) return
        val each = height.toFloat() / letters.size
        paint.textSize = minOf(12 * dp, each)
        val down = (each - paint.descent() - paint.ascent()) / 2
        letters.forEachIndexed { i, letter -> canvas.drawText(letter, width / 2f, i * each + down, paint) }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        letterAt(letters, event.y, height)?.let(go)
        return true
    }
}

/** The letter at [y] of a bar [height] tall; the nearest past an end; null with none. */
internal fun letterAt(letters: List<String>, y: Float, height: Int): String? =
    if (letters.isEmpty() || height <= 0) null
    else letters[(y / height * letters.size).toInt().coerceIn(0, letters.size - 1)]
