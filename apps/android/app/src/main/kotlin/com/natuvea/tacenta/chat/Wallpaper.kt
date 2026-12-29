package com.natuvea.tacenta.chat

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Shader
import android.graphics.drawable.Drawable

// What can be behind a chat. The same drawings as Wallpaper.swift: made here
// from a few shapes, so choosing one asks no server for it.

/** A dot or a heart. Across and its size go by the width, down by the height. */
class Shape(val heart: Boolean, val x: Float, val y: Float, val size: Float, val color: Int, val alpha: Float)

private fun dot(x: Float, y: Float, size: Float, color: Int, alpha: Float) = Shape(false, x, y, size, color, alpha)
private fun heart(x: Float, y: Float, size: Float, color: Int, alpha: Float) = Shape(true, x, y, size, color, alpha)

/** [key] is kept with the chat; [name] is read aloud. */
class Wallpaper(val key: String, val name: String, val top: Int, val bottom: Int, val shapes: List<Shape>)

val WALLPAPERS = listOf(
    Wallpaper("sunset", "Sunset", 0x4B3B78, 0xF7A072,
        listOf(
            dot(0.72f, 0.62f, 0.16f, 0xFFE3A3, 0.9f), dot(0.72f, 0.62f, 0.24f, 0xFFE3A3, 0.25f),
            dot(0.15f, 1.22f, 0.75f, 0x5A3A5E, 1f), dot(0.95f, 1.28f, 0.8f, 0x3E2A4C, 1f),
        )),
    Wallpaper("night", "Night sky", 0x0B1030, 0x2C4A78,
        listOf(
            dot(0.76f, 0.16f, 0.1f, 0xF4F0D8, 1f), dot(0.71f, 0.145f, 0.09f, 0x101738, 1f),
            dot(0.1f, 0.08f, 0.006f, 0xFFFFFF, 0.8f), dot(0.28f, 0.2f, 0.008f, 0xFFFFFF, 0.8f),
            dot(0.45f, 0.07f, 0.005f, 0xFFFFFF, 0.8f), dot(0.55f, 0.27f, 0.007f, 0xFFFFFF, 0.8f),
            dot(0.9f, 0.33f, 0.006f, 0xFFFFFF, 0.8f), dot(0.18f, 0.38f, 0.005f, 0xFFFFFF, 0.8f),
            dot(0.38f, 0.45f, 0.008f, 0xFFFFFF, 0.8f), dot(0.68f, 0.5f, 0.005f, 0xFFFFFF, 0.8f),
            dot(0.85f, 0.6f, 0.007f, 0xFFFFFF, 0.8f), dot(0.08f, 0.62f, 0.006f, 0xFFFFFF, 0.8f),
            dot(0.5f, 0.7f, 0.005f, 0xFFFFFF, 0.8f), dot(0.25f, 0.8f, 0.006f, 0xFFFFFF, 0.8f),
            dot(0.75f, 0.85f, 0.005f, 0xFFFFFF, 0.8f),
        )),
    Wallpaper("bubbles", "Bubbles", 0x06324F, 0x1593B5,
        listOf(
            dot(0.15f, 0.9f, 0.12f, 0xFFFFFF, 0.18f), dot(0.42f, 0.95f, 0.16f, 0xFFFFFF, 0.14f),
            dot(0.78f, 0.88f, 0.14f, 0xFFFFFF, 0.18f), dot(0.95f, 0.98f, 0.12f, 0xFFFFFF, 0.14f),
            dot(0.3f, 0.74f, 0.06f, 0xFFFFFF, 0.2f), dot(0.62f, 0.72f, 0.08f, 0xFFFFFF, 0.16f),
            dot(0.88f, 0.66f, 0.05f, 0xFFFFFF, 0.2f), dot(0.1f, 0.6f, 0.04f, 0xFFFFFF, 0.2f),
            dot(0.48f, 0.56f, 0.03f, 0xFFFFFF, 0.22f), dot(0.72f, 0.46f, 0.035f, 0xFFFFFF, 0.18f),
            dot(0.25f, 0.4f, 0.025f, 0xFFFFFF, 0.2f), dot(0.55f, 0.3f, 0.02f, 0xFFFFFF, 0.2f),
        )),
    Wallpaper("hills", "Hills", 0xAEDDF2, 0xEAF6E6,
        listOf(
            dot(0.22f, 0.16f, 0.1f, 0xFFE08A, 1f), dot(0.2f, 1.12f, 0.7f, 0x8CC48A, 1f),
            dot(0.9f, 1.16f, 0.75f, 0x6FB07A, 1f), dot(0.5f, 1.36f, 0.95f, 0x559A68, 1f),
        )),
    Wallpaper("hearts", "Hearts", 0xFBE9E1, 0xF8DDD5,
        listOf(
            heart(0.25f, 0.14f, 0.1f, 0xE58F88, 0.7f), heart(0.78f, 0.24f, 0.06f, 0xE58F88, 0.5f),
            heart(0.5f, 0.42f, 0.05f, 0xE58F88, 0.4f), heart(0.14f, 0.56f, 0.07f, 0xE58F88, 0.5f),
            heart(0.82f, 0.6f, 0.13f, 0xE58F88, 0.7f), heart(0.35f, 0.82f, 0.2f, 0xE58F88, 0.6f),
            heart(0.9f, 0.92f, 0.07f, 0xE58F88, 0.5f),
        )),
    Wallpaper("dots", "Dots", 0xE4ECEE, 0xD6E3E6,
        (0..16).flatMap { row -> (0..8).map { dot((it + if (row % 2 == 1) 0.5f else 0f) / 8, row / 16f, 0.014f, 0x2F8C98, 0.28f) } }),
    Wallpaper("sea", "Sea", 0xF6E7C8, 0xBFE3EA,
        listOf(
            dot(0.7f, 0.3f, 0.09f, 0xFFFFFF, 0.9f), dot(-0.05f, 0.82f, 0.17f, 0x6CC0CF, 1f),
            dot(0.17f, 0.82f, 0.17f, 0x6CC0CF, 1f), dot(0.39f, 0.82f, 0.17f, 0x6CC0CF, 1f),
            dot(0.61f, 0.82f, 0.17f, 0x6CC0CF, 1f), dot(0.83f, 0.82f, 0.17f, 0x6CC0CF, 1f),
            dot(1.05f, 0.82f, 0.17f, 0x6CC0CF, 1f), dot(0.06f, 0.91f, 0.17f, 0x3FA3B8, 1f),
            dot(0.28f, 0.91f, 0.17f, 0x3FA3B8, 1f), dot(0.5f, 0.91f, 0.17f, 0x3FA3B8, 1f),
            dot(0.72f, 0.91f, 0.17f, 0x3FA3B8, 1f), dot(0.94f, 0.91f, 0.17f, 0x3FA3B8, 1f),
            dot(1.16f, 0.91f, 0.17f, 0x3FA3B8, 1f), dot(-0.05f, 1.0f, 0.17f, 0x23859D, 1f),
            dot(0.17f, 1.0f, 0.17f, 0x23859D, 1f), dot(0.39f, 1.0f, 0.17f, 0x23859D, 1f),
            dot(0.61f, 1.0f, 0.17f, 0x23859D, 1f), dot(0.83f, 1.0f, 0.17f, 0x23859D, 1f),
            dot(1.05f, 1.0f, 0.17f, 0x23859D, 1f),
        )),
    Wallpaper("grey", "Grey", 0xD3D6DA, 0xBFC3C9,
        emptyList()),
)

/**
 * Behind the messages: a [wallpaper], or the person's own [photo]. Darker at
 * [night]. It stays where it is when the keyboard takes some of the height.
 */
class ChatBack(private val wallpaper: Wallpaper?, private val photo: Bitmap?, private val night: Boolean) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private var width = 0
    private var height = 0

    override fun draw(canvas: Canvas) {
        if (bounds.width() != width) height = 0
        width = bounds.width()
        height = maxOf(height, bounds.height())
        val (w, h) = width.toFloat() to height.toFloat()
        canvas.save()
        canvas.clipRect(bounds)
        canvas.translate(bounds.left.toFloat(), bounds.top.toFloat())
        if (photo != null) {
            val scale = maxOf(w / photo.width, h / photo.height)
            canvas.drawBitmap(photo, Matrix().apply {
                setScale(scale, scale)
                postTranslate((w - photo.width * scale) / 2, (h - photo.height * scale) / 2)
            }, paint)
        } else if (wallpaper != null) {
            paint.shader = LinearGradient(0f, 0f, 0f, h, solid(wallpaper.top), solid(wallpaper.bottom), Shader.TileMode.CLAMP)
            canvas.drawRect(0f, 0f, w, h, paint)
            paint.shader = null
            for (s in wallpaper.shapes) {
                paint.color = solid(s.color)
                paint.alpha = (s.alpha * 255).toInt()
                val r = s.size * w
                if (s.heart) canvas.drawPath(heart(s.x * w, s.y * h, r), paint)
                else canvas.drawCircle(s.x * w, s.y * h, r, paint)
            }
            paint.alpha = 255
        }
        if (night) canvas.drawColor(Color.argb(115, 0, 0, 0))
        canvas.restore()
    }

    private fun solid(color: Int) = color or (0xFF shl 24)

    private fun heart(x: Float, y: Float, r: Float) = Path().apply {
        moveTo(x, y + r)
        cubicTo(x - 1.6f * r, y - 0.1f * r, x - 0.7f * r, y - 1.2f * r, x, y - 0.4f * r)
        cubicTo(x + 0.7f * r, y - 1.2f * r, x + 1.6f * r, y - 0.1f * r, x, y + r)
        close()
    }

    override fun setAlpha(alpha: Int) {}
    override fun setColorFilter(filter: ColorFilter?) {}
    @Deprecated("Drawable's own") override fun getOpacity() = PixelFormat.OPAQUE
}
