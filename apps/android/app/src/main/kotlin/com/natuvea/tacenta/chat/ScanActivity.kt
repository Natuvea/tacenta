package com.natuvea.tacenta.chat

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Gravity
import android.view.OrientationEventListener
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Whether the list of open apps shows no picture of this screen. */
fun Activity.keepSecret(secret: Boolean) {
    if (Build.VERSION.SDK_INT >= 33) {
        setRecentsScreenshotEnabled(!secret)
    } else {
        window.setFlags(
            if (secret) WindowManager.LayoutParams.FLAG_SECURE else 0,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
    }
}

/**
 * Scans a friend's code, or that of the extra [WHOSE], with the back camera
 * and returns its text as the extra [TEXT]. Frames are read on the phone; nothing is sent anywhere.
 * With the extra [PHOTO] it takes a picture instead, for [taken]: only this
 * app gets it, not the phone's gallery.
 */
class ScanActivity : Activity() {
    private lateinit var preview: TextureView
    private lateinit var hint: TextView
    private var camera: CameraDevice? = null
    private var reader: ImageReader? = null
    private val thread = HandlerThread("scan").apply { start() }
    private val handler = Handler(thread.looper)
    private val decoder = Executors.newSingleThreadExecutor()
    private val busy = AtomicBoolean(false)
    private val done = AtomicBoolean(false)
    private val photo by lazy { intent.getBooleanExtra(PHOTO, false) }
    private val whose by lazy { intent.getStringExtra(WHOSE) ?: "friend" }
    private val asks get() = if (photo) "Take a picture for this chat" else "Point the camera at your $whose's code"
    private lateinit var shutter: Button
    /** On screen: the camera runs only then. */
    @Volatile private var watching = false
    /** How far the phone is turned from upright, in quarters. */
    private var quarters = 0
    private val turning by lazy {
        object : OrientationEventListener(this) {
            // Lying flat it does not know, and the last answer stays.
            override fun onOrientationChanged(degrees: Int) {
                if (degrees != ORIENTATION_UNKNOWN) quarters = (degrees + 45) / 90 % 4
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The whole key may be in front of the camera.
        keepSecret(whose == ORGANISATION)
        preview = TextureView(this)
        hint = TextView(this).apply {
            text = asks
            setTextColor(Color.WHITE)
            textSize = 18f
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
            setBackgroundColor(Color.argb(140, 0, 0, 0))
            // Android 15 draws under the status bar: keep the words below it.
            setOnApplyWindowInsetsListener { v, insets ->
                val top = insets.getInsets(android.view.WindowInsets.Type.systemBars()).top
                v.setPadding(48, 48 + top, 48, 48)
                insets
            }
        }
        // No codes are looked for in a picture.
        if (photo) done.set(true)
        shutter = Button(this).apply {
            text = "Take photo"
            isAllCaps = false
            visibility = View.INVISIBLE
            setOnClickListener {
                val seen = preview.bitmap ?: return@setOnClickListener
                // The screen stays upright when the phone is turned.
                taken = if (quarters == 0) seen else Bitmap.createBitmap(seen, 0, 0, seen.width, seen.height,
                    Matrix().apply { postRotate(quarters * 90f) }, true)
                setResult(RESULT_OK)
                finish()
            }
        }
        setContentView(FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
            addView(preview, FrameLayout.LayoutParams(-1, -1, Gravity.CENTER))
            addView(hint, FrameLayout.LayoutParams(-1, -2, Gravity.TOP))
            addView(Button(this@ScanActivity).apply {
                text = "Cancel"
                isAllCaps = false
                setOnClickListener { finish() }
            }, FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply {
                bottomMargin = 120
            })
            addView(shutter, FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply {
                bottomMargin = 300
            })
        })
        if (!allowed()) requestPermissions(arrayOf(Manifest.permission.CAMERA), ASK)
    }

    private fun allowed() = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    override fun onStart() {
        super.onStart()
        watching = true
        if (photo) turning.enable()
        if (allowed()) whenReady()
    }

    /** The camera is for others while this is not on screen. */
    override fun onStop() {
        watching = false
        turning.disable()
        shutter.visibility = View.INVISIBLE
        handler.post { stopCamera() }
        super.onStop()
    }

    /** On the camera's thread, like all that starts it. */
    private fun stopCamera() {
        camera?.close()
        camera = null
        reader?.close()
        reader = null
    }

    private fun failed() = runOnUiThread {
        shutter.visibility = View.INVISIBLE
        hint.text = "The camera stopped. Close this and try again."
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
        if (code != ASK) return
        if (results.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            whenReady()
        } else {
            hint.text = "Tacenta needs the camera to ${if (photo) "take a picture" else "read your $whose's code"}. " +
                "You can allow it in Settings."
        }
    }

    private fun whenReady() {
        if (preview.isAvailable) handler.post { open() } else preview.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(s: SurfaceTexture, w: Int, h: Int) { handler.post { open() } }
            override fun onSurfaceTextureSizeChanged(s: SurfaceTexture, w: Int, h: Int) {}
            override fun onSurfaceTextureDestroyed(s: SurfaceTexture) = true
            override fun onSurfaceTextureUpdated(s: SurfaceTexture) {}
        }
    }

    private fun open() {
        if (!watching || camera != null || opening) return
        try {
            openCamera()
        } catch (e: Exception) {
            // The phone's owner may not allow it, or another app has it.
            opening = false
            failed()
        }
    }

    /** The camera was asked for and has not answered. */
    private var opening = false

    @SuppressLint("MissingPermission") // asked for above
    private fun openCamera() {
        val manager = getSystemService(CAMERA_SERVICE) as CameraManager
        val id = manager.cameraIdList.firstOrNull {
            manager.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) ==
                CameraCharacteristics.LENS_FACING_BACK
        } ?: manager.cameraIdList.firstOrNull()
        if (id == null) {
            runOnUiThread { hint.text = "This phone has no camera." }
            return
        }
        val sizes = manager.getCameraCharacteristics(id)
            .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)!!
            .getOutputSizes(ImageFormat.YUV_420_888)
        val size = choose(sizes)
        fitPreview(size)
        opening = true
        manager.openCamera(id, object : CameraDevice.StateCallback() {
            override fun onOpened(device: CameraDevice) {
                opening = false
                if (!watching) return device.close()
                camera = device
                try { start(device, size) } catch (e: Exception) { stopCamera(); failed() }
            }
            override fun onDisconnected(device: CameraDevice) = lost(device)
            override fun onError(device: CameraDevice, error: Int) = lost(device)
            private fun lost(device: CameraDevice) {
                opening = false
                device.close()
                stopCamera()
                if (watching) failed()
            }
        }, handler)
    }

    /** About 720p: enough for a code across the screen, light to decode. A picture gets more. */
    private fun choose(sizes: Array<Size>): Size =
        sizes.filter { it.width <= 1920 && it.height <= 1080 }
            .minByOrNull { kotlin.math.abs(it.width * it.height - if (photo) 1920 * 1080 else 1280 * 720) }
            ?: sizes.first()

    /** The sensor is sideways in a phone held upright: keep the picture's shape. */
    private fun fitPreview(size: Size) = runOnUiThread {
        val width = resources.displayMetrics.widthPixels
        preview.layoutParams = FrameLayout.LayoutParams(width, width * size.width / size.height, Gravity.CENTER)
    }

    private fun start(device: CameraDevice, size: Size) {
        val texture = preview.surfaceTexture ?: return
        texture.setDefaultBufferSize(size.width, size.height)
        val shown = Surface(texture)
        val frames = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
        reader = frames
        frames.setOnImageAvailableListener({ r ->
            val image = r.acquireLatestImage() ?: return@setOnImageAvailableListener
            if (done.get() || !busy.compareAndSet(false, true)) {
                image.close()
                return@setOnImageAvailableListener
            }
            val plane = image.planes[0]
            val bytes = ByteArray(plane.buffer.remaining()).also { plane.buffer.get(it) }
            val (w, h, stride) = Triple(image.width, image.height, plane.rowStride)
            image.close()
            decoder.execute {
                val text = QrRead.fromLuminance(bytes, w, h, stride)
                if (text != null && done.compareAndSet(false, true)) {
                    runOnUiThread {
                        setResult(RESULT_OK, Intent().putExtra(TEXT, text))
                        finish()
                    }
                }
                busy.set(false)
            }
        }, handler)
        val outputs = listOf(OutputConfiguration(shown), OutputConfiguration(frames.surface))
        device.createCaptureSession(SessionConfiguration(
            SessionConfiguration.SESSION_REGULAR, outputs, { handler.post(it) },
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    // The person may have left meanwhile.
                    if (!watching || camera !== device) return
                    try { show(session) } catch (e: Exception) { stopCamera(); failed() }
                }
                private fun show(session: CameraCaptureSession) {
                    val request = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                        addTarget(shown)
                        addTarget(frames.surface)
                        set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                    }.build()
                    session.setRepeatingRequest(request, null, handler)
                    runOnUiThread {
                        hint.text = asks
                        if (photo && watching) shutter.visibility = View.VISIBLE
                    }
                }
                override fun onConfigureFailed(session: CameraCaptureSession) {
                    failed()
                }
            },
        ))
    }

    override fun onDestroy() {
        // All on the camera's thread and in this order: a frame still under
        // way may need the decoder, and a camera still opening must be heard
        // to be closed.
        handler.post { stopCamera(); decoder.shutdownNow(); thread.quitSafely() }
        super.onDestroy()
    }

    companion object {
        const val TEXT = "text"
        const val PHOTO = "photo"
        const val WHOSE = "whose"
        const val ORGANISATION = "organisation"
        /** The last picture, until whoever asked for it takes it. */
        var taken: Bitmap? = null
        private const val ASK = 1
    }
}
