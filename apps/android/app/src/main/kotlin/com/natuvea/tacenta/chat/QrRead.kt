package com.natuvea.tacenta.chat

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/**
 * Reads a QR code from a camera frame's brightness plane (the Y of
 * YUV_420_888). Everything happens on the phone. Kept apart from the
 * camera so a test can feed it frames.
 */
object QrRead {
    private val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
    )

    /**
     * The text of the code in the frame, or `null` if none is read.
     * [rowStride] is the plane's bytes per row, which may be more than
     * [width].
     */
    fun fromLuminance(plane: ByteArray, width: Int, height: Int, rowStride: Int): String? {
        val packed = if (rowStride == width) plane else ByteArray(width * height).also { out ->
            for (row in 0 until height) System.arraycopy(plane, row * rowStride, out, row * width, width)
        }
        val source = PlanarYUVLuminanceSource(packed, width, height, 0, 0, width, height, false)
        return try {
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (e: NotFoundException) {
            null
        } catch (e: ReaderException) {
            null
        }
    }
}
