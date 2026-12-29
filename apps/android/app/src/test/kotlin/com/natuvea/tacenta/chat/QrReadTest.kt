package com.natuvea.tacenta.chat

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import kotlin.random.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Frames as the camera gives them: a brightness plane, rows possibly padded. */
class QrReadTest {
    // The shape of a real code: 378 characters of `TACENTA-VERIFY:` and
    // base45. Real codes run 375 to 378; every length from 330 to 430 was
    // read at 58 sizes. zxing's detector misreads some shorter texts (110,
    // 160, 170, 190 characters) at every size though Apple's reader reads
    // them; no real code is that short.
    private val code = ("TACENTA-VERIFY:-30790L*QB/GH78/G4J1MCGWI 7498F:TGV4DAM2Z128G2FF0\$V0\$VA4/UW-7O9" +
        "%71BL/FM/VC 7K0\$OT9J1AA1LQ+".repeat(12)).take(378)

    /** A 1280x720 frame with [text]'s code drawn in the middle, mid-grey around it. */
    private fun frame(
        stride: Int, side: Int = 600, text: String = code, how: Map<EncodeHintType, Any> = emptyMap(),
    ): ByteArray {
        val (w, h) = 1280 to 720
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, side, side, how)
        val plane = ByteArray(stride * h) { 0x80.toByte() }
        val (x0, y0) = (w - side) / 2 to (h - side) / 2
        for (y in 0 until side) for (x in 0 until side) {
            plane[(y0 + y) * stride + x0 + x] = if (matrix[x, y]) 0x10 else 0xF0.toByte()
        }
        return plane
    }

    @Test fun readsAPackedFrame() =
        assertEquals(code, QrRead.fromLuminance(frame(1280), 1280, 720, 1280))

    @Test fun readsAFrameWithPaddedRows() =
        assertEquals(code, QrRead.fromLuminance(frame(1344), 1280, 720, 1344))

    /**
     * As the site draws an organisation's code: version 5, level L. The
     * reader misses about one frame in 250 of these, at no size in
     * particular; a camera gives many frames.
     */
    @Test fun readsAnOrganisationsCode() {
        val how = mapOf(EncodeHintType.QR_VERSION to 5, EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L)
        val random = Random(1)
        repeat(20) {
            val key = "tct_" + List(64) { "0123456789abcdef"[random.nextInt(16)] }.joinToString("")
            val read = (180..700 step 20).map { QrRead.fromLuminance(frame(1280, it, key, how), 1280, 720, 1280) }
            assertTrue("$read", read.count { it == key } >= read.size - 1 && read.all { it == key || it == null })
        }
    }

    @Test fun readsNothingWhereThereIsNoCode() =
        assertNull(QrRead.fromLuminance(ByteArray(1280 * 720) { 0x80.toByte() }, 1280, 720, 1280))
}
