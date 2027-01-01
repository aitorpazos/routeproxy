package app.routeproxy

import android.content.Context
import android.util.AtomicFile
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.util.zip.CRC32

// One credential-protected, backup-excluded record. Never consult the editable
// profile here: Save, imports and explicit-proxy sessions are not VPN consent.
internal class VpnSnapshot(path: File) {
    constructor(context: Context) : this(File(context.noBackupFilesDir, "device-vpn.bin"))
    private val file = AtomicFile(path)

    fun exists() = file.baseFile.exists()

    fun validate(request: StartRequest) {
        require(request.mode == RoutingMode.VPN && request.text.isNotBlank())
        Native.requireSuccess(Native.validate(request.text))
        require(Native.requireSuccess(Native.companionName(request.text)).isEmpty())
    }

    // Detect torn/truncated profiles even if the remaining prefix is valid TOML.
    private fun checksum(mode: Int, bytes: ByteArray) = CRC32().apply {
        update(mode)
        update(bytes)
    }.value.toInt()

    fun load(): StartRequest = DataInputStream(file.openRead()).use { input ->
        require(input.readInt() == VERSION)
        val mode = input.readUnsignedByte()
        require(mode in 0..1)
        val expected = input.readInt()
        val size = input.readInt()
        require(size in 1..Profile.LIMIT)
        val bytes = ByteArray(size)
        input.readFully(bytes)
        require(input.read() == -1 && expected == checksum(mode, bytes))
        StartRequest(RoutingMode.VPN, bytes.decodeToString(throwOnInvalidSequence = true), mode == 1).also(::validate)
    }

    // Serialized on the routing worker, including Apply while the VPN is live.
    fun save(request: StartRequest) {
        validate(request)
        val bytes = request.text.encodeToByteArray(throwOnInvalidSequence = true)
        require(bytes.size <= Profile.LIMIT)
        val mode = if (request.synthetic) 1 else 0
        val stream = file.startWrite()
        try {
            DataOutputStream(stream).apply {
                writeInt(VERSION)
                writeByte(mode)
                writeInt(checksum(mode, bytes))
                writeInt(bytes.size)
                write(bytes)
                flush()
            }
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
        // AtomicFile can log a failed rename instead of throwing.
        val stored = load()
        check(stored.text == request.text && stored.synthetic == request.synthetic)
    }

    private companion object { const val VERSION = 1 }
}
