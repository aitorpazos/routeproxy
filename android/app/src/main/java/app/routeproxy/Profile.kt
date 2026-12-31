package app.routeproxy

import android.content.Context
import android.net.Uri
import android.util.AtomicFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

internal object Profile {
    private const val LIMIT = 256 * 1024
    val DEFAULT = """
        version = 1
        default = "local"
        unknown_ip = "deny"

        [listen]
        socks5 = "127.0.0.1:1080"
        http = "127.0.0.1:8080"
        dns = "127.0.0.1:1053"
        pac = "127.0.0.1:8090"

        [exits.local]
        kind = "direct"
        pac = "through"
        dns = "system"
    """.trimIndent() + "\n"

    private fun file(context: Context) = AtomicFile(File(context.noBackupFilesDir, "profile.toml"))
    fun dataDirectory(context: Context): String = File(context.noBackupFilesDir, "engine").also {
        check(it.isDirectory || it.mkdirs() || it.isDirectory)
    }.absolutePath

    @Synchronized fun load(context: Context): String = try {
        file(context).openRead().use { decode(it) }
    } catch (_: FileNotFoundException) {
        DEFAULT
    }

    @Synchronized fun save(context: Context, text: String) {
        val bytes = text.toByteArray(Charsets.UTF_8)
        require(bytes.size <= LIMIT)
        val file = file(context)
        val stream = file.startWrite()
        try {
            stream.write(bytes)
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
    }

    fun import(context: Context, uri: Uri): String = context.contentResolver.openInputStream(uri)?.use { decode(it) }
        ?: error("Import unavailable")

    private fun decode(input: java.io.InputStream): String {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            require(out.size() + count <= LIMIT)
            out.write(buffer, 0, count)
        }
        return Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(out.toByteArray()))
            .toString().removePrefix("\uFEFF")
    }
}
