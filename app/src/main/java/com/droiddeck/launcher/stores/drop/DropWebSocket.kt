package com.droiddeck.launcher.stores.drop

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.json.JSONObject

internal object DropWebSocket {
    private const val GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private const val MAX_MESSAGE = 256 * 1024

    fun awaitToken(url: String, code: String, onListening: () -> Unit, timeoutMs: Long): HandshakeGrant {
        val uri = URI(url)
        val secure = uri.scheme.equals("wss", true)
        if (!secure && !uri.scheme.equals("ws", true)) throw DropWebSocketException("unsupported socket scheme")
        val host = uri.host ?: throw DropWebSocketException("socket URL has no host")
        val port = if (uri.port >= 0) uri.port else if (secure) 443 else 80
        val deadline = System.currentTimeMillis() + timeoutMs
        val socket: Socket = if (secure) {
            (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket()
        } else Socket()
        try {
            socket.connect(InetSocketAddress(host, port), 20_000)
            if (socket is SSLSocket) {
                socket.startHandshake()
            }
            socket.soTimeout = remaining(deadline)
            val input = socket.getInputStream()
            val output = socket.getOutputStream()
            val key = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val accept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1").digest((Base64.getEncoder().encodeToString(key) + GUID).toByteArray(Charsets.US_ASCII)),
            )
            val path = (uri.rawPath?.ifBlank { "/" } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")
            val headers = buildString {
                append("GET $path HTTP/1.1\r\n")
                append("Host: $host")
                if (uri.port >= 0) append(":$port")
                append("\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: ${Base64.getEncoder().encodeToString(key)}\r\n")
                append("Sec-WebSocket-Version: 13\r\n")
                append("Authorization: $code\r\n")
                append("User-Agent: DroidDeck\r\n")
                append("\r\n")
            }
            output.write(headers.toByteArray(Charsets.US_ASCII))
            output.flush()
            val response = readHeaders(input)
            if (!response.line.contains(" 101 ")) throw DropWebSocketException("authorization socket was refused")
            val acceptHeader = response.headers["sec-websocket-accept"]
            if (acceptHeader != accept) throw DropWebSocketException("authorization socket handshake was invalid")
            onListening()
            return readToken(socket, input, output, deadline)
        } catch (e: DropWebSocketException) {
            throw e
        } catch (e: Exception) {
            throw DropWebSocketException(e.javaClass.simpleName)
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun readToken(socket: Socket, input: InputStream, output: OutputStream, deadline: Long): HandshakeGrant {
        var text = ByteArray(0)
        while (System.currentTimeMillis() < deadline) {
            socket.soTimeout = remaining(deadline)
            val frame = readFrame(input) ?: throw DropWebSocketException("authorization socket closed")
            when (frame.opcode) {
                0x1 -> text = frame.payload
                0x0 -> text += frame.payload
                0x8 -> throw DropWebSocketException("authorization socket closed")
                0x9 -> writeFrame(output, 0xA, frame.payload)
                0xA -> {}
                else -> throw DropWebSocketException("unexpected socket frame")
            }
            if (frame.fin && text.isNotEmpty()) {
                val message = text.toString(Charsets.UTF_8)
                text = ByteArray(0)
                val json = runCatching { JSONObject(message) }.getOrNull()
                    ?: throw DropWebSocketException("authorization message is not JSON")
                when (json.optString("type")) {
                    "token" -> {
                        val value = json.optString("value")
                        val slash = value.indexOf('/')
                        if (slash <= 0 || slash == value.length - 1) throw DropWebSocketException("authorization token is malformed")
                        return HandshakeGrant(value.substring(0, slash), value.substring(slash + 1))
                    }
                    "error" -> throw DropWebSocketException("authorization was rejected")
                    else -> Unit
                }
            }
        }
        throw DropWebSocketException("authorization timed out")
    }

    private class Headers(val line: String, val headers: Map<String, String>)

    private fun readHeaders(input: InputStream): Headers {
        val buffer = StringBuilder()
        while (true) {
            val b = input.read()
            if (b < 0) throw EOFException()
            buffer.append(b.toChar())
            if (buffer.length > 32 * 1024) throw DropWebSocketException("socket response is too large")
            if (buffer.endsWith("\r\n\r\n")) break
        }
        val lines = buffer.substring(0, buffer.length - 4).split("\r\n")
        val map = HashMap<String, String>()
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon > 0) map[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
        }
        return Headers(lines.firstOrNull().orEmpty(), map)
    }

    private class Frame(val fin: Boolean, val opcode: Int, val payload: ByteArray)

    private fun readFrame(input: InputStream): Frame? {
        val a = input.read()
        if (a < 0) return null
        val b = input.read()
        if (b < 0) throw EOFException()
        val fin = a and 0x80 != 0
        val opcode = a and 0x0f
        val masked = b and 0x80 != 0
        var length = (b and 0x7f).toLong()
        if (length == 126L) {
            length = ((input.read() and 0xff) shl 8 or (input.read() and 0xff)).toLong()
        } else if (length == 127L) {
            length = 0
            repeat(8) { length = (length shl 8) or (input.read() and 0xff).toLong() }
        }
        if (length < 0 || length > MAX_MESSAGE) throw DropWebSocketException("socket frame is too large")
        val mask = if (masked) ByteArray(4).also { readFully(input, it) } else null
        val payload = ByteArray(length.toInt()).also { readFully(input, it) }
        if (mask != null) for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
        return Frame(fin, opcode, payload)
    }

    private fun writeFrame(output: OutputStream, opcode: Int, payload: ByteArray) {
        val mask = ByteArray(4).also { SecureRandom().nextBytes(it) }
        output.write(0x80 or opcode)
        if (payload.size < 126) {
            output.write(0x80 or payload.size)
        } else if (payload.size <= 0xffff) {
            output.write(0x80 or 126)
            output.write(payload.size shr 8)
            output.write(payload.size and 0xff)
        } else {
            output.write(0x80 or 127)
            repeat(4) { output.write(0) }
            output.write(payload.size shr 24)
            output.write(payload.size shr 16)
            output.write(payload.size shr 8)
            output.write(payload.size)
        }
        output.write(mask)
        val masked = ByteArray(payload.size) { i -> (payload[i].toInt() xor mask[i % 4].toInt()).toByte() }
        output.write(masked)
        output.flush()
    }

    private fun readFully(input: InputStream, buffer: ByteArray) {
        var read = 0
        while (read < buffer.size) {
            val n = input.read(buffer, read, buffer.size - read)
            if (n < 0) throw EOFException()
            read += n
        }
    }

    private fun remaining(deadline: Long): Int {
        val left = deadline - System.currentTimeMillis()
        if (left <= 0) throw DropWebSocketException("authorization timed out")
        return left.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }
}
