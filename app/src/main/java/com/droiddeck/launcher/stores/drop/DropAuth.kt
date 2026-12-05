package com.droiddeck.launcher.stores.drop

import android.content.Context
import android.util.Log
import com.droiddeck.launcher.stores.Store
import com.droiddeck.launcher.stores.StoreAccounts
import java.net.URI
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import org.json.JSONObject

internal data class DropIdentity(val serverId: String, val accountId: String)

internal class DropCredentials(
    val serverUrl: String,
    val serverId: String,
    val clientId: String,
    val privatePem: String,
    val certificate: String,
    val accountId: String,
    val displayName: String,
) {
    fun withAccount(user: DropUser) = DropCredentials(
        serverUrl, serverId, clientId, privatePem, certificate, user.id, user.displayName,
    )

    fun toJson() = JSONObject()
        .put("server_url", serverUrl)
        .put("server_id", serverId)
        .put("client_id", clientId)
        .put("private_pem", privatePem)
        .put("certificate", certificate)
        .put("account_id", accountId)
        .put("display_name", displayName)

    companion object {
        fun fromJson(json: JSONObject): DropCredentials? {
            val serverUrl = json.optString("server_url")
            val serverId = json.optString("server_id")
            val clientId = json.optString("client_id")
            val privatePem = json.optString("private_pem")
            val certificate = json.optString("certificate")
            val accountId = json.optString("account_id")
            val displayName = json.optString("display_name")
            if (serverUrl.isBlank() || serverId.isBlank() || clientId.isBlank() || privatePem.isBlank() || accountId.isBlank()) {
                return null
            }
            return DropCredentials(serverUrl, serverId, clientId, privatePem, certificate, accountId, displayName)
        }
    }
}

internal class DropSession(val credentials: DropCredentials) {
    val identity: DropIdentity get() = DropIdentity(credentials.serverId, credentials.accountId)

    @Volatile private var key: PrivateKey? = null

    fun authorizationHeader(nowMs: Long = System.currentTimeMillis()): String {
        val privateKey = key ?: DropAuth.privateKey(credentials.privatePem).also { key = it }
        val nbf = nowMs / 1000
        val header = DropAuth.base64Url("{\"alg\":\"ES384\",\"typ\":\"JWT\"}".toByteArray(Charsets.UTF_8))
        val payload = DropAuth.base64Url(
            JSONObject().put("nbf", nbf).put("exp", nbf + 10).toString().toByteArray(Charsets.UTF_8),
        )
        val input = "$header.$payload"
        val signature = Signature.getInstance("SHA384withECDSA").run {
            initSign(privateKey)
            update(input.toByteArray(Charsets.US_ASCII))
            sign()
        }
        return "JWT ${credentials.clientId} $input.${DropAuth.base64Url(DropAuth.derToJose(signature, 48))}"
    }
}

internal interface DropLoginCallbacks {
    fun status(text: String)
    fun code(code: String, browserUrl: String)
    fun finished(error: String?)
}

internal object DropAuth {
    private const val TAG = "DropAuth"

    @Volatile private var generation = 0

    fun current(context: Context): DropSession? {
        val json = StoreAccounts.read(context, Store.DROP) ?: return null
        val credentials = DropCredentials.fromJson(json) ?: return null
        return DropSession(credentials)
    }

    fun identity(context: Context): DropIdentity? = current(context)?.identity

    fun nextGeneration(): Int = ++generation

    fun isCurrent(gen: Int): Boolean = gen == generation

    fun invalidate() {
        generation++
    }

    fun signIn(context: Context, rawServer: String, callbacks: DropLoginCallbacks) {
        val app = context.applicationContext
        val baseUrl = normalizeServer(rawServer)
        if (baseUrl == null) {
            callbacks.finished("Enter a valid HTTPS server URL without a query or fragment.")
            return
        }
        val gen = nextGeneration()
        try {
            callbacks.status("Preparing sign-in…")
            val code = DropApi.initiate(baseUrl)
            if (!isCurrent(gen)) return
            val grant = DropApi.awaitAuthorization(
                baseUrl, code,
                onListening = {
                    if (isCurrent(gen)) callbacks.code(code, "$baseUrl/client/code")
                },
            )
            if (!isCurrent(gen)) return
            callbacks.status("Finishing sign-in…")
            val credentials = DropApi.handshake(baseUrl, grant)
            val session = DropSession(credentials)
            val user = DropApi.user(session)
            if (!isCurrent(gen)) return
            val final = credentials.withAccount(user)
            StoreAccounts.write(app, Store.DROP, final.toJson())
            if (!isCurrent(gen)) {
                StoreAccounts.clear(app, Store.DROP)
                return
            }
            DropLibrary.forget(app)
            callbacks.finished(null)
        } catch (e: DropHttpException) {
            if (e.status == 401 || e.status == 403) {
                callbacks.finished("The Drop server did not accept the sign-in.")
            } else {
                Log.w(TAG, "sign-in failed with HTTP ${e.status}")
                callbacks.finished("The Drop server could not complete sign-in.")
            }
        } catch (e: DropWebSocketException) {
            Log.w(TAG, "sign-in socket failed: ${e.message}")
            callbacks.finished("The authorization code expired or the connection failed.")
        } catch (e: Exception) {
            Log.w(TAG, "sign-in failed: ${e.javaClass.simpleName}")
            callbacks.finished("Sign-in failed. Check the server URL and try again.")
        }
    }

    fun signOut(context: Context) {
        invalidate()
        val app = context.applicationContext
        StoreAccounts.clear(app, Store.DROP)
        DropLibrary.forget(app)
    }

    fun serverId(baseUrl: String): String =
        sha256Hex(baseUrl.toByteArray(Charsets.UTF_8))

    fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun normalizeServer(raw: String, allowInsecure: Boolean = false): String? {
        val text = raw.trim()
        if (text.isEmpty() || text.length > 2048) return null
        val uri = try { URI(text) } catch (e: Exception) { return null }
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "https" && !(allowInsecure && scheme == "http")) return null
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        val host = uri.host ?: return null
        if (host.isBlank() || host.contains(' ')) return null
        val port = if (uri.port >= 0) ":${uri.port}" else ""
        val rawPath = uri.rawPath.orEmpty()
        if (rawPath.contains("..")) return null
        var path = rawPath.replace(Regex("/+"), "/")
        if (path == "/") path = ""
        path = path.trimEnd('/')
        if (path.split('/').any { it == "." || it == ".." }) return null
        return "$scheme://${host.lowercase()}$port$path"
    }

    fun privateKey(pem: String): PrivateKey {
        val normalized = pem.replace("\\r", "").replace("\\n", "\n")
        val begin = normalized.indexOf("-----BEGIN PRIVATE KEY-----")
        val end = normalized.indexOf("-----END PRIVATE KEY-----")
        if (begin < 0 || end < begin) {
            if (normalized.contains("BEGIN EC PRIVATE KEY")) {
                throw IllegalArgumentException("SEC1 EC keys are not supported; the server must send PKCS#8")
            }
            throw IllegalArgumentException("no PKCS#8 private key")
        }
        val body = normalized.substring(begin + "-----BEGIN PRIVATE KEY-----".length, end)
        val der = Base64.getMimeDecoder().decode(body)
        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der))
    }

    fun base64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun derToJose(der: ByteArray, size: Int): ByteArray {
        var offset = 0
        fun length(): Int {
            val first = der[offset++].toInt() and 0xff
            if (first and 0x80 == 0) return first
            val count = first and 0x7f
            if (count == 0 || count > 4) throw IllegalArgumentException("bad DER length")
            var value = 0
            repeat(count) { value = (value shl 8) or (der[offset++].toInt() and 0xff) }
            return value
        }
        if (der[offset++].toInt() and 0xff != 0x30) throw IllegalArgumentException("bad DER sequence")
        length()
        val out = ByteArray(size * 2)
        for (part in 0 until 2) {
            if (der[offset++].toInt() and 0xff != 0x02) throw IllegalArgumentException("bad DER integer")
            val len = length()
            var start = offset
            val end = offset + len
            offset = end
            while (start < end - 1 && der[start].toInt() == 0) start++
            val valueLength = end - start
            if (valueLength > size) throw IllegalArgumentException("signature component is too large")
            System.arraycopy(der, start, out, part * size + size - valueLength, valueLength)
        }
        return out
    }
}

internal class DropWebSocketException(message: String) : Exception(message)
