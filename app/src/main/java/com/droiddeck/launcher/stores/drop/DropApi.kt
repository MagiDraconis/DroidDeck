package com.droiddeck.launcher.stores.drop

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import org.json.JSONArray
import org.json.JSONObject

internal class DropHttpException(val status: Int, message: String) : Exception(message)

internal data class DropRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    val body: ByteArray? = null,
    val timeoutMs: Int = 30_000,
)

internal data class DropResponse(val status: Int, val body: ByteArray, val contentType: String) {
    fun text(): String = body.toString(StandardCharsets.UTF_8)
    fun json(): JSONObject = JSONObject(text())
    fun array(): JSONArray = JSONArray(text())
}

internal interface DropTransport {
    fun execute(request: DropRequest): DropResponse
}

internal object DropHttpTransport : DropTransport {
    override fun execute(request: DropRequest): DropResponse {
        var url = request.url
        var body = request.body
        var method = request.method
        for (hop in 0..4) {
            val connection = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = request.timeoutMs
                readTimeout = request.timeoutMs
                instanceFollowRedirects = false
                useCaches = false
                for ((name, value) in request.headers) setRequestProperty(name, value)
                if (body != null) {
                    doOutput = true
                    setFixedLengthStreamingMode(body.size)
                    outputStream.use { it.write(body) }
                }
            }
            val status = try {
                connection.responseCode
            } catch (e: Exception) {
                connection.disconnect()
                throw e
            }
            if (status in 300..399) {
                val location = connection.getHeaderField("Location")
                connection.disconnect()
                if (location.isNullOrBlank()) throw DropHttpException(status, "redirect without a location")
                val next = URI(url).resolve(location)
                if (!sameOrigin(url, next.toString())) {
                    throw DropHttpException(status, "redirect to an untrusted origin was refused")
                }
                url = next.toString()
                if (status != 307 && status != 308) { method = "GET"; body = null }
                continue
            }
            val stream = if (status >= 400) connection.errorStream else connection.inputStream
            val bytes = stream?.use { input -> ByteArrayOutputStream().also { out -> input.copyTo(out) }.toByteArray() } ?: ByteArray(0)
            val type = connection.contentType.orEmpty()
            connection.disconnect()
            if (status >= 400) throw DropHttpException(status, "HTTP $status")
            return DropResponse(status, bytes, type)
        }
        throw DropHttpException(310, "too many redirects")
    }

    private fun sameOrigin(a: String, b: String): Boolean {
        val x = URI(a)
        val y = URI(b)
        return x.scheme == y.scheme && x.host.equals(y.host, ignoreCase = true) && effectivePort(x) == effectivePort(y)
    }

    private fun effectivePort(uri: URI): Int = if (uri.port >= 0) uri.port else if (uri.scheme == "https") 443 else 80
}

internal data class DropUser(val id: String, val displayName: String)

internal data class DropGame(
    val id: String,
    val title: String,
    val shortDescription: String,
    val description: String,
    val coverObjectId: String,
    val bannerObjectId: String,
    val iconObjectId: String,
    val developer: String,
    val releaseDate: String,
)

internal data class DropVersionOption(
    val gameId: String,
    val versionId: String,
    val platform: String,
    val displayName: String,
    val size: Long,
    val requiredContent: List<String>,
)

internal data class DropLaunch(val command: String, val args: List<String>)

internal data class DropVersionDetail(
    val launches: List<DropLaunch>,
    val setups: List<DropLaunch>,
    val emulator: Boolean,
)

internal data class DropDepot(val endpoint: String)

internal data class DropDepotIndex(val versions: Map<String, Set<String>>)

internal data class DropImage(val mime: String, val bytes: ByteArray)

internal object DropApi {
    private const val JSON = "application/json"

    fun initiate(baseUrl: String, transport: DropTransport = DropHttpTransport): String {
        val response = transport.execute(
            DropRequest(
                "POST", baseUrl + "/api/v1/client/auth/initiate",
                mapOf("Content-Type" to JSON, "Accept" to JSON),
                JSONObject()
                    .put("name", "DroidDeck").put("platform", "linux")
                    .put("capabilities", JSONObject()).put("mode", "code")
                    .toString().toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val text = response.text().trim()
        if (text.isEmpty()) throw DropHttpException(502, "authorization code response was empty")
        if (text.startsWith("\"")) return JSONArray("[$text]").getString(0)
        val json = runCatching { JSONObject(text) }.getOrNull()
        val code = json?.optString("code").orEmpty()
        if (code.isNotEmpty()) return code
        return text
    }

    fun awaitAuthorization(
        baseUrl: String,
        code: String,
        onListening: () -> Unit,
        timeoutMs: Long = 180_000,
    ): HandshakeGrant = DropWebSocket.awaitToken(wsBase(baseUrl) + "/api/v1/client/auth/code/ws", code, onListening, timeoutMs)

    fun handshake(
        baseUrl: String,
        grant: HandshakeGrant,
        transport: DropTransport = DropHttpTransport,
    ): DropCredentials {
        val response = transport.execute(
            DropRequest(
                "POST", baseUrl + "/api/v1/client/auth/handshake",
                mapOf("Content-Type" to JSON, "Accept" to JSON),
                JSONObject().put("clientId", grant.clientId).put("token", grant.token)
                    .toString().toByteArray(StandardCharsets.UTF_8),
            ),
        )
        val json = response.json()
        val private = json.optString("private")
        val certificate = json.optString("certificate")
        val id = json.optString("id").ifEmpty { grant.clientId }
        if (private.isBlank() || certificate.isBlank() || id.isBlank()) {
            throw DropHttpException(502, "handshake response is missing credentials")
        }
        return DropCredentials(
            serverUrl = baseUrl,
            serverId = DropAuth.serverId(baseUrl),
            clientId = id,
            privatePem = private,
            certificate = certificate,
            accountId = "",
            displayName = "",
        )
    }

    fun user(session: DropSession, transport: DropTransport = DropHttpTransport): DropUser {
        val json = authorized(session, "GET", "/api/v1/client/user", null, transport).json()
        val id = json.optString("id")
            .ifEmpty { json.optString("userId") }
            .ifEmpty { json.optString("user_id") }
        if (id.isBlank()) throw DropHttpException(502, "user response has no stable id")
        val name = json.optString("displayName")
            .ifEmpty { json.optString("display_name") }
            .ifEmpty { json.optString("name") }
            .ifEmpty { json.optString("username") }
            .ifEmpty { id }
        return DropUser(id, name)
    }

    fun library(session: DropSession, transport: DropTransport = DropHttpTransport): List<DropGame> {
        val response = authorized(session, "GET", "/api/v1/client/user/library", null, transport)
        val array = runCatching { response.array() }.getOrElse {
            val root = runCatching { response.json() }.getOrNull()
            root?.optJSONArray("games") ?: throw DropHttpException(502, "library response is not a list")
        }
        return (0 until array.length()).mapNotNull { index ->
            val game = array.optJSONObject(index) ?: return@mapNotNull null
            val id = game.optString("id")
            val title = game.optString("mName").ifEmpty { game.optString("name") }
            if (id.isBlank() || title.isBlank()) return@mapNotNull null
            DropGame(
                id = id,
                title = title,
                shortDescription = game.optString("mShortDescription"),
                description = game.optString("mDescription"),
                coverObjectId = game.optString("mCoverObjectId"),
                bannerObjectId = game.optString("mBannerObjectId"),
                iconObjectId = game.optString("mIconObjectId"),
                developer = game.optString("developer"),
                releaseDate = game.optString("mReleased"),
            )
        }
    }

    fun game(session: DropSession, gameId: String, transport: DropTransport = DropHttpTransport): DropGame {
        val json = authorized(session, "GET", "/api/v1/client/game/${escape(gameId)}", null, transport).json()
        return DropGame(
            id = json.optString("id").ifEmpty { gameId },
            title = json.optString("mName").ifEmpty { json.optString("name") },
            shortDescription = json.optString("mShortDescription"),
            description = json.optString("mDescription"),
            coverObjectId = json.optString("mCoverObjectId"),
            bannerObjectId = json.optString("mBannerObjectId"),
            iconObjectId = json.optString("mIconObjectId"),
            developer = json.optString("developer"),
            releaseDate = json.optString("mReleased"),
        )
    }

    fun versions(session: DropSession, gameId: String, transport: DropTransport = DropHttpTransport): List<DropVersionOption> {
        val response = authorized(session, "GET", "/api/v1/client/game/${escape(gameId)}/versions", null, transport)
        val array = runCatching { response.array() }.getOrElse {
            runCatching { response.json().optJSONArray("versions") }.getOrNull()
                ?: throw DropHttpException(502, "versions response is not a list")
        }
        return (0 until array.length()).mapNotNull { index ->
            val option = array.optJSONObject(index) ?: return@mapNotNull null
            val versionId = option.optString("versionId").ifEmpty { option.optString("id") }
            if (versionId.isBlank()) return@mapNotNull null
            val required = option.optJSONArray("requiredContent")?.let { list ->
                (0 until list.length()).map { list.optString(it) }.filter { it.isNotBlank() }
            } ?: emptyList()
            DropVersionOption(
                gameId = option.optString("gameId").ifEmpty { gameId },
                versionId = versionId,
                platform = option.optString("platform"),
                displayName = option.optString("displayName"),
                size = option.optLong("size"),
                requiredContent = required,
            )
        }
    }

    fun version(
        session: DropSession,
        gameId: String,
        versionId: String,
        transport: DropTransport = DropHttpTransport,
    ): DropVersionDetail {
        val json = authorized(session, "GET", "/api/v1/client/game/${escape(gameId)}/version/${escape(versionId)}", null, transport).json()
        fun launches(key: String): List<DropLaunch> {
            val array = json.optJSONArray(key) ?: return emptyList()
            return (0 until array.length()).mapNotNull { index ->
                val entry = array.optJSONObject(index) ?: return@mapNotNull null
                val command = entry.optString("command").ifEmpty { entry.optString("executable") }
                if (command.isBlank()) return@mapNotNull null
                val args = entry.optJSONArray("args")?.let { list -> (0 until list.length()).map { list.optString(it) } } ?: emptyList()
                DropLaunch(command, args)
            }
        }
        val emulator = json.has("emulator") && !json.isNull("emulator") && json.opt("emulator") != false
        return DropVersionDetail(launches("launches"), launches("setups"), emulator)
    }

    fun manifest(session: DropSession, versionId: String, transport: DropTransport = DropHttpTransport): String {
        val response = authorized(
            session, "GET", "/api/v1/client/game/manifest?version=${escape(versionId)}", null, transport, timeoutMs = 120_000,
        )
        return response.text()
    }

    fun depots(session: DropSession, transport: DropTransport = DropHttpTransport): List<DropDepot> {
        val response = authorized(session, "GET", "/api/v1/client/depots", null, transport)
        val array = runCatching { response.array() }.getOrElse {
            runCatching { response.json().optJSONArray("depots") }.getOrNull()
                ?: throw DropHttpException(502, "depot response is not a list")
        }
        return (0 until array.length()).mapNotNull { index ->
            val entry = array.optJSONObject(index) ?: return@mapNotNull null
            val endpoint = entry.optString("endpoint").ifEmpty { entry.optString("url") }
            endpoint.takeIf { it.isNotBlank() }?.let { DropDepot(it) }
        }
    }

    fun depotManifest(endpoint: String, transport: DropTransport = DropHttpTransport): DropDepotIndex {
        val root = transport.execute(DropRequest("GET", endpoint.trimEnd('/') + "/manifest.json")).json()
        val content = root.optJSONObject("content") ?: JSONObject()
        val versions = LinkedHashMap<String, Set<String>>()
        content.keys().forEach { gameId ->
            val raw = content.opt(gameId)
            val set = LinkedHashSet<String>()
            when (raw) {
                is JSONArray -> for (i in 0 until raw.length()) {
                    when (val entry = raw.opt(i)) {
                        is String -> set += entry
                        is JSONObject -> entry.optString("versionId").takeIf { it.isNotBlank() }?.let(set::add)
                    }
                }
                is JSONObject -> raw.optString("versionId").takeIf { it.isNotBlank() }?.let(set::add)
            }
            if (set.isNotEmpty()) versions[gameId] = set
        }
        return DropDepotIndex(versions)
    }

    fun objectBytes(
        session: DropSession,
        objectId: String,
        transport: DropTransport = DropHttpTransport,
    ): DropImage {
        val response = authorized(session, "GET", "/api/v1/client/object/${escape(objectId)}", null, transport, maxBytes = 16 * 1024 * 1024)
        return DropImage(response.contentType, response.body)
    }

    fun chunkUrl(endpoint: String, gameId: String, versionId: String, chunkId: String): String =
        endpoint.trimEnd('/') + "/content/${escape(gameId)}/${escape(versionId)}/${escape(chunkId)}"

    internal fun authorized(
        session: DropSession,
        method: String,
        path: String,
        body: ByteArray?,
        transport: DropTransport = DropHttpTransport,
        timeoutMs: Int = 30_000,
        maxBytes: Int = 64 * 1024 * 1024,
    ): DropResponse {
        val headers = linkedMapOf(
            "Accept" to JSON,
            "Authorization" to session.authorizationHeader(),
        )
        if (body != null) headers["Content-Type"] = JSON
        val response = transport.execute(DropRequest(method, session.credentials.serverUrl + path, headers, body, timeoutMs))
        if (response.body.size > maxBytes) throw DropHttpException(502, "response is larger than expected")
        return response
    }

    private fun wsBase(baseUrl: String): String =
        if (baseUrl.startsWith("https://")) "wss://" + baseUrl.removePrefix("https://")
        else "ws://" + baseUrl.removePrefix("http://")

    private fun escape(value: String): String =
        URLEncoder.encode(value, "UTF-8").replace("+", "%20")
}

internal data class HandshakeGrant(val clientId: String, val token: String)
