package com.droiddeck.launcher.stores.drop

import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.ConscryptMode
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@ConscryptMode(ConscryptMode.Mode.OFF)
class DropApiTest {
    private class FakeTransport(private val replies: MutableList<DropResponse>) : DropTransport {
        val requests = ArrayList<DropRequest>()
        override fun execute(request: DropRequest): DropResponse {
            requests += request
            return replies.removeAt(0)
        }
    }

    private fun json(text: String) = DropResponse(200, text.toByteArray(StandardCharsets.UTF_8), "application/json")
    private fun text(value: String) = DropResponse(200, value.toByteArray(StandardCharsets.UTF_8), "text/plain")

    private fun session(): DropSession {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        val body = Base64.getMimeEncoder().encodeToString(pair.private.encoded)
        val pem = "-----BEGIN PRIVATE KEY-----\n$body\n-----END PRIVATE KEY-----"
        return DropSession(DropCredentials("https://drop.example.com", "server", "client", pem, "cert", "account", "Player"))
    }

    @Test fun libraryParsesGamesAndSkipsIncompleteRows() {
        val transport = FakeTransport(mutableListOf(json("""
            [{"id":"g1","mName":"One","mShortDescription":"s","mCoverObjectId":"c"},
             {"id":"","mName":"bad"},
             {"id":"g2","name":"Two","mDescription":"d","developer":"Dev"}]
        """.trimIndent())))
        val games = DropApi.library(session(), transport)
        assertEquals(listOf("g1", "g2"), games.map { it.id })
        assertEquals("One", games[0].title)
        assertEquals("Two", games[1].title)
        assertEquals("Dev", games[1].developer)
        assertTrue(transport.requests.single().headers["Authorization"]!!.startsWith("JWT client "))
    }

    @Test fun versionsReadRequiredContentAndIds() {
        val transport = FakeTransport(mutableListOf(json("""
            [{"versionId":"v1","platform":"Windows","requiredContent":["DLC"]},
             {"id":"v2","platform":"Windows","size":42},
             {"platform":"Windows"}]
        """.trimIndent())))
        val versions = DropApi.versions(session(), "g1", transport)
        assertEquals(listOf("v1", "v2"), versions.map { it.versionId })
        assertEquals(listOf("DLC"), versions[0].requiredContent)
        assertEquals(42L, versions[1].size)
        assertEquals("g1", versions[1].gameId)
    }

    @Test fun versionReadsLaunchesAndEmulatorFlag() {
        val transport = FakeTransport(mutableListOf(json("""
            {"launches":[{"command":"bin/game.exe","args":["-a","-b"]},{"executable":""}],
             "setups":[{"executable":"setup.exe"}],"emulator":true}
        """.trimIndent())))
        val detail = DropApi.version(session(), "g1", "v1", transport)
        assertTrue(detail.emulator)
        assertEquals(1, detail.launches.size)
        assertEquals("bin/game.exe", detail.launches[0].command)
        assertEquals(listOf("-a", "-b"), detail.launches[0].args)
        assertEquals("setup.exe", detail.setups.single().command)
    }

    @Test fun manifestKeepsRawTextAndLongTimeout() {
        val raw = """{"manifests":{}}"""
        val transport = FakeTransport(mutableListOf(text(raw)))
        assertEquals(raw, DropApi.manifest(session(), "v 1", transport))
        val request = transport.requests.single()
        assertTrue(request.url.endsWith("/api/v1/client/game/manifest?version=v%201"))
        assertEquals(120_000, request.timeoutMs)
    }

    @Test fun depotManifestAcceptsArraysObjectsAndStrings() {
        val transport = FakeTransport(mutableListOf(json("""
            {"content":{"g1":["v1",{"versionId":"v2"},{"name":"skip"}],"g2":{"versionId":"v3"},"g3":[]}}
        """.trimIndent())))
        val index = DropApi.depotManifest("https://depot.example.com/", transport)
        assertEquals(setOf("v1", "v2"), index.versions["g1"])
        assertEquals(setOf("v3"), index.versions["g2"])
        assertEquals(null, index.versions["g3"])
        assertEquals("https://depot.example.com/manifest.json", transport.requests.single().url)
    }

    @Test fun depotListAndChunkUrlUseEndpoint() {
        val transport = FakeTransport(mutableListOf(json("""[{"endpoint":"https://a.example.com"},{"url":"https://b.example.com/"}]""")))
        val depots = DropApi.depots(session(), transport)
        assertEquals(listOf("https://a.example.com", "https://b.example.com/"), depots.map { it.endpoint })
        assertEquals(
            "https://a.example.com/content/g%201/v%2F1/chunk",
            DropApi.chunkUrl("https://a.example.com/", "g 1", "v/1", "chunk"),
        )
    }
    @Test fun initiatePostsTheCodeModeRequest() {
        val transport = FakeTransport(mutableListOf(text("  code-123\n")))
        assertEquals("code-123", DropApi.initiate("https://drop.example.com/base", transport))
        val request = transport.requests.single()
        assertEquals("POST", request.method)
        assertEquals("https://drop.example.com/base/api/v1/client/auth/initiate", request.url)
        assertEquals("application/json", request.headers["Content-Type"])
        val body = org.json.JSONObject(String(request.body!!, StandardCharsets.UTF_8))
        assertEquals("DroidDeck", body.getString("name"))
        assertEquals("linux", body.getString("platform"))
        assertEquals("code", body.getString("mode"))
        assertEquals(0, body.getJSONObject("capabilities").length())
    }

    @Test fun handshakeKeepsTheGrantedClientIdAndRejectsMissingKeys() {
        val transport = FakeTransport(mutableListOf(json("""{"private":"pem","certificate":"cert","id":"granted"}""")))
        val credentials = DropApi.handshake("https://drop.example.com", HandshakeGrant("requested", "token-1"), transport)
        assertEquals("granted", credentials.clientId)
        assertEquals("pem", credentials.privatePem)
        assertEquals(DropAuth.serverId("https://drop.example.com"), credentials.serverId)
        val body = org.json.JSONObject(String(transport.requests.single().body!!, StandardCharsets.UTF_8))
        assertEquals("requested", body.getString("clientId"))
        assertEquals("token-1", body.getString("token"))

        val missing = FakeTransport(mutableListOf(json("""{"private":"pem"}""")))
        val failure = runCatching { DropApi.handshake("https://drop.example.com", HandshakeGrant("c", "t"), missing) }.exceptionOrNull()
        assertTrue(failure is DropHttpException)
        assertEquals(502, (failure as DropHttpException).status)
    }

    @Test fun authorizedCallsCarryTheJwtScheme() {
        val transport = FakeTransport(mutableListOf(json("""{"id":"user-1","displayName":"Player"}""")))
        val user = DropApi.user(session(), transport)
        assertEquals("user-1", user.id)
        assertEquals("Player", user.displayName)
        val header = transport.requests.single().headers["Authorization"]!!
        assertTrue(header.startsWith("JWT client "))
        assertEquals(3, header.removePrefix("JWT client ").split(".").size)
    }

}
