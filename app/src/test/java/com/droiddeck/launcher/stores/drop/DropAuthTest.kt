package com.droiddeck.launcher.stores.drop

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.ConscryptMode
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@ConscryptMode(ConscryptMode.Mode.OFF)
class DropAuthTest {
    private fun credentials(server: String = "https://drop.example.com"): DropCredentials {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        val body = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(pair.private.encoded)
        val pem = "-----BEGIN PRIVATE KEY-----\n$body\n-----END PRIVATE KEY-----\n"
        return DropCredentials(server, DropAuth.serverId(server), "client-1", pem, "cert", "account-1", "Player")
    }

    @Test fun normalizesServersWithoutAmbiguity() {
        assertEquals("https://drop.example.com", DropAuth.normalizeServer(" HTTPS://Drop.Example.com/ "))
        assertEquals("https://drop.example.com/base", DropAuth.normalizeServer("https://drop.example.com//base/"))
        assertEquals("https://drop.example.com:8443", DropAuth.normalizeServer("https://drop.example.com:8443/"))
        assertNull(DropAuth.normalizeServer("http://drop.example.com"))
        assertEquals("http://drop.example.com", DropAuth.normalizeServer("http://drop.example.com", allowInsecure = true))
        assertNull(DropAuth.normalizeServer("https://drop.example.com/?a=1"))
        assertNull(DropAuth.normalizeServer("https://drop.example.com/#x"))
        assertNull(DropAuth.normalizeServer("https://user@drop.example.com"))
        assertNull(DropAuth.normalizeServer("https://drop.example.com/../etc"))
        assertNull(DropAuth.normalizeServer("ftp://drop.example.com"))
        assertNull(DropAuth.normalizeServer("not a url"))
    }

    @Test fun authorizationHeaderIsAnEs384Jwt() {
        val session = DropSession(credentials())
        val header = session.authorizationHeader(1_700_000_000_000L)
        val parts = header.split(" ")
        assertEquals("JWT", parts[0])
        assertEquals("client-1", parts[1])
        val jwt = parts[2].split(".")
        assertEquals(3, jwt.size)
        val payload = JSONObject(String(Base64.getUrlDecoder().decode(jwt[1])))
        assertEquals(1_700_000_000L, payload.getLong("nbf"))
        assertEquals(1_700_000_010L, payload.getLong("exp"))
        assertEquals(96, Base64.getUrlDecoder().decode(jwt[2]).size)
    }

    @Test fun rejectsSec1PrivateKeys() {
        val sec1 = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----"
        val failure = runCatching { DropAuth.privateKey(sec1) }.exceptionOrNull()
        assertNotNull(failure)
        assertTrue(failure!!.message.orEmpty().contains("PKCS#8"))
    }

    @Test fun joseSignaturePadsShortComponents() {
        val der = byteArrayOf(
            0x30, 0x08,
            0x02, 0x01, 0x7f,
            0x02, 0x03, 0x01, 0x00, 0x02,
        )
        val jose = DropAuth.derToJose(der, 4)
        assertEquals(8, jose.size)
        assertEquals(0x7f, jose[3].toInt() and 0xff)
        assertEquals(0x01, jose[5].toInt() and 0xff)
        assertEquals(0x00, jose[6].toInt() and 0xff)
        assertEquals(0x02, jose[7].toInt() and 0xff)
    }
}
