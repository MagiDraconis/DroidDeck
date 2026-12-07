package com.droiddeck.launcher.stores.drop

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.ConscryptMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@ConscryptMode(ConscryptMode.Mode.OFF)
class DropCheckpointTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private fun jobRoot() = File(context.filesDir, "stores/drop/jobs")

    @Before fun clean() { jobRoot().deleteRecursively() }
    @After fun tidy() { jobRoot().deleteRecursively() }

    private fun record(id: String = "local-1") = DropJobRecord(
        localId = id,
        serverId = "server",
        accountId = "account",
        gameId = "game",
        targetRoot = "/storage/games",
        installFolder = "/storage/games/Drop/Game",
        title = "Game",
        cover = null,
        sizeBytes = 1024,
        versionId = null,
        manifestFingerprint = null,
        state = "active",
    )

    @Test fun roundTripsAJobAndItsChunks() {
        DropCheckpoint.create(context, record())
        DropCheckpoint.pinManifest(context, "local-1", "v1", "abcd")
        val digest = DropFragmentDigest("game.exe", 0, 4, "a".repeat(64))
        DropCheckpoint.commitChunk(context, "local-1", DropChunkKey("v1", "c1"), listOf(digest))

        val loaded = DropCheckpoint.load(context, "local-1")!!
        assertEquals("v1", loaded.versionId)
        assertEquals("abcd", loaded.manifestFingerprint)
        assertEquals("active", loaded.state)
        assertTrue(loaded.isComplete(DropChunkKey("v1", "c1")))
        assertEquals(1, loaded.completedCount())
        assertEquals(listOf(digest), loaded.completed.values.single())
        assertEquals(listOf("local-1"), DropCheckpoint.list(context).map { it.localId })
        val raw = org.json.JSONObject(File(jobRoot(), "local-1/progress.json").readText())
        val entry = raw.getJSONArray("completed").getJSONObject(0)
        assertEquals("v1", entry.getString("versionId"))
        assertEquals("c1", entry.getString("chunkId"))
        assertEquals(64, entry.getJSONArray("writtenFragments").getJSONObject(0).getString("sha256").length)
    }

    @Test fun dropChunkAndStateChangesPersist() {
        DropCheckpoint.create(context, record())
        DropCheckpoint.commitChunk(context, "local-1", DropChunkKey("v1", "c1"), emptyList())
        DropCheckpoint.dropChunk(context, "local-1", DropChunkKey("v1", "c1"))
        DropCheckpoint.markState(context, "local-1", "paused")

        val loaded = DropCheckpoint.load(context, "local-1")!!
        assertFalse(loaded.isComplete(DropChunkKey("v1", "c1")))
        assertEquals("paused", loaded.state)
    }

    @Test fun rejectsUnknownSchemaAndRemovesTheJob() {
        val dir = File(jobRoot(), "broken")
        dir.mkdirs()
        File(dir, "progress.json").writeText("""{"schemaVersion":2,"localId":"broken"}""")
        assertNull(DropCheckpoint.load(context, "broken"))
        DropCheckpoint.remove(context, "broken")
        assertFalse(dir.exists())
    }

    @Test fun refusesUnknownStates() {
        DropCheckpoint.create(context, record())
        val failure = runCatching { DropCheckpoint.markState(context, "local-1", "wat") }.exceptionOrNull()
        assertTrue(failure is IllegalArgumentException)
    }
}
