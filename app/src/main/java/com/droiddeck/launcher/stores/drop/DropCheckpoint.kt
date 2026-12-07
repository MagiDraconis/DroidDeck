package com.droiddeck.launcher.stores.drop

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import org.json.JSONArray
import org.json.JSONObject

internal data class DropChunkKey(val versionId: String, val chunkId: String) {
    val storageKey: String get() = "$versionId\n$chunkId"
    fun toJson() = JSONObject().put("versionId", versionId).put("chunkId", chunkId)
}

internal data class DropFragmentDigest(
    val path: String,
    val start: Long,
    val length: Long,
    val sha256: String,
) {
    fun toJson() = JSONObject().put("path", path).put("start", start).put("length", length).put("sha256", sha256)

    companion object {
        fun fromJson(json: JSONObject): DropFragmentDigest? {
            val path = json.optString("path")
            val sha = json.optString("sha256")
            if (path.isBlank() || sha.length != 64) return null
            val start = json.optLong("start", -1)
            val length = json.optLong("length", -1)
            if (start < 0 || length < 0) return null
            return DropFragmentDigest(path, start, length, sha)
        }
    }
}

internal class DropJobRecord(
    val localId: String,
    val serverId: String,
    val accountId: String,
    val gameId: String,
    val targetRoot: String,
    val installFolder: String,
    val title: String,
    val cover: String?,
    val sizeBytes: Long,
    var versionId: String?,
    var manifestFingerprint: String?,
    var state: String,
    val completed: LinkedHashMap<String, List<DropFragmentDigest>> = LinkedHashMap(),
    val createdAt: Long = System.currentTimeMillis(),
    var updatedAt: Long = System.currentTimeMillis(),
) {
    fun isComplete(key: DropChunkKey): Boolean = completed.containsKey(key.storageKey)

    fun completedCount(): Int = completed.size

    fun toJson(): JSONObject {
        val chunks = JSONArray()
        for ((key, digests) in completed) {
            val newline = key.indexOf('\n')
            if (newline <= 0 || newline == key.length - 1) continue
            chunks.put(
                JSONObject()
                    .put("versionId", key.substring(0, newline))
                    .put("chunkId", key.substring(newline + 1))
                    .put("writtenFragments", JSONArray(digests.map { it.toJson() })),
            )
        }
        return JSONObject()
            .put("schemaVersion", SCHEMA)
            .put("localId", localId)
            .put("serverId", serverId)
            .put("accountId", accountId)
            .put("gameId", gameId)
            .put("versionId", versionId ?: JSONObject.NULL)
            .put("manifestFingerprint", manifestFingerprint ?: JSONObject.NULL)
            .put("targetRoot", targetRoot)
            .put("installFolder", installFolder)
            .put("catalog", JSONObject().put("title", title).put("cover", cover ?: "").put("size", sizeBytes))
            .put("state", state)
            .put("completed", chunks)
            .put("createdAt", createdAt)
            .put("updatedAt", updatedAt)

    }

    companion object {
        const val SCHEMA = 1
        val STATES = setOf("active", "paused", "failed", "cancelled")

        fun fromJson(json: JSONObject): DropJobRecord? {
            if (json.optInt("schemaVersion") != SCHEMA) return null
            val localId = json.optString("localId")
            val serverId = json.optString("serverId")
            val accountId = json.optString("accountId")
            val gameId = json.optString("gameId")
            val targetRoot = json.optString("targetRoot")
            val installFolder = json.optString("installFolder")
            val catalog = json.optJSONObject("catalog") ?: JSONObject()
            val title = catalog.optString("title")
            val state = json.optString("state")
            if (listOf(localId, serverId, accountId, gameId, targetRoot, installFolder, title).any { it.isBlank() }) return null
            if (state !in STATES) return null
            val completed = LinkedHashMap<String, List<DropFragmentDigest>>()
            val entries = json.optJSONArray("completed")
            if (entries != null) {
                for (index in 0 until entries.length()) {
                    val entry = entries.optJSONObject(index) ?: continue
                    val versionId = entry.optString("versionId")
                    val chunkId = entry.optString("chunkId")
                    if (versionId.isBlank() || chunkId.isBlank()) continue
                    val fragments = entry.optJSONArray("writtenFragments") ?: JSONArray()
                    val digests = (0 until fragments.length()).mapNotNull { i -> fragments.optJSONObject(i)?.let(DropFragmentDigest::fromJson) }
                    if (digests.size != fragments.length()) continue
                    completed[DropChunkKey(versionId, chunkId).storageKey] = digests
                }
            } else {
                val legacy = json.optJSONObject("completed")
                legacy?.keys()?.forEach { key ->
                    val array = legacy.optJSONArray(key) ?: return@forEach
                    val digests = (0 until array.length()).mapNotNull { i -> array.optJSONObject(i)?.let(DropFragmentDigest::fromJson) }
                    if (digests.size == array.length()) completed[key] = digests
                }
            }
            return DropJobRecord(
                localId = localId,
                serverId = serverId,
                accountId = accountId,
                gameId = gameId,
                targetRoot = targetRoot,
                installFolder = installFolder,
                title = title,
                cover = catalog.optString("cover").ifBlank { null },
                sizeBytes = catalog.optLong("size"),
                versionId = json.optString("versionId").ifBlank { null },
                manifestFingerprint = json.optString("manifestFingerprint").ifBlank { null },
                state = state,
                completed = completed,
                createdAt = json.optLong("createdAt"),
                updatedAt = json.optLong("updatedAt"),
            )
        }
    }
}

internal object DropCheckpoint {
    private val locks = java.util.concurrent.ConcurrentHashMap<String, Any>()

    fun dir(context: Context, localId: String): File =
        File(File(File(context.filesDir, "stores/drop/jobs"), localId), "progress.json")

    fun load(context: Context, localId: String): DropJobRecord? {
        val file = dir(context, localId)
        if (!file.isFile) return null
        return runCatching { DropJobRecord.fromJson(JSONObject(file.readText())) }.getOrNull()
    }

    fun list(context: Context): List<DropJobRecord> {
        val root = File(context.filesDir, "stores/drop/jobs")
        return root.listFiles().orEmpty().mapNotNull { it.name.takeIf(String::isNotBlank)?.let { name -> load(context, name) } }
    }

    fun create(context: Context, record: DropJobRecord) = write(context, record)

    fun save(context: Context, record: DropJobRecord) = write(context, record)

    fun pinManifest(context: Context, localId: String, versionId: String, fingerprint: String) {
        mutate(context, localId) { it.versionId = versionId; it.manifestFingerprint = fingerprint }
    }

    fun commitChunk(context: Context, localId: String, key: DropChunkKey, digests: List<DropFragmentDigest>) {
        mutate(context, localId) { it.completed[key.storageKey] = digests; it.state = "active" }
    }

    fun dropChunk(context: Context, localId: String, key: DropChunkKey) {
        mutate(context, localId) { it.completed.remove(key.storageKey) }
    }

    fun markState(context: Context, localId: String, state: String) {
        require(state in DropJobRecord.STATES) { "unknown Drop job state" }
        mutate(context, localId) { it.state = state }
    }

    fun remove(context: Context, localId: String) {
        synchronized(lockFor(localId)) {
            File(context.filesDir, "stores/drop/jobs/$localId").deleteRecursively()
        }
    }

    private fun mutate(context: Context, localId: String, change: (DropJobRecord) -> Unit) {
        synchronized(lockFor(localId)) {
            val record = load(context, localId)
                ?: throw IllegalStateException("Drop job record is missing")
            change(record)
            record.updatedAt = System.currentTimeMillis()
            writeLocked(context, record)
        }
    }

    private fun write(context: Context, record: DropJobRecord) {
        synchronized(lockFor(record.localId)) { writeLocked(context, record) }
    }

    private fun writeLocked(context: Context, record: DropJobRecord) {
        val target = dir(context, record.localId)
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, target.name + ".tmp")
        FileOutputStream(tmp).use { out ->
            out.write(record.toJson().toString().toByteArray(Charsets.UTF_8))
            out.flush()
            out.fd.sync()
        }
        Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    private fun lockFor(localId: String): Any = locks.getOrPut(localId) { Any() }
}
