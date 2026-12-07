package com.droiddeck.launcher.stores.drop

import android.content.Context
import android.util.Log
import com.droiddeck.launcher.stores.CatalogItem
import com.droiddeck.launcher.stores.Store
import com.droiddeck.launcher.stores.StoreGameSidecar
import com.droiddeck.launcher.stores.StoreInstallRoot
import com.droiddeck.launcher.stores.StoreInstalls
import com.droiddeck.launcher.stores.StoresState
import com.droiddeck.launcher.stores.download.DownloadQueue
import com.droiddeck.launcher.stores.download.DownloadStage
import com.droiddeck.launcher.stores.formatBytes
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONArray
import org.json.JSONObject

internal class DropInstaller(
    context: Context,
    private val item: CatalogItem,
    private val folder: File,
    private val record: DropJobRecord,
) : DownloadQueue.DownloadJob {
    private val app = context.applicationContext
    private val cancelled = AtomicBoolean(false)
    private val deleteOnCancel = AtomicBoolean(false)

    @Volatile private var running = false
    @Volatile private var plan: DropNative.Plan? = null
    @Volatile private var session: DropSession? = null
    @Volatile private var manifestFingerprint: String? = null

    override fun run(handle: DownloadQueue.JobHandle): String? {
        running = true
        try {
            return install(handle)
        } catch (t: Throwable) {
            if (!cancelled.get() && !handle.isCancelled) {
                runCatching { DropCheckpoint.markState(app, record.localId, "failed") }
            }
            throw t
        } finally {
            running = false
            plan?.close()
            plan = null
        }
    }

    private fun install(handle: DownloadQueue.JobHandle): String? {
        if (!DropNative.ready()) throw IllegalStateException(DropNative.ENGINE_MISSING)
        val session = DropAuth.current(app) ?: throw IllegalStateException("Sign in to Drop to continue this download.")
        this.session = session
        if (session.identity.serverId != record.serverId || session.identity.accountId != record.accountId) {
            throw IllegalStateException("This download belongs to a different Drop account.")
        }
        val gameId = item.extra["gameId"] ?: record.gameId
        if (gameId.isBlank()) throw IllegalStateException("This Drop game is missing its server id.")

        handle.stage(DownloadStage.MANIFEST, "Checking the Windows version")
        val selection = DropLibrary.selectVersion(session, gameId, record.versionId)
        val versionId = selection.option.versionId
        val manifest = DropApi.manifest(session, versionId)
        val nativePlan = DropNative.openPlan(manifest, folder.absolutePath)
            ?: return "The Drop manifest could not be validated."
        plan = nativePlan
        manifestFingerprint = nativePlan.fingerprint

        if (record.versionId != null && record.versionId != versionId) {
            return "The pinned Drop version is not offered any more."
        }
        if (record.manifestFingerprint != null && record.manifestFingerprint != nativePlan.fingerprint) {
            throw IllegalStateException("The Drop manifest changed since this download started. Cancel and retry.")
        }
        DropCheckpoint.pinManifest(app, record.localId, versionId, nativePlan.fingerprint)
        record.versionId = versionId
        record.manifestFingerprint = nativePlan.fingerprint

        val summary = nativePlan.summary() ?: throw IllegalStateException("The Drop plan summary could not be read.")
        val chunksJson = summary.optJSONArray("chunks") ?: JSONArray()
        if (chunksJson.length() == 0) throw IllegalStateException("The Drop manifest has no downloadable chunks.")
        val chunks = (0 until chunksJson.length()).mapNotNull { index ->
            val chunk = chunksJson.optJSONObject(index) ?: return@mapNotNull null
            val version = chunk.optString("version")
            val id = chunk.optString("chunk")
            if (version.isBlank() || id.isBlank()) return@mapNotNull null
            ChunkInfo(version, id, chunk.optLong("length"))
        }
        if (chunks.size != chunksJson.length()) throw IllegalStateException("The Drop plan contains an unreadable chunk.")

        verifyCompleted(nativePlan)

        var done = chunks.filter { record.isComplete(DropChunkKey(it.versionId, it.chunkId)) }.sumOf { it.length }
        val total = chunks.sumOf { it.length }.coerceAtLeast(nativePlan.downloadBytes)
        val remaining = (nativePlan.installBytes - done).coerceAtLeast(0)
        val available = StoreInstallRoot.availableBytes(folder.parentFile ?: folder)
        if (remaining > available) {
            throw IllegalStateException("Not enough space: ${formatBytes(remaining)} needed, ${formatBytes(available)} free.")
        }

        val endpoints = depotEndpoints(session, gameId, versionId)
        if (endpoints.isEmpty()) throw IllegalStateException("No Drop depot offers this version.")
        handle.progress(done, total, "Downloading")

        for (chunk in chunks) {
            if (cancelled.get() || handle.isCancelled) break
            val key = DropChunkKey(chunk.versionId, chunk.chunkId)
            if (record.isComplete(key)) continue
            val result = download(session, nativePlan, chunk, endpoints, handle)
            val written = result?.optJSONArray("written")
            if (written == null) {
                if (cancelled.get() || handle.isCancelled) break
                throw IllegalStateException(result?.optString("message").orEmpty().ifBlank { "A Drop chunk failed to download." })
            }
            val digests = (0 until written.length()).mapNotNull { index ->
                val fragment = written.optJSONObject(index) ?: return@mapNotNull null
                val path = fragment.optString("path")
                val sha = fragment.optString("sha256")
                if (path.isBlank() || sha.length != 64) return@mapNotNull null
                DropFragmentDigest(path, fragment.optLong("start"), fragment.optLong("length"), sha)
            }
            if (digests.size != written.length()) throw IllegalStateException("Drop returned an unreadable fragment digest.")
            DropCheckpoint.commitChunk(app, record.localId, key, digests)
            record.completed[key.storageKey] = digests
            record.state = "active"
            done += chunk.length
            handle.progress(done, total, "Downloading")
        }

        if (cancelled.get() || handle.isCancelled) {
            if (deleteOnCancel.get()) {
                DropCheckpoint.markState(app, record.localId, "cancelled")
                cleanup()
            } else {
                DropCheckpoint.markState(app, record.localId, "paused")
            }
            return null
        }

        handle.stage(DownloadStage.VERIFY, "Checking every file")
        val valid = nativePlan.verifyFiles()?.optBoolean("valid") == true
        if (!valid) throw IllegalStateException("Downloaded files did not match the Drop manifest. Resume to repair.")
        if (record.completedCount() < chunks.size) throw IllegalStateException("Some Drop chunks are still missing. Resume to finish.")

        handle.stage(DownloadStage.INSTALL, "Finishing the installation")
        val launch = selection.detail.launches.firstNotNullOfOrNull { DropCommand.parse(it.command, it.args) }
            ?: throw IllegalStateException("This Drop game has no directly runnable Windows executable.")
        val exe = File(folder, launch.first)
        if (!exe.isFile) throw IllegalStateException("The Drop game's executable is missing after download.")

        val sidecar = StoreGameSidecar(
            store = Store.DROP,
            id = item.id,
            title = item.title,
            exe = launch.first,
            workdir = "",
            args = launch.second,
            installVersion = versionId,
            installedAt = System.currentTimeMillis(),
            cover = item.tallImageUrl ?: item.imageUrl,
            hero = item.imageUrl,
            logo = item.logoUrl,
            extra = mapOf(
                "gameId" to gameId,
                "serverId" to session.identity.serverId,
                "accountId" to session.identity.accountId,
                "versionId" to versionId,
            ),
            cloud = false,
            achievements = false,
        )
        StoreInstalls.complete(app, folder, sidecar)
        if (StoreGameSidecar.read(folder)?.isInstalled != true) throw IllegalStateException("The Drop install record could not be written.")
        DropCheckpoint.remove(app, record.localId)
        StoresState.logLine("Drop installed \"${item.title}\"")
        return folder.absolutePath
    }

    private fun verifyCompleted(nativePlan: DropNative.Plan) {
        val invalid = ArrayList<DropChunkKey>()
        for ((storageKey, digests) in record.completed) {
            val newline = storageKey.indexOf('\n')
            if (newline <= 0) continue
            val key = DropChunkKey(storageKey.substring(0, newline), storageKey.substring(newline + 1))
            val array = JSONArray(digests.map { it.toJson() })
            val valid = nativePlan.validateChunk(array)?.optBoolean("valid") == true
            if (!valid) invalid += key
        }
        for (key in invalid) {
            record.completed.remove(key.storageKey)
            DropCheckpoint.dropChunk(app, record.localId, key)
        }
    }

    private fun depotEndpoints(session: DropSession, gameId: String, versionId: String): List<String> {
        val endpoints = ArrayList<String>()
        for (depot in DropApi.depots(session)) {
            val endpoint = trustedEndpoint(depot.endpoint) ?: continue
            if (runCatching { java.net.URI(endpoint).host }.getOrNull() != runCatching { java.net.URI(session.credentials.serverUrl).host }.getOrNull()) {
                StoresState.logLine("Drop: downloading ${item.title} from depot ${runCatching { java.net.URI(endpoint).host }.getOrNull()}")
            }
            val index = runCatching { DropApi.depotManifest(endpoint) }.getOrNull() ?: continue
            if (index.versions[gameId]?.contains(versionId) == true) endpoints += endpoint
        }
        return endpoints
    }

    private fun trustedEndpoint(raw: String): String? {
        val uri = runCatching { java.net.URI(raw) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        if (uri.host.isNullOrBlank() || uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        return raw.trimEnd('/')
    }

    private fun download(
        session: DropSession,
        nativePlan: DropNative.Plan,
        chunk: ChunkInfo,
        endpoints: List<String>,
        handle: DownloadQueue.JobHandle,
    ): JSONObject? {
        var last: JSONObject? = null
        for (attempt in 0 until 3) {
            if (cancelled.get() || handle.isCancelled) return null
            val endpoint = endpoints[attempt % endpoints.size]
            val url = DropApi.chunkUrl(endpoint, item.extra["gameId"] ?: record.gameId, chunk.versionId, chunk.chunkId)
            val result = nativePlan.downloadChunk(chunk.versionId, chunk.chunkId, url, session.authorizationHeader())
                ?: return null
            if (result.optBoolean("ok")) return result
            last = result
            when (result.optString("code")) {
                "CANCELLED" -> return null
                "AUTH" -> {
                    StoresState.markSignInExpired(Store.DROP)
                    return JSONObject().put("message", "Drop sign-in expired or the device clock is off. Sign in again and resume.")
                }
                "DISK", "UNSAFE_PATH", "MANIFEST", "UNSUPPORTED" -> return result
            }
            try {
                Thread.sleep(1000L shl attempt)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        return last
    }

    override fun cancel(deleteFiles: Boolean) {
        cancelled.set(true)
        deleteOnCancel.set(deleteFiles)
        plan?.cancel()
        if (deleteFiles) {
            runCatching { DropCheckpoint.markState(app, record.localId, "cancelled") }
            if (!running) cleanup()
        }
    }

    private fun cleanup() {
        Thread({
            runCatching {
                StoreInstalls.deleteTree(StoreInstallRoot.scratchDir(app, Store.DROP, record.localId))
                if (!folder.exists()) return@runCatching
                if (StoreGameSidecar.read(folder)?.isInstalled != true) StoreInstalls.deleteTree(folder)
            }
            if (!folder.exists()) DropCheckpoint.remove(app, record.localId)
        }, "drop-cancel-clean").start()
    }

    private data class ChunkInfo(val versionId: String, val chunkId: String, val length: Long)

    private companion object {
        const val TAG = "DropInstaller"
    }
}
