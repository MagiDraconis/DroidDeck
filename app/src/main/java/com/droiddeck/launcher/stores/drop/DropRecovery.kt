package com.droiddeck.launcher.stores.drop

import android.content.Context
import com.droiddeck.launcher.stores.CatalogItem
import com.droiddeck.launcher.stores.Store
import com.droiddeck.launcher.stores.StoreGameSidecar
import com.droiddeck.launcher.stores.StoreInstallRoot
import com.droiddeck.launcher.stores.StoreInstalls
import com.droiddeck.launcher.stores.download.DownloadEntry
import com.droiddeck.launcher.stores.download.DownloadQueue
import java.io.File

internal object DropRecovery {
    fun prepareRestore(
        context: Context,
        item: CatalogItem,
        root: File?,
        retry: () -> Unit,
    ): Boolean {
        val app = context.applicationContext
        val queueKey = "${Store.DROP.id}:${item.id}"
        DownloadQueue.holdPaused(queueKey)
        val record = DropCheckpoint.load(app, item.id) ?: return false
        if (record.state == "cancelled") {
            cleanup(app, record)
            return false
        }
        val folder = File(record.installFolder)
        val installed = StoreGameSidecar.read(folder)
        if (installed?.isInstalled == true && installed.installVersion == record.versionId) {
            DropCheckpoint.remove(app, item.id)
            return false
        }
        val entry = DownloadEntry(
            Store.DROP,
            item.id,
            item.title,
            cover = item.imageUrl,
            location = StoreInstallRoot.labelFor(app, folder),
        )
        if (DropAuth.current(app) == null) {
            DownloadQueue.recordFailed(app, entry, "Sign in to Drop to resume this download.", retry)
            return false
        }
        val target = root ?: File(record.targetRoot)
        if (!target.isDirectory) {
            DownloadQueue.recordFailed(app, entry, "The Drop install location is not available.", retry)
            return false
        }
        return true
    }
    fun orphaned(context: Context, knownKeys: Set<String>): List<Pair<CatalogItem, File?>> {
        val app = context.applicationContext
        return DropCheckpoint.list(app).mapNotNull { record ->
            val item = CatalogItem(
                store = Store.DROP,
                id = record.localId,
                title = record.title,
                imageUrl = record.cover,
                tallImageUrl = record.cover,
                sizeBytes = record.sizeBytes,
                owned = true,
                hasPrice = false,
                extra = mapOf(
                    "gameId" to record.gameId,
                    "serverId" to record.serverId,
                    "accountId" to record.accountId,
                ),
            )
            if ("${Store.DROP.id}:${record.localId}" in knownKeys) return@mapNotNull null
            if (record.state == "cancelled") {
                cleanup(app, record)
                return@mapNotNull null
            }
            val folder = File(record.installFolder)
            val installed = StoreGameSidecar.read(folder)
            if (installed?.isInstalled == true && installed.installVersion == record.versionId) {
                DropCheckpoint.remove(app, record.localId)
                return@mapNotNull null
            }
            item to File(record.targetRoot)
        }
    }

    internal fun cleanup(context: Context, record: DropJobRecord) {
        val folder = File(record.installFolder)
        Thread({
            runCatching { StoreInstallRoot.scratchDir(context, Store.DROP, record.localId).deleteRecursively() }
            if (StoreGameSidecar.read(folder)?.isInstalled != true) runCatching { StoreInstalls.deleteTree(folder) }
            if (!folder.exists()) DropCheckpoint.remove(context, record.localId)
        }, "drop-cancel-clean").start()
    }

}
