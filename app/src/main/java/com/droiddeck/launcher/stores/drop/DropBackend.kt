package com.droiddeck.launcher.stores.drop

import android.content.Context
import android.content.Intent
import com.droiddeck.launcher.stores.CatalogItem
import com.droiddeck.launcher.stores.InstalledStoreGame
import com.droiddeck.launcher.stores.Store
import com.droiddeck.launcher.stores.StoreBackend
import com.droiddeck.launcher.stores.StoreGameSidecar
import com.droiddeck.launcher.stores.StoreInstallRoot
import com.droiddeck.launcher.stores.StoreShelves
import com.droiddeck.launcher.stores.StoresState
import com.droiddeck.launcher.stores.download.DownloadEntry
import com.droiddeck.launcher.stores.download.DownloadQueue
import java.io.File

object DropBackend : StoreBackend {
    override val store: Store = Store.DROP

    override fun signIn(context: Context) {
        context.startActivity(
            Intent(context, DropLoginActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }

    override fun signOut(context: Context) {
        DropAuth.signOut(context.applicationContext)
        StoresState.post {
            StoresState.accounts.remove(Store.DROP)
            StoresState.library.remove(Store.DROP)
        }
    }

    override fun syncLibrary(context: Context, force: Boolean) {
        val app = context.applicationContext
        Thread({ DropLibrary.sync(app, force) }, "drop-library").start()
    }

    override fun loadShelves(context: Context, force: Boolean) {
        StoresState.post { StoresState.shelves[Store.DROP] = StoreShelves() }
    }

    override fun search(context: Context, query: String): List<CatalogItem> =
        DropLibrary.search(context.applicationContext, query)

    override fun install(context: Context, item: CatalogItem, root: File) {
        val app = context.applicationContext
        Thread({ prepareInstall(context, app, item, root) }, "drop-install-${item.id}").start()
    }

    private fun prepareInstall(context: Context, app: Context, item: CatalogItem, root: File) {
        val session = DropAuth.current(app) ?: run {
            val entry = DownloadEntry(
                Store.DROP,
                item.id,
                item.title,
                cover = item.imageUrl,
                bytesTotal = item.sizeBytes,
                location = StoreInstallRoot.labelFor(app, StoreInstallRoot.folderFor(app, Store.DROP, item.id, item.title, root)),
            )
            DownloadQueue.recordFailed(app, entry, "Sign in to Drop before installing this game.") {
                install(context, item, root)
            }
            return
        }
        val gameId = item.extra["gameId"].orEmpty()
        if (gameId.isBlank()) {
            StoresState.logLine("Drop: \"${item.title}\" has no server id")
            return
        }
        if (StoreGameSidecar.find(app, Store.DROP, item.id)?.isInstalled == true) {
            StoresState.logLine("Drop: \"${item.title}\" is already installed")
            return
        }
        val existing = DropCheckpoint.load(app, item.id)
            ?.takeIf {
                it.state != "cancelled" &&
                    it.serverId == session.identity.serverId &&
                    it.accountId == session.identity.accountId &&
                    File(it.installFolder).path.startsWith(root.path + "/")
            }
        val folder = existing?.let { File(it.installFolder) }
            ?: StoreInstallRoot.folderFor(app, Store.DROP, item.id, item.title, root)
        val record = existing ?: DropJobRecord(
            localId = item.id,
            serverId = session.identity.serverId,
            accountId = session.identity.accountId,
            gameId = gameId,
            targetRoot = root.absolutePath,
            installFolder = folder.absolutePath,
            title = item.title,
            cover = item.tallImageUrl ?: item.imageUrl,
            sizeBytes = item.sizeBytes,
            versionId = null,
            manifestFingerprint = null,
            state = "active",
        )
        DropCheckpoint.create(app, record)
        com.droiddeck.launcher.stores.StoreInstalls.begin(
            folder, Store.DROP, item.id, item.title, item.tallImageUrl ?: item.imageUrl, item.imageUrl,
        )
        val entry = DownloadEntry(
            Store.DROP,
            item.id,
            item.title,
            cover = item.imageUrl,
            bytesTotal = item.sizeBytes,
            location = StoreInstallRoot.labelFor(app, folder),
        )
        val localId = record.localId
        DownloadQueue.enqueue(app, entry) {
            val current = DropCheckpoint.load(app, localId)
                ?: throw IllegalStateException("The Drop download record is missing.")
            DropInstaller(app, item, File(current.installFolder), current)
        }
    }

    override fun uninstall(context: Context, game: InstalledStoreGame) {
        val app = context.applicationContext
        DropCheckpoint.remove(app, game.sidecar.id)
        runCatching {
            StoreInstallRoot.scratchDir(app, Store.DROP, game.sidecar.id).deleteRecursively()
        }
    }
}
