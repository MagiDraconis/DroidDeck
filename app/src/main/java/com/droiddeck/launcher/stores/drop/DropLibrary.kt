package com.droiddeck.launcher.stores.drop

import android.content.Context
import android.util.Log
import com.droiddeck.launcher.stores.CatalogItem
import com.droiddeck.launcher.stores.Store
import com.droiddeck.launcher.stores.StoreLibraryCache
import com.droiddeck.launcher.stores.StoresState
import java.io.File
import org.json.JSONObject

internal class DropUnsupportedException(message: String) : Exception(message)

internal data class DropVersionSelection(
    val option: DropVersionOption,
    val detail: DropVersionDetail,
)

internal object DropLibrary {
    private const val TAG = "DropLibrary"
    private const val MAX_IMAGE_BYTES = 16 * 1024 * 1024

    fun localId(serverId: String, gameId: String): String =
        DropAuth.sha256Hex("$serverId\n$gameId".toByteArray(Charsets.UTF_8))

    fun forget(context: Context) {
        StoreLibraryCache.clear(context, Store.DROP)
        runCatching { mediaRoot(context).deleteRecursively() }
    }

    fun cached(context: Context): List<CatalogItem> = StoreLibraryCache.load(context, Store.DROP).orEmpty()

    fun search(context: Context, query: String): List<CatalogItem> {
        val text = query.trim()
        if (text.isEmpty()) return cached(context)
        return cached(context).filter {
            it.title.contains(text, ignoreCase = true) ||
                it.description.contains(text, ignoreCase = true) ||
                it.developer.contains(text, ignoreCase = true)
        }
    }

    fun sync(context: Context, force: Boolean) {
        val app = context.applicationContext
        val session = DropAuth.current(app) ?: return
        val identity = session.identity
        val previous = if (force) null else StoreLibraryCache.load(app, Store.DROP)
        if (previous != null) StoresState.post { StoresState.library[Store.DROP] = previous }
        try {
            val games = DropApi.library(session)
            if (DropAuth.identity(app) != identity) return
            val items = games.mapNotNull { game ->
                runCatching { catalogItem(app, session, game) }
                    .onFailure { Log.w(TAG, "skipping ${game.id}: ${it.javaClass.simpleName}") }
                    .getOrNull()
            }
            StoreLibraryCache.save(app, Store.DROP, items) { DropAuth.identity(app) == identity }
            StoresState.post {
                if (DropAuth.identity(app) == identity) {
                    StoresState.accounts[Store.DROP] = session.credentials.displayName.ifBlank { Store.DROP.label }
                    StoresState.library[Store.DROP] = items
                }
            }
        } catch (e: DropHttpException) {
            if (e.status == 401 || e.status == 403) StoresState.markSignInExpired(Store.DROP)
            Log.w(TAG, "library sync failed with HTTP ${e.status}")
        } catch (e: Exception) {
            Log.w(TAG, "library sync failed: ${e.javaClass.simpleName}")
        }
    }

    fun selectVersion(session: DropSession, gameId: String, pinned: String? = null): DropVersionSelection {
        val options = DropApi.versions(session, gameId)
        val candidates = if (pinned == null) options else options.filter { it.versionId == pinned }
        if (pinned != null && candidates.isEmpty()) {
            throw DropUnsupportedException("The pinned version is no longer offered by this Drop server.")
        }
        for (option in candidates) {
            if (!option.platform.equals("Windows", ignoreCase = true)) continue
            if (option.requiredContent.isNotEmpty()) continue
            val detail = DropApi.version(session, gameId, option.versionId)
            if (detail.emulator) continue
            if (detail.launches.none { DropCommand.parse(it.command, it.args) != null }) continue
            return DropVersionSelection(option, detail)
        }
        throw DropUnsupportedException("This game has no directly playable Windows version.")
    }

    private fun catalogItem(context: Context, session: DropSession, game: DropGame): CatalogItem {
        val cover = image(context, session, game.coverObjectId)
        val banner = image(context, session, game.bannerObjectId) ?: cover
        val icon = image(context, session, game.iconObjectId)
        return CatalogItem(
            store = Store.DROP,
            id = localId(session.identity.serverId, game.id),
            title = game.title,
            imageUrl = cover ?: banner,
            tallImageUrl = banner,
            logoUrl = icon,
            developer = game.developer,
            releaseDate = game.releaseDate,
            description = game.description.ifEmpty { game.shortDescription },
            owned = true,
            hasPrice = false,
            extra = mapOf(
                "gameId" to game.id,
                "serverId" to session.identity.serverId,
                "accountId" to session.identity.accountId,
            ),
        )
    }

    private fun mediaRoot(context: Context): File =
        File(context.filesDir, "stores/drop/media")

    private fun image(context: Context, session: DropSession, objectId: String): String? {
        if (objectId.isBlank()) return null
        val root = File(File(context.filesDir, "stores/drop/media"), session.identity.serverId)
            .resolve(session.identity.accountId)
        root.mkdirs()
        val safe = objectId.replace(Regex("[^A-Za-z0-9._-]"), "_").take(120)
        val target = File(root, safe)
        if (target.isFile && target.length() > 0) return target.toURI().toString()
        return try {
            val image = DropApi.objectBytes(session, objectId)
            if (image.bytes.isEmpty() || image.bytes.size > MAX_IMAGE_BYTES) return null
            if (image.mime.isNotBlank() && !image.mime.startsWith("image/", ignoreCase = true)) return null
            val tmp = File(root, safe + ".part")
            tmp.writeBytes(image.bytes)
            if (!tmp.renameTo(target)) { target.delete(); tmp.renameTo(target) }
            target.takeIf { it.isFile }?.toURI()?.toString()
        } catch (e: Exception) {
            Log.w(TAG, "image ${objectId.take(8)} failed: ${e.javaClass.simpleName}")
            null
        }
    }
}

internal object DropCommand {
    private val META = Regex("[;&|<>$`\"'\\\\\\n\\r]")

    fun parse(command: String, args: List<String>): Pair<String, List<String>>? {
        var exe = command.trim()
        if (exe.isEmpty()) return null
        if (exe.startsWith("\"") && exe.endsWith("\"") && exe.length > 2 && exe.indexOf('"', 1) == exe.length - 1) {
            exe = exe.substring(1, exe.length - 1)
        }
        if (exe.contains(' ') || exe.contains('\t')) return null
        if (META.containsMatchIn(exe)) return null
        if (exe.startsWith("/") || exe.contains(':')) return null
        if (exe.split('/').any { it == ".." || it == "." || it.isEmpty() }) return null
        if (!exe.endsWith(".exe", ignoreCase = true)) return null
        if (args.any { META.containsMatchIn(it) }) return null
        return exe to args
    }
}
