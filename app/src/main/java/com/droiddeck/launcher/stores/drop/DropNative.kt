package com.droiddeck.launcher.stores.drop

import android.util.Log
import com.droiddeck.launcher.stores.StoresNative
import org.json.JSONArray
import org.json.JSONObject

internal object DropNative {
    private const val TAG = "DropNative"

    const val ENGINE_MISSING = "Drop: the store engine is not available"

    fun ready(): Boolean = StoresNative.ensureLoaded()

    class Plan internal constructor(val handle: Long, val summary: JSONObject) {
        val fingerprint: String get() = summary.optString("fingerprint")
        val installBytes: Long get() = summary.optLong("installBytes")
        val downloadBytes: Long get() = summary.optLong("downloadBytes")

        fun summary(): JSONObject? = call { nativePlanSummary(handle) }
        fun downloadChunk(versionId: String, chunkId: String, url: String, authorization: String): JSONObject? =
            call { nativeDownloadChunk(handle, versionId, chunkId, url, authorization) }

        fun validateChunk(digests: JSONArray): JSONObject? = call { nativeValidateChunk(handle, digests.toString()) }
        fun verifyFiles(): JSONObject? = call { nativeVerifyFiles(handle) }

        fun cancel() {
            if (!ready()) return
            runCatching { nativeCancel(handle) }
        }

        fun close() {
            if (!ready()) return
            runCatching { nativeClosePlan(handle) }
        }

        private fun call(block: () -> String?): JSONObject? {
            if (!ready()) return null
            val text = try {
                block()
            } catch (t: Throwable) {
                Log.w(TAG, "native call failed: ${t.javaClass.simpleName}")
                null
            } ?: return null
            return runCatching { JSONObject(text) }.getOrNull()
        }
    }

    fun openPlan(manifestJson: String, root: String): Plan? {
        if (!ready()) return null
        val text = try {
            nativeOpenPlan(manifestJson, root)
        } catch (t: Throwable) {
            Log.w(TAG, "open plan failed: ${t.javaClass.simpleName}")
            null
        } ?: return null
        val json = runCatching { JSONObject(text) }.getOrNull() ?: return null
        val handle = json.optLong("handle", 0L)
        if (!json.optBoolean("ok") || handle <= 0L) {
            Log.w(TAG, "open plan refused: ${json.optString("code")}")
            return null
        }
        return Plan(handle, json)
    }

    @JvmStatic private external fun nativeOpenPlan(manifest: String, root: String): String?
    @JvmStatic private external fun nativePlanSummary(handle: Long): String?
    @JvmStatic private external fun nativeDownloadChunk(handle: Long, versionId: String, chunkId: String, url: String, authorization: String): String?
    @JvmStatic private external fun nativeValidateChunk(handle: Long, digests: String): String?
    @JvmStatic private external fun nativeVerifyFiles(handle: Long): String?
    @JvmStatic private external fun nativeCancel(handle: Long)
    @JvmStatic private external fun nativeClosePlan(handle: Long)
}
