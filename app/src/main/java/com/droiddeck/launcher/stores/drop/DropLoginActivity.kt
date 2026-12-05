package com.droiddeck.launcher.stores.drop

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.droiddeck.launcher.R
import com.droiddeck.launcher.stores.StoresState
import com.droiddeck.launcher.ui.DroidDeckTheme
import com.droiddeck.launcher.ui.LocalPalette
import com.droiddeck.launcher.ui.PrimaryButton
import com.droiddeck.launcher.ui.SecondaryButton

class DropLoginActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { DroidDeckTheme { DropSignIn() } }
    }

    @Composable
    private fun DropSignIn() {
        val context = LocalContext.current
        val pal = LocalPalette.current
        val signingIn = stringResource(R.string.drop_sign_in)
        var server by remember {
            mutableStateOf(DropAuth.current(context)?.credentials?.serverUrl.orEmpty())
        }
        var status by remember { mutableStateOf("") }
        var error by remember { mutableStateOf<String?>(null) }
        var code by remember { mutableStateOf<String?>(null) }
        var browserUrl by remember { mutableStateOf<String?>(null) }
        var working by remember { mutableStateOf(false) }

        fun close() = (context as? ComponentActivity)?.finish()

        fun start() {
            if (working) return
            working = true
            error = null
            code = null
            browserUrl = null
            status = signingIn
            val app = context.applicationContext
            Thread({
                DropAuth.signIn(app, server, object : DropLoginCallbacks {
                    override fun status(text: String) {
                        (context as? ComponentActivity)?.runOnUiThread { status = text }
                    }

                    override fun code(newCode: String, newUrl: String) {
                        (context as? ComponentActivity)?.runOnUiThread {
                            code = newCode
                            browserUrl = newUrl
                            status = ""
                        }
                    }

                    override fun finished(errorText: String?) {
                        (context as? ComponentActivity)?.runOnUiThread {
                            working = false
                            if (errorText != null) {
                                error = errorText
                            } else {
                                StoresState.refresh(app)
                                DropBackend.syncLibrary(app, true)
                                close()
                            }
                        }
                    }
                })
            }, "drop-sign-in").start()
        }

        Box(Modifier.fillMaxSize().background(pal.background), contentAlignment = Alignment.Center) {
            Card(Modifier.widthIn(max = 520.dp).fillMaxWidth().padding(24.dp), shape = RoundedCornerShape(16.dp)) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        stringResource(R.string.drop_sign_in_title),
                        color = pal.onBackground, fontWeight = FontWeight.Bold,
                    )
                    Text(stringResource(R.string.drop_code_hint), color = pal.onSurfaceVariant)
                    OutlinedTextField(
                        value = server,
                        onValueChange = { server = it },
                        label = { Text(stringResource(R.string.drop_server_url)) },
                        singleLine = true,
                        enabled = !working,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    code?.let { value ->
                        Text(value, color = pal.primary, fontWeight = FontWeight.Bold)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            SecondaryButton(stringResource(R.string.drop_copy_code)) {
                                val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                clipboard?.setPrimaryClip(ClipData.newPlainText("Drop", value))
                            }
                            browserUrl?.let { url ->
                                PrimaryButton(stringResource(R.string.drop_open_browser)) {
                                    runCatching {
                                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                                    }
                                }
                            }
                        }
                    }
                    if (status.isNotEmpty()) Text(status, color = pal.onSurfaceVariant)
                    error?.let { Text(it, color = pal.error) }
                    Spacer(Modifier.height(4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        PrimaryButton(stringResource(R.string.drop_sign_in), enabled = !working && server.isNotBlank(), onClick = ::start)
                        SecondaryButton(stringResource(R.string.common_close)) { close() }
                    }
                }
            }
        }
    }
}
