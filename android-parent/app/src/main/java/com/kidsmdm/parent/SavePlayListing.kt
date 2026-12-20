package com.kidsmdm.parent

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.view.Gravity
import android.webkit.CookieManager
import android.widget.TextView
import android.widget.Toast
import java.io.IOException
import java.net.URL
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection

/** Transient share target: finish back to the sender after a durable server acknowledgement. */
class SavePlayListing : Activity() {
    private val origin = "https://${BuildConfig.PARENT_HOST}"
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var sharedPackage: String
    private var waitingForLogin = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pkg = if (intent.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            sharedPlayPackage(intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty())
        } else null
        if (pkg == null) {
            Toast.makeText(this, "Share an app listing from Google Play.", Toast.LENGTH_LONG).show()
            finish()
            return
        }
        sharedPackage = pkg
        setContentView(TextView(this).apply {
            gravity = Gravity.CENTER
            text = "Sending listing to Kids MDM…"
        })
        waitingForLogin = savedInstanceState?.getBoolean("waiting_for_login") == true
        if (!waitingForLogin) send()
    }

    private fun send() {
        val url = URL("$origin/apps/play/share")
        val cookie = CookieManager.getInstance().getCookie(url.toString())
        worker.execute {
            val code = try {
                val connection = url.openConnection() as HttpsURLConnection
                try {
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = 8000
                    connection.readTimeout = 12000
                    connection.requestMethod = "POST"
                    connection.doOutput = true
                    connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                    connection.setRequestProperty("Origin", origin)
                    if (cookie != null) connection.setRequestProperty("Cookie", cookie)
                    // sharedPlayPackage accepts only ASCII package identifiers.
                    connection.outputStream.use { it.write("package_name=$sharedPackage".toByteArray()) }
                    connection.responseCode
                } finally {
                    connection.disconnect()
                }
            } catch (_: IOException) { 0 }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                when (code) {
                    202 -> {
                        Toast.makeText(this, "Server accepted the download. See Store → Saved apps.", Toast.LENGTH_SHORT).show()
                        finish()
                    }
                    303, 401 -> {
                        waitingForLogin = true
                        startActivityForResult(Intent(this, ConsoleActivity::class.java)
                            .putExtra("share_sign_in", true), 1)
                    }
                    else -> AlertDialog.Builder(this)
                        .setTitle("Download not confirmed")
                        .setMessage(when (code) {
                            404 -> "Update the Kids MDM server to accept shared downloads."
                            409 -> "Check the server’s Google Play connection and this app’s tracked source."
                            400 -> "This listing cannot be downloaded by Kids MDM."
                            else -> "The server did not confirm the request. You can retry."
                        })
                        .setPositiveButton("Retry") { _, _ -> send() }
                        .setNegativeButton("Return") { _, _ -> finish() }
                        .setOnCancelListener { finish() }.show()
                }
            }
        }
    }

    @Deprecated("Activity result callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1) {
            waitingForLogin = false
            if (resultCode == RESULT_OK) send() else finish()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean("waiting_for_login", waitingForLogin)
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }
}
