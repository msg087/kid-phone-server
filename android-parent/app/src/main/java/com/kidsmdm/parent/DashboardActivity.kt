package com.kidsmdm.parent

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.CookieManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.net.URL
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection

internal val origin = "https://${BuildConfig.PARENT_HOST}"

internal fun Activity.setParentContent(view: View) {
    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    view.setOnApplyWindowInsetsListener { v, insets ->
        val padding = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
        v.setPadding(padding.left, padding.top, padding.right, padding.bottom)
        insets
    }
    setContentView(view)
}

class DashboardActivity : Activity() {
    private lateinit var content: LinearLayout
    private val worker = Executors.newSingleThreadExecutor()
    private var generation = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val density = resources.displayMetrics.density
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val gutter = (20 * density).toInt()
            setPadding(gutter, gutter, gutter, gutter)
        }
        setParentContent(ScrollView(this).apply { addView(content) })
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun onStop() {
        generation++
        content.removeAllViews()
        super.onStop()
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun title(text: String, size: Float) {
        content.addView(TextView(this).apply {
            this.text = text
            textSize = size
            setPadding(0, (12 * resources.displayMetrics.density).toInt(), 0, 0)
        })
    }

    private fun button(label: String, action: () -> Unit) {
        content.addView(Button(this).apply {
            text = label
            isAllCaps = false
            setOnClickListener { action() }
        })
    }

    private fun openConsole(path: String) {
        startActivity(Intent(this, ConsoleActivity::class.java).putExtra("path", path))
    }

    private fun renderHeading() {
        content.removeAllViews()
        title("Kids MDM Parent", 30f)
        title(BuildConfig.PARENT_HOST, 14f)
    }

    private fun browserButton() = button("Open web app in browser") {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(origin)))
        } catch (_: android.content.ActivityNotFoundException) {
            android.widget.Toast.makeText(this, "No browser available.", android.widget.Toast.LENGTH_SHORT).show()
        }
    }

    private fun signIn() {
        renderHeading()
        title("Sign in with your parent account to see devices and app requests.", 18f)
        button("Sign in") { openConsole("/login") }
        browserButton()
    }

    private fun refresh() {
        val current = ++generation
        renderHeading()
        val url = "$origin/api/parent/dashboard"
        val cookie = CookieManager.getInstance().getCookie(url)
        if (cookie.isNullOrEmpty()) {
            signIn()
            return
        }
        title("Checking device status…", 18f)
        worker.execute {
            // The cookie is sent only to the configured HTTPS origin; redirects (including
            // expired sessions) are handled by the sign-in UI, never by forwarding credentials.
            val result = runCatching {
                val connection = URL(url).openConnection() as HttpsURLConnection
                try {
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = 10_000
                    connection.readTimeout = 15_000
                    connection.useCaches = false
                    connection.setRequestProperty("Cookie", cookie)
                    connection.setRequestProperty("Accept", "application/json")
                    when (val code = connection.responseCode) {
                        in 300..399, 401, 403 -> null
                        200 -> connection.inputStream.bufferedReader().use { JSONObject(it.readText()) }
                        404 -> error("This server does not yet provide the native dashboard. You can still use the parent console.")
                        else -> error("Server returned HTTP $code.")
                    }
                } finally {
                    connection.disconnect()
                }
            }
            runOnUiThread {
                if (current != generation || isDestroyed || isFinishing) return@runOnUiThread
                result.onSuccess { data ->
                    if (data == null) signIn()
                    else try { showDashboard(data) } catch (_: org.json.JSONException) {
                        showError("Unexpected dashboard response.")
                    }
                }.onFailure { error ->
                    showError(if (error is IllegalStateException) error.message.orEmpty() else "Could not reach the parent dashboard.")
                }
            }
        }
    }

    private fun showError(message: String) {
        renderHeading()
        title(message, 18f)
        button("Retry") { refresh() }
        button("Parent console") { openConsole("/devices") }
        browserButton()
    }

    private fun showDashboard(data: JSONObject) {
        renderHeading()
        val pending = data.getInt("pending_requests")
        button("App requests · $pending pending") { openConsole("/apps/requests") }
        button("Find apps for your family") { openConsole("/apps/play/new") }
        button("Parent inbox") { openConsole("/inbox") }
        title("Managed devices", 22f)
        val devices = data.getJSONArray("devices")
        if (devices.length() == 0) title("No managed devices yet.", 16f)
        for (index in 0 until devices.length()) {
            val device = devices.getJSONObject(index)
            val id = device.getLong("id")
            val details = buildList {
                add(device.getString("name"))
                when {
                    !device.getBoolean("enrolled") -> add("Not enrolled")
                    device.isNull("last_seen_at") -> add("Awaiting first check-in")
                    else -> add("Last seen ${device.getString("last_seen_at")} UTC")
                }
                if (!device.isNull("launcher_version")) add("Launcher ${device.getString("launcher_version")}")
            }
            button(details.joinToString("\n")) { openConsole("/devices/$id") }
        }
        button("Refresh") { refresh() }
        button("Full parent console") { openConsole("/devices") }
        browserButton()
    }
}
