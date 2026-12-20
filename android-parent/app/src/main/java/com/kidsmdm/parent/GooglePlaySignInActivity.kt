package com.kidsmdm.parent

import android.app.Activity
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONObject
import java.net.URL
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection

/**
 * Private secondary process: Google's WebView cookies/storage never share the
 * dashboard's profile. The admin cookie goes only to our HTTPS server, never Google.
 * No account is added to Android and no JavaScript/native bridge is exposed.
 */
class GooglePlaySignInActivity : Activity() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var web: WebView
    private lateinit var status: TextView
    private var session: String? = null
    private var submitted = false
    @Volatile private var connection: HttpsURLConnection? = null
    private val check = object : Runnable {
        override fun run() {
            if (isFinishing || isDestroyed || submitted) return
            checkToken()
            if (!submitted) main.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        session = intent.getStringExtra("parent_session")
        intent.removeExtra("parent_session")
        if (session.isNullOrBlank()) { finish(); return }
        // Must precede any WebView/CookieManager access in this secondary process.
        if (WebView.getCurrentWebViewPackage() != null) {
            // Every Activity in this process uses the same dedicated suffix.
            Profile.prepare()
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        title = "Sign in to Google Play"
        status = TextView(this).apply {
            text = "Sign in with the Google account selected in Settings → Google Play. Your password goes only to Google."
            setPadding(24, 24, 24, 24)
        }
        web = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    val uri = request.url
                    val host = uri.host.orEmpty()
                    return uri.scheme != "https" || (request.isForMainFrame &&
                        host != "google.com" && !host.endsWith(".google.com"))
                }
                override fun onPageFinished(view: WebView, url: String) { checkToken() }
            }
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(status)
            addView(web, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
            setOnApplyWindowInsetsListener { view, insets ->
                val edges = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(edges.left, edges.top, edges.right, edges.bottom)
                insets
            }
        })
        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, true)
        clearGoogleData {
            if (!isFinishing && !isDestroyed) {
                web.loadUrl("https://accounts.google.com/EmbeddedSetup")
                main.postDelayed(check, 1000)
            }
        }
    }

    private fun checkToken() {
        if (submitted || isFinishing || isDestroyed) return
        val token = CookieManager.getInstance().getCookie("https://accounts.google.com")
            ?.split(";")?.map(String::trim)?.firstOrNull { it.startsWith("oauth_token=") }
            ?.substringAfter("=")?.takeIf { it.isNotBlank() } ?: return
        submitted = true
        main.removeCallbacks(check)
        web.stopLoading()
        web.visibility = android.view.View.GONE
        status.text = "Signing the server in to Google Play…"
        val cookie = session ?: return
        worker.execute {
            val outcome = runCatching {
                val conn = URL("https://${BuildConfig.PARENT_HOST}/api/parent/google-play/signin").openConnection() as HttpsURLConnection
                connection = conn
                try {
                    conn.instanceFollowRedirects = false
                    conn.connectTimeout = 10_000
                    conn.readTimeout = 120_000
                    conn.requestMethod = "POST"
                    conn.doOutput = true
                    conn.setRequestProperty("Origin", "https://${BuildConfig.PARENT_HOST}")
                    conn.setRequestProperty("Cookie", cookie)
                    conn.setRequestProperty("Content-Type", "application/json")
                    conn.outputStream.use { it.write(JSONObject().put("oauth_token", token).toString().toByteArray(Charsets.UTF_8)) }
                    if (conn.responseCode != 200) return@runCatching false to
                        if (conn.responseCode in setOf(302,303,401,403)) "Your parent session expired. Return to the dashboard and sign in again."
                        else "The server could not complete sign-in (HTTP ${conn.responseCode}). Please start again."
                    val json = conn.inputStream.bufferedReader().use { JSONObject(it.readText()) }
                    json.getBoolean("ok") to json.getString("message")
                } finally { conn.disconnect(); connection = null }
            }.getOrElse { false to "Could not complete sign-in. Check your connection and start again from Google Play settings." }
            main.post {
                if (isFinishing || isDestroyed) return@post
                clearGoogleData {
                    if (!isFinishing && !isDestroyed) {
                        status.text = outcome.second
                        if (outcome.first) { setResult(RESULT_OK); finish() }
                    }
                }
            }
        }
    }

    private fun clearGoogleData(done: () -> Unit) {
        WebStorage.getInstance().deleteAllData()
        CookieManager.getInstance().removeAllCookies {
            CookieManager.getInstance().flush()
            done()
        }
    }

    override fun onDestroy() {
        main.removeCallbacks(check)
        connection?.disconnect()
        worker.shutdownNow()
        session = null
        if (::web.isInitialized) {
            web.stopLoading()
            web.clearCache(true)
            clearGoogleData {}
            (web.parent as? ViewGroup)?.removeView(web)
            web.destroy()
        }
        super.onDestroy()
    }

    private object Profile {
        private var prepared = false
        fun prepare() {
            if (!prepared) { WebView.setDataDirectorySuffix("google-signin"); prepared = true }
        }
    }
}
