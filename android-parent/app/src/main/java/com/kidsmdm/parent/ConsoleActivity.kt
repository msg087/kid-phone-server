package com.kidsmdm.parent

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceError
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast

/** Parent forms run at their real origin so login, TOTP, CSRF and wipe reauthentication
 * are enforced by the same server routes as the PWA. No JavaScript-to-native bridge. */
class ConsoleActivity : Activity() {
    private lateinit var web: WebView

    private fun isParentSite(uri: Uri) = uri.scheme == "https" &&
        uri.host.equals(BuildConfig.PARENT_HOST, ignoreCase = true) &&
        uri.userInfo == null && (uri.port == -1 || uri.port == 443)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val home = "https://${BuildConfig.PARENT_HOST}/devices"
        val sharing = intent.action == Intent.ACTION_SEND
        val sharedPackage = if (sharing && intent.type == "text/plain") {
            sharedPlayPackage(intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty())
        } else null
        if (sharing && sharedPackage == null) {
            Toast.makeText(this, "Share an app listing from Google Play.", Toast.LENGTH_LONG).show()
            finish()
            return
        }
        val sharePage = sharedPackage?.let { "https://${BuildConfig.PARENT_HOST}/apps/saved?package=$it" }
        var awaitingShare = sharePage != null
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        web = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    if (isParentSite(request.url)) return false
                    if (request.isForMainFrame) {
                        Toast.makeText(this@ConsoleActivity, "Use the browser for external links.", Toast.LENGTH_SHORT).show()
                    }
                    return true
                }

                override fun onPageFinished(view: WebView, url: String) {
                    val uri = Uri.parse(url)
                    if (!isParentSite(uri)) return
                    CookieManager.getInstance().flush()
                    if (awaitingShare && uri.path == "/apps/saved") awaitingShare = false
                    // Login and TOTP finish at the dashboard. Resume the share for confirmation.
                    if (awaitingShare && uri.path == "/devices" && sharePage != null) view.loadUrl(sharePage)
                }

                override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                    if (!request.isForMainFrame || !isParentSite(request.url) || isFinishing) return
                    AlertDialog.Builder(this@ConsoleActivity)
                        .setTitle("Can’t reach the parent dashboard")
                        .setMessage("Check your connection and try again.")
                        .setPositiveButton("Retry") { _, _ -> view.loadUrl(if (awaitingShare) sharePage ?: home else home) }
                        .setNeutralButton("Open in browser") { _, _ ->
                            try {
                                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(home)))
                            } catch (_: android.content.ActivityNotFoundException) {
                                Toast.makeText(this@ConsoleActivity, "No browser available.", Toast.LENGTH_SHORT).show()
                            }
                        }.show()
                }
            }
        }
        web.setOnApplyWindowInsetsListener { view, insets ->
            val edges = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
            view.setPadding(edges.left, edges.top, edges.right, edges.bottom)
            insets
        }
        setContentView(web)
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, ::navigateBack
            )
        }
        // Do not persist the WebView history: it can contain sensitive registration URLs.
        web.loadUrl(sharePage ?: home)
    }

    private fun navigateBack() {
        if (web.canGoBack()) web.goBack() else finish()
    }

    // API 30–32 dispatch Back here. Newer Android uses the onBackInvoked callback above.
    @android.annotation.SuppressLint("GestureBackNavigation")
    @Deprecated("For pre-Android 13 back navigation")
    override fun onBackPressed() = navigateBack()

    override fun onDestroy() {
        if (::web.isInitialized) {
            (web.parent as? ViewGroup)?.removeView(web)
            web.destroy()
        }
        super.onDestroy()
    }
}
