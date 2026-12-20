package com.kidsmdm.parent

import android.app.Activity
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.LinearLayout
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
        val path = intent.getStringExtra("path") ?: "/devices"
        val signingIn = path == "/login"
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val dashboard = Button(this).apply {
            text = "Back to parent dashboard"
            isAllCaps = false
            setOnClickListener { finish() }
        }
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
                    if (signingIn && uri.path == "/devices") finish()
                }
            }
        }
        content.addView(dashboard)
        content.addView(web, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setParentContent(content)
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, ::navigateBack
            )
        }
        // Do not persist the WebView history: it can contain sensitive registration URLs.
        val route = when {
            path in setOf("/devices", "/login", "/apps/requests", "/apps/play/new", "/inbox") -> path
            path.matches(Regex("/devices/[0-9]+")) -> path
            else -> "/devices"
        }
        web.loadUrl(origin + route)
    }

    private fun navigateBack() {
        if (web.canGoBack()) web.goBack() else finish()
    }

    // API 30–32 dispatch Back here. Newer Android uses the onBackInvoked callback above.
    @android.annotation.SuppressLint("GestureBackNavigation")
    @Deprecated("For pre-Android 13 back navigation")
    override fun onBackPressed() = navigateBack()

    override fun onDestroy() {
        (web.parent as? ViewGroup)?.removeView(web)
        web.destroy()
        super.onDestroy()
    }
}
