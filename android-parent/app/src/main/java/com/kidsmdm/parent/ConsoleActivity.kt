package com.kidsmdm.parent

import android.app.Activity
import android.Manifest
import android.content.pm.PackageManager
import android.provider.Settings
import android.app.AlertDialog
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceError
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.WebChromeClient
import android.widget.FrameLayout
import android.widget.ProgressBar
import android.widget.Toast

/** Parent forms run at their real origin so login, TOTP, CSRF and wipe reauthentication
 * are enforced by the same server routes as the PWA. No JavaScript-to-native bridge. */
class ConsoleActivity : Activity() {
    private lateinit var web: WebView
    private var checkedAlerts = false
    private var awaitingInbox = false
    private var googleSignInOpen = false

    @Suppress("DEPRECATION")
    private fun signInToGooglePlay() {
        if (googleSignInOpen) return
        val cookie = CookieManager.getInstance().getCookie("https://${BuildConfig.PARENT_HOST}")
        if (cookie.isNullOrBlank()) {
            Toast.makeText(this, "Sign in to the parent dashboard first.", Toast.LENGTH_LONG).show()
            return
        }
        googleSignInOpen = true
        // Remove the launch marker so refresh/back cannot reopen Google sign-in.
        web.loadUrl("https://${BuildConfig.PARENT_HOST}/settings/google-play")
        startActivityForResult(Intent(this, GooglePlaySignInActivity::class.java)
            .putExtra("parent_session", cookie), 31)
    }

    @Deprecated("Activity result retained for this small Activity-only wrapper")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 31) {
            googleSignInOpen = false
            web.loadUrl("https://${BuildConfig.PARENT_HOST}/settings/google-play")
        }
    }

    private fun isParentSite(uri: Uri) = uri.scheme == "https" &&
        uri.host.equals(BuildConfig.PARENT_HOST, ignoreCase = true) &&
        uri.userInfo == null && (uri.port == -1 || uri.port == 443)

    private fun syncSystemBars() {
        if (isDestroyed) return
        val night = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        val mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
            WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (night) 0 else mask, mask)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) syncSystemBars()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // This only establishes the system-default loading surface. The parent
        // console's local manual appearance setting remains entirely web-owned.
        val darkSystem = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        val surface = if (darkSystem) Color.rgb(22, 21, 34) else Color.rgb(247, 247, 252)
        window.setDecorFitsSystemWindows(false)
        runCatching {
            window.statusBarColor = Color.TRANSPARENT
            window.navigationBarColor = Color.TRANSPARENT
        }.onFailure { android.util.Log.w("ParentAppearance","System bar colors unavailable",it) }
        val home = "https://${BuildConfig.PARENT_HOST}/devices"
        val listing = intent.getStringExtra("play_package")
            ?.takeIf { it.length <= 255 && it.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) }
            ?.let { "https://${BuildConfig.PARENT_HOST}/apps/saved?package=${Uri.encode(it)}" }
        var awaitingListing = listing != null
        val item = intent.getLongExtra("inbox_id",0)
        val inboxPath = if (item > 0) "/inbox/$item" else "/inbox"
        awaitingInbox = item > 0 || intent.getBooleanExtra("open_inbox", false)
        InboxNotifications.prepare(this)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            progressTintList = android.content.res.ColorStateList.valueOf(
                if (darkSystem) Color.rgb(170, 157, 255) else Color.rgb(98, 84, 221)
            )
            visibility = View.GONE
        }
        web = WebView(this).apply {
            setBackgroundColor(surface)
            webChromeClient = object : WebChromeClient() {
                override fun onProgressChanged(view: WebView, newProgress: Int) {
                    progress.progress = newProgress
                    progress.visibility = if (newProgress in 1..99) View.VISIBLE else View.GONE
                }
            }
            settings.userAgentString = "${settings.userAgentString} KidsMDMParentAndroid"
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    val playPackage = if (request.isForMainFrame && request.url.host == "play.google.com") {
                        sharedPlayPackage(request.url.toString())
                    } else null
                    if (playPackage != null) {
                        // Play owns device selection; only tablet inventory confirms delivery.
                        val listingUri = Uri.parse("https://play.google.com/store/apps/details?id=$playPackage")
                        val play = Intent(Intent.ACTION_VIEW, listingUri).setPackage("com.android.vending")
                        runCatching { startActivity(play) }
                            .onFailure {
                                Toast.makeText(this@ConsoleActivity,
                                    "Google Play is unavailable on this phone. Enable Play Store and try again.",
                                    Toast.LENGTH_LONG).show()
                            }
                        return true
                    }
                    if (request.isForMainFrame && isParentSite(request.url) &&
                        request.url.path == "/settings/google-play" && request.url.getQueryParameter("native-signin") == "1") {
                        signInToGooglePlay()
                        return true
                    }
                    if (request.isForMainFrame && isParentSite(request.url) && request.url.path == "/settings/alerts/battery") {
                        startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                        return true
                    }
                    if (request.isForMainFrame && isParentSite(request.url) && request.url.path == "/settings/alerts/android") {
                        startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                            .putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
                        return true
                    }
                    if (isParentSite(request.url)) return false
                    if (request.isForMainFrame) {
                        Toast.makeText(this@ConsoleActivity, "Use the browser for external links.", Toast.LENGTH_SHORT).show()
                    }
                    return true
                }

                override fun onPageStarted(view: WebView, url: String, favicon: android.graphics.Bitmap?) {
                    syncSystemBars()
                }

                override fun onPageCommitVisible(view: WebView, url: String) {
                    syncSystemBars()
                }

                override fun onPageFinished(view: WebView, url: String) {
                    val uri = Uri.parse(url)
                    if (!isParentSite(uri)) return
                    if (uri.path == "/login") {
                        checkedAlerts = false
                        stopService(Intent(this@ConsoleActivity, InboxNotifications::class.java))
                    }
                    CookieManager.getInstance().flush()
                    if (uri.path == "/settings/google-play" && uri.getQueryParameter("native-signin") == "1") {
                        signInToGooglePlay()
                        return
                    }
                    if (awaitingListing && uri.path == "/apps/saved") awaitingListing = false
                    if (awaitingListing && uri.path == "/devices" && listing != null) {
                        view.loadUrl(listing)
                    } else {
                        if (uri.path == inboxPath || uri.path == "/inbox") awaitingInbox = false
                        if (awaitingInbox && uri.path == "/devices") view.loadUrl("https://${BuildConfig.PARENT_HOST}$inboxPath")
                        if (!checkedAlerts && uri.path in setOf("/devices", "/inbox",inboxPath)) {
                            checkedAlerts = true
                            configureAlerts()
                        }
                    }
                }

                override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                    if (!request.isForMainFrame || !isParentSite(request.url) || isFinishing) return
                    AlertDialog.Builder(this@ConsoleActivity)
                        .setTitle("Can’t reach the parent dashboard")
                        .setMessage("Check your connection and try again.")
                        .setPositiveButton("Retry") { _, _ ->
                            view.loadUrl(if (awaitingInbox) "https://${BuildConfig.PARENT_HOST}$inboxPath" else home)
                        }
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
        // Resize the actual browser viewport, including fixed headers and navigation.
        // WebView padding alone doesn't constrain the page's rendering surface.
        val frame = FrameLayout(this).apply {
            setBackgroundColor(surface)
            addView(web, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
            addView(progress, ViewGroup.LayoutParams.MATCH_PARENT, (3 * resources.displayMetrics.density).toInt())
            setOnApplyWindowInsetsListener { view, insets ->
                val edges = insets.getInsets(WindowInsets.Type.systemBars() or
                    WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(edges.left, edges.top, edges.right, edges.bottom)
                WindowInsets.CONSUMED
            }
        }
        setContentView(frame)
        frame.requestApplyInsets()
        frame.post { syncSystemBars() }
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, ::navigateBack
            )
        }
        // Do not persist the WebView history: it can contain sensitive registration URLs.
        web.loadUrl(listing ?: if (awaitingInbox) "https://${BuildConfig.PARENT_HOST}$inboxPath" else home)
    }

    private fun configureAlerts() {
        val prefs = getSharedPreferences("inbox", MODE_PRIVATE)
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !prefs.getBoolean("asked", false)) {
            prefs.edit().putBoolean("asked", true).apply()
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        } else InboxNotifications.schedule(this)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == 2) InboxNotifications.schedule(this)
    }

    override fun onResume() {
        super.onResume()
        if (checkedAlerts) InboxNotifications.schedule(this)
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
