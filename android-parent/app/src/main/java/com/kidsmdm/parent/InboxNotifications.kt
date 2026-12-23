package com.kidsmdm.parent

import android.Manifest
import android.app.*
import android.app.job.JobScheduler
import android.content.*
import android.content.pm.PackageManager
import android.net.*
import android.os.*
import android.webkit.CookieManager
import okhttp3.*
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import kotlin.random.Random

class InboxBoot : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action in setOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED) &&
            context.getSharedPreferences("inbox", Context.MODE_PRIVATE).getBoolean("listener", false))
            InboxNotifications.schedule(context)
    }
}

class InboxNotifications : Service() {
    companion object {
        private const val INBOX = "parent-inbox"
        private const val SERVICE = "inbox-listener"
        private val origin = "https://${BuildConfig.PARENT_HOST}"
        fun prepare(context: Context) {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(NotificationChannel(INBOX,"Parent inbox",NotificationManager.IMPORTANCE_DEFAULT))
            manager.createNotificationChannel(NotificationChannel(SERVICE,"Inbox connection",NotificationManager.IMPORTANCE_LOW))
            val jobs = context.getSystemService(JobScheduler::class.java)
            jobs.cancel(1201)
            jobs.cancel(1202)
        }
        private fun enabled(c: Context): Boolean {
            val manager = c.getSystemService(NotificationManager::class.java)
            return (Build.VERSION.SDK_INT < 33 || c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) &&
                manager.areNotificationsEnabled() && manager.getNotificationChannel(INBOX)?.importance != NotificationManager.IMPORTANCE_NONE
        }
        fun schedule(context: Context) {
            if (!enabled(context)) return
            context.getSharedPreferences("inbox", Context.MODE_PRIVATE).edit().putBoolean("listener", true).apply()
            try { context.startForegroundService(Intent(context,InboxNotifications::class.java)) }
            catch (_: IllegalStateException) { /* Restricted background start: retry on next foreground launch. */ }
        }
    }
    private val main = Handler(Looper.getMainLooper())
    private val client = OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
        .pingInterval(50,TimeUnit.SECONDS).build()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val prefs by lazy { getSharedPreferences("inbox",MODE_PRIVATE) }
    private var socket: WebSocket? = null
    private var delay = 1000L
    private var network: Network? = null
    private var active = true
    private val retry = Runnable { connect() }
    private val networks = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(net: Network) {
            if (net != network) { network = net; disconnect(); connect() }
        }
        override fun onLost(net: Network) { if (network == net) { network = null; disconnect() } }
    }
    override fun onCreate() {
        super.onCreate()
        prepare(this)
        val open = PendingIntent.getActivity(this,0,Intent(this,ConsoleActivity::class.java)
            .putExtra("open_inbox",true),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        startForeground(1200, Notification.Builder(this,SERVICE).setSmallIcon(R.drawable.inbox_notification)
            .setContentTitle("Kids MDM Parent").setContentText("Listening for family inbox alerts")
            .setContentIntent(open).setOngoing(true).build())
        connectivity.registerDefaultNetworkCallback(networks, main)
    }
    override fun onStartCommand(intent: Intent?, flags:Int, startId:Int):Int {
        if (!enabled(this)) { stopSelf(); return START_NOT_STICKY }
        connect()
        return START_STICKY
    }
    private fun disconnect() { main.removeCallbacks(retry); socket?.cancel(); socket=null }
    private fun connect() {
        if (!active || network == null || socket != null) return
        val cookie = CookieManager.getInstance().getCookie(origin) ?: run { stopSelf(); return }
        val request = Request.Builder().url("wss://${BuildConfig.PARENT_HOST}/api/parent/inbox-socket")
            .header("Cookie",cookie).header("Origin",origin).header("X-Parent-Preview","1").build()
        socket = client.newWebSocket(request, object : WebSocketListener() {
            var key: String? = null
            override fun onMessage(ws: WebSocket, text:String) { main.post {
                if (ws !== socket) return@post
                if (!enabled(this@InboxNotifications) || CookieManager.getInstance().getCookie(origin)!=cookie) {
                    disconnect(); stopSelf(); return@post
                }
                try {
                    val msg=JSONObject(text)
                    if (key == null) {
                        val k="${BuildConfig.PARENT_HOST}:${msg.getLong("account")}"
                        val latest=msg.getLong("latest")
                        val after=prefs.getLong(k,latest).coerceIn(0,latest)
                        if (!prefs.edit().putLong(k,after).commit()) { ws.cancel(); return@post }
                        key=k
                        ws.send(after.toString())
                        delay=1000
                    } else {
                        val id=msg.getLong("id")
                        val k=key!!
                        if (id>prefs.getLong(k,0)) {
                            notifyItem(id, msg)
                            if (!prefs.edit().putLong(k,id).commit()) ws.cancel()
                        }
                    }
                } catch (_: RuntimeException) { ws.cancel() }
            } }
            override fun onClosing(ws:WebSocket,code:Int,reason:String) { ws.close(1000,null) }
            override fun onClosed(ws:WebSocket,code:Int,reason:String) = ended(ws,false)
            override fun onFailure(ws:WebSocket,t:Throwable,response:Response?) =
                ended(ws,response?.code in setOf(302,303,401,403))
        })
    }
    private fun ended(ws:WebSocket, signIn:Boolean) { main.post {
        if (ws !== socket) return@post
        socket=null
        if (signIn) { stopSelf(); return@post }
        main.removeCallbacks(retry)
        main.postDelayed(retry,delay+Random.nextLong(delay/2))
        delay=(delay*2).coerceAtMost(60_000)
    } }
    private fun notifyItem(id:Long, msg:JSONObject) {
        val device = msg.optString("device").ifBlank { "Kids MDM Parent" }
        val app = if (msg.isNull("app")) "" else msg.optString("app")
        val (title, action) = when (msg.optString("kind")) {
            "app_request_decided" -> "Finish Google Play installation" to "Select $device in Google Play"
            "app_request_created" -> "App approval needed" to "Review the request for $device"
            "parent_pin_failed" -> "Incorrect parent PIN" to "Review activity on $device"
            "offline_override_used" -> "Parent unlock code used" to "Check restrictions on $device"
            "policy_apply_failed" -> "Protection needs attention" to "Check what failed on $device"
            "management_state_changed" -> "Device protection changed" to "Review $device"
            "unauthorized_package_observed" -> "Unapproved app detected" to "Review apps on $device"
            else -> "Kids MDM Parent" to "Review this inbox item"
        }
        val text = if (app.isBlank()) action else "$app · $action"
        val open=Intent(this,ConsoleActivity::class.java).setData(Uri.parse("$origin/inbox/$id"))
            .putExtra("inbox_id",id)
        val pending=PendingIntent.getActivity(this,0,open,PendingIntent.FLAG_IMMUTABLE)
        getSystemService(NotificationManager::class.java).notify("inbox:$id",1203,
            Notification.Builder(this,INBOX).setSmallIcon(R.drawable.inbox_notification)
                .setContentTitle(title).setContentText(text).setStyle(Notification.BigTextStyle().bigText(text))
                .setVisibility(Notification.VISIBILITY_SECRET).setAutoCancel(true).setOnlyAlertOnce(true)
                .setContentIntent(pending).build())
    }
    override fun onDestroy() {
        active=false; connectivity.unregisterNetworkCallback(networks); disconnect()
        client.dispatcher.executorService.shutdown()
        super.onDestroy()
    }
    override fun onBind(intent:Intent?) = null
}
