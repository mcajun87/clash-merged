package app.v2ng.rs

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.File

/**
 * 薄壳：Android 只允许 Java/Kotlin 拿 VpnService 的 tun fd。
 * fd 建立后交给 Rust（JNI）→ Rust 拉起 libXray / hev-socks5-tunnel。
 */
class V2RayVpnService : VpnService() {

    companion object {
        const val TAG = "v2ng-rs"
        const val CHANNEL = "v2ng-rs-vpn"
        const val ACTION_START = "app.v2ng.rs.START"
        const val ACTION_STOP = "app.v2ng.rs.STOP"

        @Volatile var running = false
            private set

        init {
            System.loadLibrary("v2core")
        }

        @JvmStatic external fun nativeVersion(): String
        /** Rust 侧：tun fd + 节点序号，自行生成配置、拉 Xray、起 hev 隧道 */
        @JvmStatic external fun nativeStart(
            fd: Int, index: Int, dataDir: String, xrayPath: String, hevPath: String,
            socksPort: Int, mtu: Int
        ): Int
        @JvmStatic external fun nativeStop()
        /** [上行字节, 下行字节] */
        @JvmStatic external fun nativeTraffic(): LongArray
    }

    private var tun: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (running) return
        val cfg = Config(this)
        val b = Builder()
            .setSession("v2ng-rs")
            .setMtu(cfg.mtu)
            .addAddress(cfg.ifaceAddr, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(cfg.vpnDnsPrimary)
        if (cfg.ipv6) {
            b.addAddress("fdfe:dcba:9876::1", 126)
            b.addRoute("::", 0)
        }
        if (cfg.bypassLan) {
            b.addRoute("10.0.0.0", 8)
            b.addRoute("172.16.0.0", 12)
            b.addRoute("192.168.0.0", 16)
        }
        // 应用分流（未选中的应用直连）
        cfg.bypassPackages.forEach { b.addDisallowedApplication(it) }
        if (cfg.allowLan) b.allowBypass()
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)

        tun = b.establish() ?: run {
            Log.w(TAG, "establish() returned null")
            stopSelf()
            return
        }
        val nativeDir = applicationInfo.nativeLibraryDir
        val code = nativeStart(
            tun!!.fd,
            cfg.selected,
            filesDir.absolutePath,
            File(nativeDir, "libxray.so").absolutePath,
            File(nativeDir, "libhev-socks5-tunnel.so").absolutePath,
            cfg.localPort,
            cfg.mtu
        )
        if (code != 0) {
            Log.e(TAG, "nativeStart 失败 code=$code，见 filesDir/core.log")
            stopVpn()
            return
        }
        running = true
        startForeground(1, buildNotification("已连接", "0 B/s ↑  0 B/s ↓"))
        Log.i(TAG, "vpn up, fd=${tun!!.fd}, core=${nativeVersion()}")
    }

    private fun stopVpn() {
        if (!running) return
        nativeStop()
        tun?.close()
        tun = null
        running = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "v2ng-rs", NotificationManager.IMPORTANCE_LOW)
        )
    }

    private fun buildNotification(title: String, text: String): Notification {
        val open = PendingIntent.getActivity(
            this, 0,
            packageManager.getLaunchIntentForPackage(packageName),
            PendingIntent.FLAG_IMMUTABLE
        )
        val b = if (Build.VERSION.SDK_INT >= 26)
            Notification.Builder(this, CHANNEL) else Notification.Builder(this)
        return b.setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_vpn_ic)
            .setOngoing(true)
            .setContentIntent(open)
            .build()
    }

    /** 设置读取一律来自 Rust 落盘的 settings.json，避免 Kotlin 侧再维护一份状态 */
    class Config(ctx: Context) {
        private val json: org.json.JSONObject =
            runCatching {
                val f = File(ctx.filesDir, "settings.json")
                if (f.exists()) org.json.JSONObject(f.readText()) else org.json.JSONObject()
            }.getOrElse { org.json.JSONObject() }

        val mtu: Int = json.optInt("mtu", 1500)
        val ifaceAddr: String = json.optString("iface_addr", "10.10.14.221")
        val vpnDnsPrimary: String = json.optString("vpn_dns", "8.8.4.4,8.8.8.8").split(',')[0].trim()
        val ipv6: Boolean = json.optBoolean("ipv6", false)
        val bypassLan: Boolean = json.optBoolean("bypass_lan", true)
        val allowLan: Boolean = json.optBoolean("allow_lan", false)
        val newTun: Boolean = json.optBoolean("new_tun", false)
        val localPort: Int = json.optInt("local_port", 10808)
        val selected: Int = json.optInt("selected_index", 0)
        val bypassPackages: List<String> =
            runCatching {
                val f = File(ctx.filesDir, "bypass_packages.txt")
                if (f.exists()) f.readLines().map { it.trim() }.filter { it.isNotEmpty() } else emptyList()
            }.getOrElse { emptyList() }
    }
}
