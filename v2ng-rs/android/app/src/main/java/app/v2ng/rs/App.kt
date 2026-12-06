package app.v2ng.rs

import android.app.Application
import android.util.Log
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 首次启动把 APK 内的 sub.txt / geoip.dat / geosite.dat 落到 filesDir，
 * 之后 Rust 侧只认 filesDir，不再碰 assets。
 */
class App : Application() {
    companion object {
        /** 默认订阅：原生 v2rayN sub.txt，Xray 直接吃 */
        private const val DEFAULT_SUB =
            "https://raw.githubusercontent.com/mcajun87/free-node-aggregator/main/sub/sub.txt"

        private val refreshing = AtomicBoolean(false)

        private fun mirrorList(url: String): List<String> {
            val out = mutableListOf(url)
            val rest = url.removePrefix("https://raw.githubusercontent.com/")
            if (rest != url) {
                val parts = rest.split("/", limit = 4)
                if (parts.size == 4) {
                    val (owner, repo, branch, path) = parts
                    out += "https://cdn.jsdelivr.net/gh/$owner/$repo@$branch/$path"
                    out += "https://ghproxy.net/https://raw.githubusercontent.com/$owner/$repo/$branch/$path"
                }
            }
            return out
        }

        /** 静默刷新订阅：失败不影响启动，成功后下次启动即是最新节点 */
        fun refreshSubAsync(app: Application) {
            val dst = File(app.filesDir, "sub.txt")
            if (dst.length() > 100_000L && System.currentTimeMillis() - dst.lastModified() < 6 * 3600_000L) return
            if (!refreshing.compareAndSet(false, true)) return
            Thread {
                for (cand in mirrorList(DEFAULT_SUB)) {
                    try {
                        val c = URL(cand).openConnection() as HttpURLConnection
                        c.connectTimeout = 10000
                        c.readTimeout = 15000
                        c.instanceFollowRedirects = true
                        c.setRequestProperty("User-Agent", "v2ng-rs/0.1.0")
                        if (c.responseCode != 200) { c.disconnect(); continue }
                        val tmp = File(app.filesDir, "sub.txt.download")
                        c.inputStream.use { i -> tmp.outputStream().use { o -> i.copyTo(o) } }
                        c.disconnect()
                        if (tmp.length() > 1000 && tmp.readText().contains("://")) {
                            if (dst.exists() && !dst.delete()) { tmp.delete(); continue }
                            if (tmp.renameTo(dst)) {
                                BootLog.log("订阅已刷新：${dst.length()} 字节，来自 $cand")
                                return@Thread
                            } else tmp.delete()
                        } else tmp.delete()
                    } catch (e: Exception) {
                        BootLog.log("刷新订阅失败 $cand: $e")
                    }
                }
                refreshing.set(false)
            }.start()
        }

        /** Skia 依赖 libc++，必须先于 libv2ng_rs.so 载入，否则 dlopen 找不到 C++ 符号 */
        @Volatile private var cxxLoaded = false

        fun loadCxx() {
            if (cxxLoaded) return
            runCatching { System.loadLibrary("c++_shared") }
                .onSuccess { cxxLoaded = true }
                .onFailure { BootLog.log("loadLibrary c++_shared 失败: $it") }
        }
    }

    override fun onCreate() {
        super.onCreate()
        BootLog.attach(this)
        loadCxx()
        BootLog.log("App.onCreate: 开始落资源")
        for (name in listOf("sub.txt", "geoip.dat", "geosite.dat")) {
            val dst = File(filesDir, name)
            if (dst.length() > 0) continue
            runCatching {
                assets.open(name).use { input -> dst.outputStream().use { input.copyTo(it) } }
            }.onFailure { Log.w("v2ng-rs", "assets/$name 落地失败: $it") }
        }
        refreshSubAsync(this)
    }
}
