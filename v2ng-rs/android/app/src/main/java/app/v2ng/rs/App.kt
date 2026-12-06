package app.v2ng.rs

import android.app.Application
import android.util.Log
import java.io.File

/**
 * 首次启动把 APK 内的 sub.txt / geoip.dat / geosite.dat 落到 filesDir，
 * 之后 Rust 侧只认 filesDir，不再碰 assets。
 */
class App : Application() {
    override fun onCreate() {
        super.onCreate()
        BootLog.attach(this)
        BootLog.log("App.onCreate: 开始落资源")
        for (name in listOf("sub.txt", "geoip.dat", "geosite.dat")) {
            val dst = File(filesDir, name)
            if (dst.length() > 0) continue
            runCatching {
                assets.open(name).use { input -> dst.outputStream().use { input.copyTo(it) } }
            }.onFailure { Log.w("v2ng-rs", "assets/$name 落地失败: $it") }
        }
    }
}
