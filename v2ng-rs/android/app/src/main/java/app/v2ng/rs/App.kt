package app.v2ng.rs

import android.app.Application
import android.util.Log
import java.io.File

/**
 * 首次启动把 APK 内的 sub.txt / geoip.dat / geosite.dat 落到 filesDir，
 * 之后 Rust 侧只认 filesDir，不再碰 assets。
 */
class App : Application() {
    companion object {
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
    }
}
