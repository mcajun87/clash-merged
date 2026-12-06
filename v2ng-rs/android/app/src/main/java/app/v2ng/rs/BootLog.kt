package app.v2ng.rs

import android.content.Context
import android.util.Log
import java.io.File

/**
 * 启动阶段打点：同时写 logcat 和 Android/data/app.v2ng.rs/files/boot.log。
 * 闪退后拿不到 logcat 时，仍能靠这个文件定位到挂在哪一步。
 */
object BootLog {
    const val TAG = "v2ng-rs"

    @Volatile
    private var dir: File? = null

    fun attach(ctx: Context) {
        runCatching {
            dir = ctx.getExternalFilesDir(null)
            val prev = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { t, e ->
                log("UNCAUGHT ${t.name}\n${e.stackTraceToString()}")
                prev?.uncaughtException(t, e)
            }
            log("process start: sdk=${android.os.Build.VERSION.SDK_INT} abi=${android.os.Build.SUPPORTED_ABIS.firstOrNull()} model=${android.os.Build.MODEL}")
        }
    }

    fun log(msg: String) {
        Log.e(TAG, msg)
        val d = dir ?: return
        runCatching {
            File(d, "boot.log").appendText(
                android.text.format.DateFormat.format("HH:mm:ss", System.currentTimeMillis()).toString() + "  " + msg + "\n"
            )
        }
    }
}
