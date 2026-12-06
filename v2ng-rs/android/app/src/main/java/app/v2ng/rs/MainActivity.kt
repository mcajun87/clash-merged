package app.v2ng.rs

import android.app.NativeActivity
import android.content.Intent
import android.os.Bundle

/**
 * NativeActivity 的薄壳：只负责把 onStart 阶段的异常抓下来，别让它静默闪退。
 * 正常路径仍然走 android.app.NativeActivity → libv2ng_rs.so 的 android_main。
 */
class MainActivity : NativeActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        BootLog.log("MainActivity.onCreate enter")
        App.loadCxx()
        try {
            super.onCreate(savedInstanceState)
            BootLog.log("MainActivity.onCreate ok (native 已接管)")
        } catch (t: Throwable) {
            val trace = t.stackTraceToString()
            BootLog.log("MainActivity.onCreate FAILED\n$trace")
            runCatching {
                val i = Intent(this, ErrorActivity::class.java)
                i.putExtra("err", trace)
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                startActivity(i)
            }
            finish()
        }
    }
}
