package app.v2ng.rs

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.ScrollView
import android.widget.TextView

/** 只在 native 启动失败时出现，把异常原文贴在屏幕上，避免"点开就没了"。 */
class ErrorActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        BootLog.log("ErrorActivity shown")
        val msg = intent.getStringExtra("err") ?: "native 启动失败，未拿到异常文本"
        val tv = TextView(this).apply {
            text = "v2ng-rs 启动失败\n\n$msg\n\n完整日志：Android/data/app.v2ng.rs/files/boot.log"
            textSize = 12f
            setTextIsSelectable(true)
            setPadding(32, 64, 32, 32)
            gravity = Gravity.TOP
        }
        setContentView(ScrollView(this).apply { addView(tv) })
    }
}
