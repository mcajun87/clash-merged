package app.v2ng.rs

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import java.io.File
import org.json.JSONObject

/** 开机自启：只在 settings.json 里 boot_connect = true 时才拉起 VpnService */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val boot = runCatching {
            val f = File(ctx.filesDir, "settings.json")
            if (f.exists()) JSONObject(f.readText()).optBoolean("boot_connect", false) else false
        }.getOrElse { false }
        if (!boot) return
        val svc = Intent(ctx, V2RayVpnService::class.java).setAction(V2RayVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(svc) else ctx.startService(svc)
    }
}
