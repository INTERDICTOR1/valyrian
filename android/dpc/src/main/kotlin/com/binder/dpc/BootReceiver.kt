package com.binder.dpc

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/**
 * AD02 support: re-arm the sinkhole VPN after a reboot. With always-on + lockdown
 * the platform already restarts it, but this is belt-and-suspenders.
 *
 * ARTIFACT ONLY — runs on the provisioned device.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            if (VpnService.prepare(context) == null) {
                context.startService(Intent(context, SinkholeVpnService::class.java))
            }
        }
    }
}
