package com.binder.dpc

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * AD03 support: lets the provisioning script (provision.sh, over adb) drive policy
 * application in the right order via two explicit, separate commands:
 *
 *   ACTION_APPLY_EARLY          -> everything except debugging lockdown
 *   ACTION_APPLY_DEBUG_LOCKDOWN -> DISALLOW_DEBUGGING_FEATURES, the LAST step
 *                                  (closes ADB; nothing can be pushed afterward)
 *
 * Keeping them as two commands makes the "debugging lockdown is last" rule
 * explicit and auditable (test_provision.py asserts the script's ordering).
 *
 * ARTIFACT ONLY — runs on the provisioned device.
 */
class ProvisionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pm = PolicyManager(context)
        when (intent.action) {
            ACTION_APPLY_EARLY -> pm.applyEarly(
                approvedBrowserPkg = intent.getStringExtra("browser")
                    ?: "com.android.chrome",
                hiddenPkgs = intent.getStringArrayListExtra("hide") ?: arrayListOf()
            )
            ACTION_APPLY_DEBUG_LOCKDOWN -> pm.applyDebuggingLockdown()
        }
    }

    companion object {
        const val ACTION_APPLY_EARLY = "com.binder.dpc.APPLY_EARLY"
        const val ACTION_APPLY_DEBUG_LOCKDOWN = "com.binder.dpc.APPLY_DEBUG_LOCKDOWN"
    }
}
