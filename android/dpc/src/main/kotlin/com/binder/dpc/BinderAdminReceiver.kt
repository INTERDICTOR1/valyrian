package com.binder.dpc

import android.app.admin.DeviceAdminReceiver
import android.content.ComponentName
import android.content.Context

/**
 * AD01: the Device Owner admin receiver. Once `dpm set-device-owner` (AD03/H03)
 * binds this as Device Owner, [PolicyManager] can apply the full restriction set.
 *
 * ARTIFACT ONLY — compiled + provisioned via the handed-off device gates.
 */
class BinderAdminReceiver : DeviceAdminReceiver() {

    override fun onEnabled(context: Context, intent: android.content.Intent) {
        // Admin active. Provisioning (AD03) calls PolicyManager.applyAll() with
        // DISALLOW_DEBUGGING_FEATURES deliberately scheduled LAST.
    }

    companion object {
        fun component(context: Context): ComponentName =
            ComponentName(context, BinderAdminReceiver::class.java)
    }
}
