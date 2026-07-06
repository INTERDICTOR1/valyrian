package com.binder.dpc

import android.app.admin.DevicePolicyManager
import android.app.admin.FactoryResetProtectionPolicy
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.UserManager

/**
 * AD01: applies the Device Owner policy set that makes the phone's blocking hard
 * to peel off from inside the device.
 *
 * Ordering rule (enforced by AD03 + asserted in test_provision.py):
 * DISALLOW_DEBUGGING_FEATURES is applied LAST and separately, because it closes
 * the ADB channel — once it's set you can no longer push fixes over adb. Every
 * other restriction goes on first while ADB is still available as an escape hatch
 * during build/calibration.
 *
 * ARTIFACT ONLY — compiled + provisioned via the handed-off device gates.
 */
class PolicyManager(private val context: Context) {

    private val dpm =
        context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
    private val admin: ComponentName = BinderAdminReceiver.component(context)

    /** Restrictions safe to apply early (ADB stays open). */
    private val earlyRestrictions = listOf(
        UserManager.DISALLOW_CONFIG_PRIVATE_DNS,   // can't switch resolver to bypass sinkhole
        UserManager.DISALLOW_CONFIG_VPN,           // can't disable our always-on VPN
        UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
        UserManager.DISALLOW_ADD_USER,             // no second user to dodge policy
        UserManager.DISALLOW_SAFE_BOOT,            // no safe-mode to disable apps
        UserManager.DISALLOW_FACTORY_RESET         // raises the wipe bar (still resettable via recovery)
    )

    /**
     * Phase-A apply: everything EXCEPT the debugging lockdown. Idempotent — each
     * call sets to target; re-running changes nothing.
     */
    fun applyEarly(approvedBrowserPkg: String, hiddenPkgs: List<String>) {
        check(dpm.isDeviceOwnerApp(context.packageName)) { "not device owner" }

        for (r in earlyRestrictions) dpm.addUserRestriction(admin, r)

        // Hide every other browser so only the approved one (with its policy) runs.
        for (pkg in hiddenPkgs) {
            runCatching { dpm.setApplicationHidden(admin, pkg, true) }
        }
        runCatching { dpm.setApplicationHidden(admin, approvedBrowserPkg, false) }

        // Block uninstalling the DPC itself.
        dpm.setUninstallBlocked(admin, context.packageName, true)

        // Factory Reset Protection (FRP): lock reset behind known account(s).
        // The credential is Phase-B (HB3, HELD); here we only install the policy
        // shell so the wiring exists.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                dpm.setFactoryResetProtectionPolicy(
                    admin,
                    FactoryResetProtectionPolicy.Builder()
                        .setFactoryResetProtectionEnabled(true)
                        .build()
                )
            }
        }

        // Always-on VPN with lockdown=true: ALL traffic must go through our
        // SinkholeVpnService; if the VPN is down, no traffic leaks (fail-closed).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            dpm.setAlwaysOnVpnPackage(admin, context.packageName, /*lockdown=*/true)
        }
    }

    /**
     * LAST step (AD03/H05): closes the ADB channel. Call only after everything
     * else is verified, because there is no easy push-a-fix path afterward.
     */
    fun applyDebuggingLockdown() {
        check(dpm.isDeviceOwnerApp(context.packageName)) { "not device owner" }
        dpm.addUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
    }
}
