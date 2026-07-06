#!/usr/bin/env bash
# provision.sh — unit AD03: Android provisioning + policy-apply sequence.
#
# RUN BY HUMAN from the computer, against a freshly factory-reset phone in OOBE
# with USB debugging on (the H01/H02 human gates). This script is the AD03
# ARTIFACT; the build agent does NOT run it (no adb here, and it reconfigures a
# real device).
#
# CRITICAL ORDERING (asserted by test_provision.py):
#   set-device-owner -> copy blocklist asset -> APPLY_EARLY -> start VPN ->
#   (verify) -> APPLY_DEBUG_LOCKDOWN  <-- LAST: this closes the adb channel, so
#   nothing can be pushed/fixed after it. Everything else must succeed first.
set -euo pipefail

PKG="com.binder.dpc"
ADMIN="${PKG}/.BinderAdminReceiver"
APK="${1:-app-release.apk}"
BROWSER="${2:-com.android.chrome}"

echo "[AD03] (H03) installing APK: ${APK}"
adb install -r -g "${APK}"

echo "[AD03] (H03) granting Device Owner"
adb shell dpm set-device-owner "${ADMIN}"

echo "[AD03] pushing shared blocklist into app assets dir"
adb push ../config/blocklist.txt /sdcard/Android/data/${PKG}/files/blocklist.txt

echo "[AD03] (H04) APPLY_EARLY: restrictions, hide browsers, FRP shell, always-on VPN"
adb shell am broadcast -a com.binder.dpc.APPLY_EARLY \
    -n "${PKG}/.ProvisionReceiver" \
    --es browser "${BROWSER}"

echo "[AD03] (H04) starting the sinkhole VPN"
adb shell am start-foreground-service -n "${PKG}/.SinkholeVpnService" || true

echo "[AD03] VERIFY on-device now (run acceptance ACC_A). Only proceed if green."
read -r -p "All acceptance checks passed and you are ready to close ADB? [type SEAL]: " ans
[ "${ans}" = "SEAL" ] || { echo "aborted before debugging lockdown"; exit 1; }

echo "[AD03] (H05) APPLY_DEBUG_LOCKDOWN -- LAST STEP, closes ADB"
adb shell am broadcast -a com.binder.dpc.APPLY_DEBUG_LOCKDOWN \
    -n "${PKG}/.ProvisionReceiver"

echo "[AD03] done. ADB channel now closed by DISALLOW_DEBUGGING_FEATURES."
