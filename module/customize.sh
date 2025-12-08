#!/system/bin/sh
# Install matching ABI binaries into system/bin/ for systemless PATH access.

ABI="$(getprop ro.product.cpu.abi)"
case "$ABI" in
  arm64-v8a*) TARGET_ABI="arm64-v8a" ;;
  armeabi-v7a*) TARGET_ABI="armeabi-v7a" ;;
  *) abort "! Unsupported ABI: $ABI" ;;
esac

if [ ! -f "$MODPATH/bin/$TARGET_ABI/airgated" ]; then
  abort "! Missing prebuilt binary for $TARGET_ABI"
fi

ui_print "- Installing AirGate ($TARGET_ABI)..."
mkdir -p "$MODPATH/system/bin"
cp "$MODPATH/bin/$TARGET_ABI/airgated" "$MODPATH/system/bin/airgated"
cp "$MODPATH/bin/$TARGET_ABI/airgatectl" "$MODPATH/system/bin/airgatectl"
rm -rf "$MODPATH/bin"

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/system/bin/airgated" 0 0 0755
set_perm "$MODPATH/system/bin/airgatectl" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755

mkdir -p /data/adb/airgate/run
chmod 0750 /data/adb/airgate
chmod 0750 /data/adb/airgate/run
ui_print "- Done. Control via 'airgatectl status' or AirGate App."
