#!/usr/bin/env bash
# Cross-compile AirGate Android (arm64-v8a, API 28) and deploy/verify on connected Mi 6 (sagit).
# Usage:
#   ./deploy_mi6.sh           # Build, push to /data/local/tmp/airgate, start & smoke-test (no reboot)
#   ./deploy_mi6.sh module    # Build & install as Magisk module (takes effect on boot / starts immediately)
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:-live}"
SERIAL="${ANDROID_SERIAL:-e2967c3e}"
ANDROID_SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
ADB="${ADB:-$ANDROID_SDK/platform-tools/adb}"

if [ ! -x "$ADB" ]; then
  ADB="$(command -v adb || true)"
fi
if [ -z "$ADB" ] || [ ! -x "$ADB" ]; then
  echo "ERROR: adb not found. Set ADB or ensure $ANDROID_SDK/platform-tools/adb exists." >&2
  exit 1
fi

echo "==> Checking device $SERIAL..."
"$ADB" -s "$SERIAL" wait-for-device
"$ADB" -s "$SERIAL" shell "su -c 'id'"

echo "==> Building arm64-v8a (API 28)..."
ANDROID_API=28 "$PROJECT_DIR/build.sh" android arm64-v8a

if [ "$MODE" = "module" ]; then
  ZIP="$(ls -1t "$PROJECT_DIR"/airgate-android-*.zip | head -n 1)"
  echo "==> Installing Magisk module $ZIP..."
  "$ADB" -s "$SERIAL" push "$ZIP" /data/local/tmp/airgate-module.zip
  "$ADB" -s "$SERIAL" shell "su -c 'magisk --install-module /data/local/tmp/airgate-module.zip && rm -f /data/local/tmp/airgate-module.zip'"
  echo "==> Module installed. Reboot or run './deploy_mi6.sh' for immediate live test."
  exit 0
fi

echo "==> Deploying live binaries to /data/local/tmp/airgate..."
"$ADB" -s "$SERIAL" shell "su -c 'pkill -TERM -x airgated 2>/dev/null || true; mkdir -p /data/adb/airgate/run /data/local/tmp/airgate'"
"$ADB" -s "$SERIAL" push "$PROJECT_DIR/build/arm64-v8a/airgated" /data/local/tmp/airgate/airgated
"$ADB" -s "$SERIAL" push "$PROJECT_DIR/build/arm64-v8a/airgatectl" /data/local/tmp/airgate/airgatectl
"$ADB" -s "$SERIAL" shell "su -c 'chmod 0755 /data/local/tmp/airgate/airgated /data/local/tmp/airgate/airgatectl'"

echo "==> Starting airgated on Mi 6..."
"$ADB" -s "$SERIAL" shell "su -c 'nohup /data/local/tmp/airgate/airgated --socket /data/adb/airgate/run/airgate.sock --config /data/adb/airgate/config.json --log /data/adb/airgate/airgated.log >/dev/null 2>&1 &'"
sleep 1

echo "==> Running live Mi 6 verification..."
"$ADB" -s "$SERIAL" shell "su -c '/data/local/tmp/airgate/airgatectl ping'"
"$ADB" -s "$SERIAL" shell "su -c '/data/local/tmp/airgate/airgatectl status'"
"$ADB" -s "$SERIAL" shell "su -c '/data/local/tmp/airgate/airgatectl link list'"
"$ADB" -s "$SERIAL" shell "su -c '/data/local/tmp/airgate/airgatectl wifi radio'"
"$ADB" -s "$SERIAL" shell "su -c '/data/local/tmp/airgate/airgatectl tuning show'"
"$ADB" -s "$SERIAL" shell "su -c '/data/local/tmp/airgate/airgatectl power'"
echo "==> Mi 6 live verification complete."
