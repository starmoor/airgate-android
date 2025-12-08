#!/system/bin/sh
# Boot-time launcher for airgated (cold standby ~1.5-2.5 MB RSS, 0% idle CPU).

MODDIR="${0%/*}"
DATA_DIR="/data/adb/airgate"
RUN_DIR="$DATA_DIR/run"

# Wait for boot completion so netd/sysctl are settled
while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done

mkdir -p "$RUN_DIR"
chmod 0750 "$DATA_DIR" "$RUN_DIR"

# Start single-instance airgated in background
if ! pgrep -x airgated >/dev/null 2>&1; then
  nohup "$MODDIR/system/bin/airgated" \
    --socket "$RUN_DIR/airgate.sock" \
    --config "$DATA_DIR/config.json" \
    --log "$DATA_DIR/airgated.log" \
    >/dev/null 2>&1 &
fi
