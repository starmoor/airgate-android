#!/system/bin/sh
# Cleanly stop airgated (triggers dirty-tracked rollback) and remove runtime files.

pkill -TERM -x airgated 2>/dev/null || true
sleep 1
rm -rf /data/adb/airgate/run
