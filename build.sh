#!/usr/bin/env bash
# Build AirGate Android native binaries (airgated + airgatectl) and package
# a flashable Magisk / KernelSU / APatch module zip.
#
# Usage:
#   ./build.sh host          # Build & run unit/integration tests on macOS/Linux host
#   ./build.sh android       # Cross-compile arm64-v8a with Android NDK & package zip
#   ./build.sh android all   # Cross-compile arm64-v8a + armeabi-v7a & package zip
#   ./build.sh clean         # Remove build artifacts
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:-android}"
ABI_ARG="${2:-arm64-v8a}"
API="${ANDROID_API:-28}"
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK:-$HOME/Library/Android/sdk/ndk/magisk}}"

# Fallback: pick newest installed NDK if magisk symlink doesn't exist
if [ ! -d "$NDK" ] && [ -d "$HOME/Library/Android/sdk/ndk" ]; then
  LATEST_NDK="$(ls -1 "$HOME/Library/Android/sdk/ndk" | sort -V | tail -n 1)"
  [ -n "$LATEST_NDK" ] && NDK="$HOME/Library/Android/sdk/ndk/$LATEST_NDK"
fi

if [ "$MODE" = "clean" ]; then
  rm -rf "$PROJECT_DIR/build" "$PROJECT_DIR"/airgate-android-*.zip
  echo "Cleaned."
  exit 0
fi

if [ "$MODE" = "host" ]; then
  BUILD_DIR="$PROJECT_DIR/build/host"
  cmake -S "$PROJECT_DIR" -B "$BUILD_DIR" -GNinja -DCMAKE_BUILD_TYPE=RelWithDebInfo
  cmake --build "$BUILD_DIR"
  ctest --test-dir "$BUILD_DIR" --output-on-failure
  echo "==> Host build & tests passed."
  exit 0
fi

if [ "$MODE" = "android" ]; then
  if [ ! -d "$NDK" ]; then
    echo "ERROR: Android NDK not found at $NDK" >&2
    echo "Set ANDROID_NDK_HOME or install NDK via Android Studio." >&2
    exit 1
  fi

  ABIS=("arm64-v8a")
  [ "$ABI_ARG" = "all" ] && ABIS=("arm64-v8a" "armeabi-v7a")

  STAGE_DIR="$PROJECT_DIR/build/module_stage"
  rm -rf "$STAGE_DIR"
  cp -R "$PROJECT_DIR/module" "$STAGE_DIR"

  for ABI in "${ABIS[@]}"; do
    BUILD_DIR="$PROJECT_DIR/build/$ABI"
    echo "==> Building $ABI (API $API)..."
    cmake -S "$PROJECT_DIR" -B "$BUILD_DIR" -GNinja \
      -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
      -DANDROID_ABI="$ABI" \
      -DANDROID_PLATFORM="android-$API" \
      -DCMAKE_BUILD_TYPE=MinSizeRel
    cmake --build "$BUILD_DIR" --target airgated airgatectl

    mkdir -p "$STAGE_DIR/bin/$ABI"
    cp "$BUILD_DIR/airgated" "$STAGE_DIR/bin/$ABI/airgated"
    cp "$BUILD_DIR/airgatectl" "$STAGE_DIR/bin/$ABI/airgatectl"
    "$NDK/toolchains/llvm/prebuilt/"*/bin/llvm-strip \
      "$STAGE_DIR/bin/$ABI/airgated" "$STAGE_DIR/bin/$ABI/airgatectl" 2>/dev/null || true
    ls -lh "$STAGE_DIR/bin/$ABI/airgated" "$STAGE_DIR/bin/$ABI/airgatectl"
  done

  VERSION="$(grep '^version=' "$PROJECT_DIR/module/module.prop" | cut -d= -f2)"
  ZIP_NAME="airgate-android-${VERSION}.zip"
  (cd "$STAGE_DIR" && zip -qr "$PROJECT_DIR/$ZIP_NAME" .)
  echo "==> Packaged $PROJECT_DIR/$ZIP_NAME"
  ls -lh "$PROJECT_DIR/$ZIP_NAME"
  exit 0
fi

echo "Unknown mode: $MODE (use host | android | clean)" >&2
exit 1
