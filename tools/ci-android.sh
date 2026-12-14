#!/usr/bin/env bash
# Run the Android UI tour on the emulator installed on this computer, the same
# test the android-ui CI job runs (mobile/scripts/android-ui-test.sh).
#
#   tools/ci-android.sh [AVD_NAME]      default AVD: vault_ci35 (Android 35, the version CI uses; the newest preview images break the Espresso test library)
#
# Needs the Android SDK (default ~/Android/Sdk, or set ANDROID_HOME), the
# emulator, one AVD and /dev/kvm. It boots the emulator without a window,
# builds the debug and test APKs, runs the tour, and shuts the emulator down.
# Screenshots land in mobile/android/build/screenshots.
set -euo pipefail
avd=${1:-vault_ci35}
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
export ANDROID_HOME=$sdk ANDROID_SDK_ROOT=$sdk
export PATH="$sdk/emulator:$sdk/platform-tools:$PATH"
cd "$(git rev-parse --show-toplevel)"

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "no access to /dev/kvm: the emulator would be far too slow" >&2; exit 1; }
command -v emulator >/dev/null || { echo "emulator not found under $sdk/emulator" >&2; exit 1; }
emulator -list-avds | grep -qx "$avd" || { echo "no AVD named $avd (have: $(emulator -list-avds | tr '\n' ' '))" >&2; exit 1; }

have=$(rustc --print sysroot)/lib/rustlib
for t in aarch64-linux-android x86_64-linux-android; do
  [ -d "$have/$t" ] || { echo "Rust has no $t standard library. Install it with rustup (the distribution's rust package cannot add targets):
  rustup target add aarch64-linux-android x86_64-linux-android
and make sure cargo-ndk is installed: cargo install cargo-ndk --locked" >&2; exit 1; }
done

export AWS_LC_SYS_USE_SYSTEM="${AWS_LC_SYS_USE_SYSTEM:-0}"

echo "== building the app and test APKs"
(cd mobile/android && ./gradlew --console=plain assembleDebug assembleDebugAndroidTest)

echo "== starting the emulator ($avd)"
log=$(mktemp)
emulator -avd "$avd" -port 5584 -no-window -no-snapshot -wipe-data -no-boot-anim -noaudio -gpu swiftshader_indirect -camera-back none >"$log" 2>&1 &
emu=$!
export ANDROID_SERIAL=emulator-5584   # ignore any other device or emulator that is running
trap 'adb emu kill >/dev/null 2>&1 || true; kill "$emu" 2>/dev/null || true; rm -f "$log"' EXIT

adb wait-for-device
until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do
  kill -0 "$emu" 2>/dev/null || { echo "emulator exited early:" >&2; tail -20 "$log" >&2; exit 1; }
  sleep 3
done

echo "== running the tour"
mobile/scripts/android-ui-test.sh "$avd"
echo "android tour passed; screenshots in mobile/android/build/screenshots"
