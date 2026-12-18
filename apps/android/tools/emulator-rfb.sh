#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Android API 35 x86_64 emulator acceptance for the 8.5b RFB first frame:
# builds the tagged fixture native library + debug/test APKs, starts the host
# rfbfixture, runs RfbFirstFrameTest over adb reverse for Raw and Tight, and
# stores all raw logs, traces and SHA256SUMS under
# <repository>/.cache/mobile-evidence/android/<UTC timestamp>/ by default.
# Paths come from the environment or repo-local defaults; no personal absolute
# paths are baked in.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
ANDROID_APP="$REPO_ROOT/apps/android"
GO_DIR="$REPO_ROOT/packages/remote-go"
VECTORS_DIR="$GO_DIR/internal/rfb/testdata/vectors"

HOME_WIN="$(cygpath -w "$HOME" 2>/dev/null || printf '%s' "$HOME")"
export OM_SCRATCH="${OM_SCRATCH:-$REPO_ROOT/.cache/mobile-design-scratch}"
export GOROOT="${GOROOT:-$(go env GOROOT 2>/dev/null || true)}"
export GOCACHE="${GOCACHE:-$OM_SCRATCH/gocache}"
export GOMODCACHE="${GOMODCACHE:-$OM_SCRATCH/gomod}"
export GOPATH="${GOPATH:-$OM_SCRATCH/gopath}"
export GOTMPDIR="${GOTMPDIR:-$OM_SCRATCH/gotmp}"
export TEMP="${TEMP:-${TMPDIR:-$OM_SCRATCH/tmp}}"
export TMP="$TEMP"
export JAVA_HOME="${OWNMESH_JAVA_HOME:-${JAVA_HOME:-}}"
export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.0.13004108}"
export ANDROID_USER_HOME="${ANDROID_USER_HOME:-$HOME_WIN/.android}"
export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-$HOME_WIN/.android/avd}"
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$HOME_WIN/.gradle}"
export CGO_ENABLED=1

PATH_PREFIX=""
append_path() {
  local entry="$1"
  [ -n "$entry" ] || return 0
  if command -v cygpath >/dev/null 2>&1; then
    entry="$(cygpath -u "$entry" 2>/dev/null || printf '%s' "$entry")"
  fi
  PATH_PREFIX="${PATH_PREFIX:+$PATH_PREFIX:}$entry"
}
append_path "${GOROOT:+$GOROOT/bin}"
if python_path="$(command -v python 2>/dev/null)"; then
  append_path "$(dirname "$python_path")"
fi
append_path "${JAVA_HOME:+$JAVA_HOME/bin}"
append_path "${ANDROID_HOME:+$ANDROID_HOME/platform-tools}"
append_path "${ANDROID_HOME:+$ANDROID_HOME/emulator}"
append_path "${ANDROID_HOME:+$ANDROID_HOME/cmdline-tools/latest/bin}"
export PATH="${PATH_PREFIX:+$PATH_PREFIX:}$PATH"

mkdir -p "$OM_SCRATCH" "$GOCACHE" "$GOMODCACHE" "$GOPATH" "$GOTMPDIR" "$TEMP" \
  "$(cygpath -u "$ANDROID_AVD_HOME")" "$(cygpath -u "$GRADLE_USER_HOME")"

EVIDENCE_BASE="${EVIDENCE_BASE:-$REPO_ROOT/.cache/mobile-evidence/android}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EV="${EVIDENCE_DIR:-$EVIDENCE_BASE/$STAMP}"
mkdir -p "$EV"

AVD_NAME="om_api35"
SERIAL="emulator-5554"
EMU_PID=""
EMU_STARTED=0
FIX_PID=""
stop_emulator() {
  if [ "$EMU_STARTED" = 1 ]; then
    EMU_STARTED=0
    adb -s "$SERIAL" emu kill >/dev/null 2>&1 || true
    sleep 1
    if kill -0 "$EMU_PID" >/dev/null 2>&1; then
      kill "$EMU_PID" >/dev/null 2>&1 || true
    fi
    wait "$EMU_PID" 2>/dev/null || true
  fi
}
cleanup() {
  if [ -n "$FIX_PID" ] && kill -0 "$FIX_PID" >/dev/null 2>&1; then
    kill "$FIX_PID" >/dev/null 2>&1 || true
    wait "$FIX_PID" 2>/dev/null || true
  fi
  stop_emulator
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "== Android RFB emulator evidence =="
echo "EV=$EV"
{
  echo "stamp_utc=$STAMP"
  echo "repo=$REPO_ROOT"
  uname -a || true
  go version || true
  java -version 2>&1 || true
  python --version || true
  adb version 2>&1 | head -n 2 || true
  emulator -version 2>&1 | head -n 2 || true
  echo "ANDROID_HOME=$ANDROID_HOME"
  echo "ANDROID_NDK_HOME=$ANDROID_NDK_HOME"
  echo "ANDROID_AVD_HOME=$ANDROID_AVD_HOME"
  echo "GRADLE_USER_HOME=$GRADLE_USER_HOME"
} > "$EV/env.log" 2>&1

SYSIMG_UNIX="$(cygpath -u "$ANDROID_HOME")/system-images/android-35/default/x86_64"
if [ ! -d "$SYSIMG_UNIX" ]; then
  echo "missing system image $SYSIMG_UNIX" > "$EV/sysimg.log"
  cat "$EV/sysimg.log" >&2
  exit 1
fi
ls -la "$SYSIMG_UNIX" > "$EV/sysimg.log" 2>&1

AVD_HOME_UNIX="$(cygpath -u "$ANDROID_AVD_HOME")"
AVDMANAGER="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager.bat"
if [ ! -f "$(cygpath -u "$AVDMANAGER")" ]; then
  fail "avdmanager.bat not found at $AVDMANAGER"
fi
if [ ! -f "$AVD_HOME_UNIX/$AVD_NAME.ini" ]; then
  set +e
  echo no | "$AVDMANAGER" create avd -n "$AVD_NAME" -k "system-images;android-35;default;x86_64" -d pixel_6 --force > "$EV/avd-create.log" 2>&1
  rc=$?
  set -e
  [ "$rc" -eq 0 ] || { cat "$EV/avd-create.log" >&2; fail "avdmanager create failed ($rc)"; }
else
  echo "reusing existing AVD $AVD_NAME" > "$EV/avd-create.log"
fi

set +e
emulator -accel-check > "$EV/accel-check.log" 2>&1
accel_rc=$?
set -e
if [ "$accel_rc" -ne 0 ]; then
  cat "$EV/accel-check.log" >&2
  fail "emulator -accel-check exited $accel_rc (no usable hypervisor)"
fi
if grep -qiE 'not usable|not installed|not available|hypervisor.*not|disabled' "$EV/accel-check.log"; then
  cat "$EV/accel-check.log" >&2
  fail "emulator reports no usable hypervisor"
fi
if ! grep -qE 'usable|installed' "$EV/accel-check.log"; then
  cat "$EV/accel-check.log" >&2
  fail "emulator -accel-check did not report a usable accelerator"
fi

echo "-- building native libraries and APKs --"
cd "$ANDROID_APP"
OWNMESH_REMOTE_TAGS="" python tools/native.py remote > "$EV/native-build-prod.log" 2>&1
OWNMESH_REMOTE_TAGS=rfbfixture python tools/native.py remote > "$EV/native-build-fixture.log" 2>&1
{
  sha256sum build/native/jniLibs/arm64-v8a/libmeshremote.so build/native/jniLibs/x86_64/libmeshremote.so \
    build/native-fixture/jniLibs/arm64-v8a/libmeshremote.so build/native-fixture/jniLibs/x86_64/libmeshremote.so
  echo '--- build/native/remote.json ---'
  cat build/native/remote.json
  echo '--- build/native-fixture/remote.json ---'
  cat build/native-fixture/remote.json
} > "$EV/so.sha256" 2>&1
python - > "$EV/fixture-marker-check.log" 2>&1 <<'PY'
from pathlib import Path
marker = b"ownmesh-rfbfixture-transport-tcp-v1"
for base in ("build/native", "build/native-fixture"):
    for path in sorted(Path(base).rglob("libmeshremote.so")):
        data = path.read_bytes()
        print(path.as_posix(), "rfbfixture_count=", data.count(b"rfbfixture"), "marker_count=", data.count(marker))
for path in Path("build/native").rglob("libmeshremote.so"):
    data = path.read_bytes()
    assert b"rfbfixture" not in data and marker not in data, f"fixture marker leaked into {path}"
for path in Path("build/native-fixture").rglob("libmeshremote.so"):
    assert marker in path.read_bytes(), f"fixture marker missing from {path}"
print("FIXTURE_MARKER_CHECK_OK")
PY

./gradlew --no-daemon -PownmeshNative=remote assembleDebug assembleDebugAndroidTest > "$EV/gradle.log" 2>&1

APK_DEBUG="$ANDROID_APP/app/build/outputs/apk/debug/app-debug.apk"
APK_TEST="$ANDROID_APP/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
[ -f "$APK_DEBUG" ] || fail "missing $APK_DEBUG"
[ -f "$APK_TEST" ] || fail "missing $APK_TEST"
sha256sum "$APK_DEBUG" "$APK_TEST" > "$EV/apk.sha256"

cd "$GO_DIR"
go build -tags rfbfixture -o "$OM_SCRATCH/rfbfixture.exe" ./cmd/rfbfixture > "$EV/fixture-build.log" 2>&1
[ -f "$OM_SCRATCH/rfbfixture.exe" ] || fail "rfbfixture.exe was not built"

# Start the emulator only after native/Gradle builds to avoid memory pressure.
emulator -avd "$AVD_NAME" -port 5554 -no-snapshot -no-audio -no-boot-anim \
  -gpu swiftshader_indirect -no-window > "$EV/emulator.log" 2>&1 &
EMU_PID=$!
EMU_STARTED=1
export ANDROID_SERIAL="$SERIAL"

echo "-- waiting for emulator boot --"
adb -s "$SERIAL" wait-for-device
booted=0
for i in $(seq 1 120); do
  if ! kill -0 "$EMU_PID" >/dev/null 2>&1; then
    tail -n 80 "$EV/emulator.log" >&2 || true
    fail "emulator exited before boot completed"
  fi
  boot_val="$(adb -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
  if [ "$boot_val" = "1" ]; then
    booted=1
    break
  fi
  sleep 5
done
[ "$booted" = 1 ] || fail "emulator boot timed out"
{
  echo "ro.build.version.sdk=$(adb -s "$SERIAL" shell getprop ro.build.version.sdk 2>&1 | tr -d '\r')"
  echo "ro.product.cpu.abi=$(adb -s "$SERIAL" shell getprop ro.product.cpu.abi 2>&1 | tr -d '\r')"
  echo "ro.product.model=$(adb -s "$SERIAL" shell getprop ro.product.model 2>&1 | tr -d '\r')"
} > "$EV/device-props.log"
grep -qx 'ro.build.version.sdk=35' "$EV/device-props.log" || fail "unexpected SDK in device-props.log"
grep -qx 'ro.product.cpu.abi=x86_64' "$EV/device-props.log" || fail "unexpected ABI in device-props.log"

adb -s "$SERIAL" install -r "$(cygpath -w "$APK_DEBUG")" > "$EV/install.log" 2>&1
adb -s "$SERIAL" install -r "$(cygpath -w "$APK_TEST")" >> "$EV/install.log" 2>&1
grep -q 'Success' "$EV/install.log" || { cat "$EV/install.log" >&2; fail "adb install failed"; }

EXPECTED_CRC="$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["frame_crc32"])' "$(cygpath -w "$VECTORS_DIR/expected.json")")"

check_trace() {
  local enc="$1"
  python - "$(cygpath -w "$EV/wire-trace-$enc.json")" "$(cygpath -w "$VECTORS_DIR")" > "$EV/trace-check-$enc.log" 2>&1 <<'PY'
import json, sys
from pathlib import Path
trace = json.load(open(sys.argv[1]))
vdir = Path(sys.argv[2])
pf = (vdir / "set_pixel_format.hex").read_text().strip().lower()
se = (vdir / "set_encodings.hex").read_text().strip().lower()
assert trace["set_pixel_format_hex"], "no set_pixel_format_hex"
assert all(h.lower() == pf for h in trace["set_pixel_format_hex"]), trace["set_pixel_format_hex"]
assert trace["set_encodings_hex"], "no set_encodings_hex"
assert all(h.lower() == se for h in trace["set_encodings_hex"]), trace["set_encodings_hex"]
assert trace["clipboard_message_type_counts"]["6"] == 0, trace["clipboard_message_type_counts"]
assert trace["continuous_updates_message_type_counts"]["150"] == 0, trace["continuous_updates_message_type_counts"]
fbur = trace["fbur_ms"]
assert fbur, "fbur_ms empty"
assert all(x > 0 for x in fbur), fbur
assert all(fbur[i] >= fbur[i-1] for i in range(1, len(fbur))), fbur
print("TRACE_CHECK_OK set_pixel_format_hex=" + pf + " set_encodings_hex=" + se + " fbur_ms=" + str(fbur))
PY
}

run_encoding() {
  local enc="$1"
  local fixture_log="$EV/fixture-$enc.log"
  local trace="$EV/wire-trace-$enc.json"
  local instrument_log="$EV/instrument-$enc.log"
  local logcat_log="$EV/logcat-$enc.log"
  local reverse_log="$EV/adb-reverse-$enc.log"
  echo "-- running fixture/emulator test: $enc --"

  "$OM_SCRATCH/rfbfixture.exe" --listen 127.0.0.1:5901 --size 64x48 --encoding "$enc" --connections 2 \
    --trace "$trace" --verify > "$fixture_log" 2>&1 &
  local fpid=$!
  FIX_PID=$fpid
  local ready=0
  for _ in $(seq 1 50); do
    if grep -q 'listening on' "$fixture_log" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 "$fpid" >/dev/null 2>&1; then break; fi
    sleep 0.2
  done
  if [ "$ready" != 1 ]; then
    cat "$fixture_log" >&2 || true
    wait "$fpid" 2>/dev/null || true
    fail "fixture did not start for $enc"
  fi

  if ! adb -s "$SERIAL" reverse tcp:5901 tcp:5901 > "$reverse_log" 2>&1; then
    cat "$reverse_log" >&2 || true
    fail "adb reverse tcp:5901 tcp:5901 unavailable; loopback RFB fixture requires adb reverse (10.0.2.2 fallback is rejected by tcp host validation)"
  fi
  adb -s "$SERIAL" logcat -c >/dev/null 2>&1 || true

  local inst_args=(-w -e class dev.ownmesh.remote.RfbFirstFrameTest,dev.ownmesh.remote.RfbViewModelUiTest)
  set +e
  adb -s "$SERIAL" shell am instrument "${inst_args[@]}" \
    test.ownmesh.app.debug.test/androidx.test.runner.AndroidJUnitRunner > "$instrument_log" 2>&1
  local inst_rc=$?
  set -e
  adb -s "$SERIAL" logcat -d > "$logcat_log" 2>&1 || true
  adb -s "$SERIAL" reverse --remove tcp:5901 >/dev/null 2>&1 || true

  local waited=0
  while kill -0 "$fpid" >/dev/null 2>&1 && [ "$waited" -lt 50 ]; do
    sleep 0.2
    waited=$((waited + 1))
  done
  local fix_rc=0
  if kill -0 "$fpid" >/dev/null 2>&1; then
    kill "$fpid" >/dev/null 2>&1 || true
    wait "$fpid" 2>/dev/null || true
    fix_rc=124
    echo "fixture_did_not_exit_after_client_close" > "$EV/fixture-exit-$enc.log"
  else
    set +e
    wait "$fpid"
    fix_rc=$?
    set -e
    echo "fixture_exit=$fix_rc" > "$EV/fixture-exit-$enc.log"
  fi
  FIX_PID=""

  [ "$inst_rc" -eq 0 ] || { cat "$instrument_log" >&2; fail "am instrument exit $inst_rc ($enc)"; }
  grep -q 'OK (2 tests)' "$instrument_log" || { cat "$instrument_log" >&2; fail "instrument log missing OK (2 tests) ($enc)"; }
  if grep -qiE 'skipped|assumption|assume' "$instrument_log"; then
    cat "$instrument_log" >&2
    fail "instrument log contains skipped/assumption marker ($enc)"
  fi
  grep -q "RFB_FIRST_FRAME_OK w=64 h=48 center=102030ff checksum=$EXPECTED_CRC" "$logcat_log" || {
    echo "missing RFB_FIRST_FRAME_OK with expected checksum $EXPECTED_CRC ($enc)" >&2
    grep -i 'RFB_' "$logcat_log" >&2 || true
    fail "logcat missing RFB_FIRST_FRAME_OK ($enc)"
  }
  grep -q 'RFB_FRAME_SINK_OK' "$logcat_log" || fail "logcat missing RFB_FRAME_SINK_OK ($enc)"
  grep -q "RFB_VM_UI_OK w=64 h=48 center=102030ff checksum=$EXPECTED_CRC" "$logcat_log" || {
    echo "missing RFB_VM_UI_OK with expected checksum $EXPECTED_CRC ($enc)" >&2
    grep -i 'RFB_' "$logcat_log" >&2 || true
    fail "logcat missing RFB_VM_UI_OK ($enc)"
  }
  [ "$fix_rc" -eq 0 ] || { cat "$fixture_log" >&2; fail "fixture exited $fix_rc ($enc)"; }
  grep -q 'rfbfixture verify OK' "$fixture_log" || { cat "$fixture_log" >&2; fail "fixture verify did not OK ($enc)"; }
  check_trace "$enc"
  echo "PASS $enc: $(grep 'RFB_FIRST_FRAME_OK' "$logcat_log" | tail -n 1)"
}

run_encoding raw
run_encoding tight

stop_emulator
(
  cd "$EV"
  files="$(ls -1 | grep -v '^SHA256SUMS$' | sort)"
  sha256sum $files > SHA256SUMS
)
echo "EVIDENCE_DIR=$EV"
echo "SHA256SUMS sha256: $(sha256sum "$EV/SHA256SUMS" | awk '{print $1}')"
echo "PASS Android RFB Raw/Tight first frame #102030"
