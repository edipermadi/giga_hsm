#!/bin/sh
# Compiles the firmware with the project's LVGL settings.
#   ./build.sh                 compile
#   ./build.sh /dev/ttyACM0    compile and upload
# EXTRA_FLAGS adds compiler flags. ARDUINO_CLI overrides the arduino-cli command.
set -eu
cd "$(dirname "$0")"
CLI=${ARDUINO_CLI:-arduino-cli}
FQBN=arduino:mbed_giga:giga
OUT=${BUILD_DIR:-$PWD/build}
$CLI compile -b $FQBN --build-path "$OUT" \
    --build-property "build.extra_flags=\"-I$PWD/src\" -DLV_CONF_PATH=<giga_lv_conf.h> ${EXTRA_FLAGS:-}" .
[ $# -eq 0 ] || $CLI upload -b $FQBN -p "$1" --input-dir "$OUT" .
