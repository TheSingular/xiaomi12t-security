#!/usr/bin/env bash
# On-device test of the MMS PDU parser fixes without the hooking framework.
#
# Compiles the fix, its checks and the harness, pushes one dex file to the phone, runs it with
# app_process in a process of its own and removes the file again. Nothing is installed and no
# running process is touched. See src/.../Harness.java for what the two columns mean.
#
# Usage: harness/run.sh            (ANDROID_SERIAL selects the device if several are attached)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
sources="$here/../app/src/main/java/io/github/thesingular/secbackports"
sdk="${ANDROID_HOME:-$HOME/Android/Sdk}"
d8=$(find "$sdk/build-tools" -maxdepth 2 -name d8 | sort -V | tail -n 1)
[ -n "$d8" ] || { echo "d8 not found under $sdk/build-tools" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/classes" "$work/dex"
javac -nowarn --release 17 -d "$work/classes" \
    "$sources/PduParserFix.java" "$sources/PduParserChecks.java" \
    "$sources/PduLengthFix.java" "$sources/PduLengthChecks.java" \
    "$here/src/io/github/thesingular/secbackports/Harness.java"
# shellcheck disable=SC2046
"$d8" --min-api 33 --output "$work/dex" $(find "$work/classes" -name '*.class')

remote=/data/local/tmp/secbackports-harness
adb shell "mkdir -p $remote"
adb push "$work/dex/classes.dex" "$remote/classes.dex" >/dev/null
status=0
adb shell "CLASSPATH=$remote/classes.dex app_process /system/bin io.github.thesingular.secbackports.Harness" || status=$?
adb shell "rm -rf $remote"
exit "$status"
