#!/usr/bin/env bash
# Builds native/harness/build/image-check.dex from ImageCheck.java.
# Needs a JDK and the Android SDK (platforms/android-36 and build-tools with d8);
# set ANDROID_HOME if the SDK is not in ~/Android/Sdk.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
jar=$(ls -d "$sdk"/platforms/android-3[6-9]*/android.jar 2> /dev/null | sort -V | head -n 1)
d8=$(ls -d "$sdk"/build-tools/*/d8 2> /dev/null | sort -V | tail -n 1)
[ -n "$jar" ] && [ -n "$d8" ] || { echo "Android SDK platform or d8 not found under $sdk" >&2; exit 1; }
out=$here/build
rm -rf "$out"
mkdir -p "$out/classes"
javac --release 11 -Xlint:all -Werror -cp "$jar" -d "$out/classes" "$here/ImageCheck.java"
"$d8" --min-api 31 --lib "$jar" --output "$out" "$out"/classes/*.class
mv "$out/classes.dex" "$out/image-check.dex"
echo "built $out/image-check.dex"
