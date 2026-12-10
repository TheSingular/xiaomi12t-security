#!/usr/bin/env bash
# Builds libpng.so for 64-bit and 32-bit ARM from AOSP's external/libpng at the
# commit that carries the fixes for CVE-2026-58936, with the sources and flags of
# its Android.bp, and packs the KernelSU module zip
# native/dist/secbackports_libpng_<version>.zip.
#
# Usage: NDK=/path/to/android-ndk native/libpng/build.sh
# Developed with NDK r30 on Linux; on another host set NDK_HOST.
# The source is fetched with git into native/libpng/build/src and checked by its
# commit id. To compare the exported symbols with the phone's own libraries, set
# STOCK_LIBPNG64 and STOCK_LIBPNG32 to copies of /system/lib64/libpng.so and
# /system/lib/libpng.so; every symbol they export must be exported again.
#
# Why this commit: the phone's libpng is 1.6.43 (Android 15). The public fix sits
# on the 1.6.44 line of the Android 16 release branch, which also carries the
# libpng fixes of the April and July 2026 bulletins, so building from it drops
# none of the fixes the phone may already have.
set -euo pipefail

COMMIT=cf863a8a2ea0cd35c430dcbdad2db0d0f32ca894
REPO=https://android.googlesource.com/platform/external/libpng

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
NDK=${NDK:-${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}}
TC=$NDK/toolchains/llvm/prebuilt/${NDK_HOST:-linux-x86_64}
die() { printf '%s\n' "$@" >&2; exit 1; }
[ -n "$NDK" ] && [ -x "$TC/bin/clang" ] || die "no Android NDK found: set NDK to the NDK folder"
NM=$TC/bin/llvm-nm
API=35
out=$here/build
src=$out/src

if [ ! -d "$src/.git" ]; then
    rm -rf "$src"
    git init -q "$src"
    git -C "$src" fetch -q --depth 1 "$REPO" "$COMMIT"
    git -C "$src" -c advice.detachedHead=false checkout -q FETCH_HEAD
fi
[ "$(git -C "$src" rev-parse HEAD)" = "$COMMIT" ] || die "refusing: $src is not at $COMMIT"
[ -z "$(git -C "$src" status --porcelain)" ] || die "refusing: $src has local changes"
version=$(sed -n 's/^#define PNG_LIBPNG_VER_STRING "\(.*\)"$/\1/p' "$src/png.h")
[ -n "$version" ] || die "cannot read the libpng version from png.h"

# Android.bp, libpng-defaults: srcs *.c without example.c and pngtest.c, plus arm/*
# (arm64 without arm/filter_neon.S); cflags -std=gnu89 -Wall -Werror
# -Wno-unused-parameter, -O3 on arm and arm64; shared_libs libz.
CFLAGS=(-std=gnu89 -O3 -Wall -Werror -Wno-unused-parameter -fPIC -DNDEBUG
        -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffunction-sections -fdata-sections
        -funwind-tables -I"$src")
# libm is linked implicitly by the platform build (the stock library needs libz, libm,
# libc, libdl and, as the platform's default C++ runtime, libc++, which C code never uses).
LDFLAGS=(-shared -Wl,-soname,libpng.so -lz -lm -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack
         -Wl,--build-id=sha1 -Wl,--no-undefined)
mapfile -t common < <(find "$src" -maxdepth 1 -name '*.c' ! -name example.c ! -name pngtest.c | sort)
mapfile -t arm_c < <(find "$src/arm" -maxdepth 1 -name '*.c' | sort)

build() {  # lib folder, clang target, extra sources...
    local dir=$1 target=$2
    shift 2
    mkdir -p "$out/$dir"
    "$TC/bin/clang" "--target=$target$API" "${CFLAGS[@]}" -o "$out/$dir/libpng.so" \
        "${common[@]}" "${arm_c[@]}" "$@" "${LDFLAGS[@]}"
}
build lib64 aarch64-linux-android
# The platform builds 32-bit code as Thumb-2 (as does the stock libpng); clang's
# default for this target is ARM mode. NEON is on by default for armv7a Android.
build lib armv7a-linux-androideabi -mthumb "$src/arm/filter_neon.S"

exports() { "$NM" -D --defined-only "$1" | awk '{ print $3 }' | sort -u; }
for pair in "lib64:${STOCK_LIBPNG64:-}" "lib:${STOCK_LIBPNG32:-}"; do
    dir=${pair%%:*} stock=${pair#*:}
    [ -n "$stock" ] || { echo "note: exports of $dir/libpng.so not compared (STOCK_LIBPNG* not set)"; continue; }
    missing=$(comm -23 <(exports "$stock") <(exports "$out/$dir/libpng.so"))
    [ -z "$missing" ] || die "refusing: $dir/libpng.so does not export:" "$missing"
    echo "exports of $dir/libpng.so: all $(exports "$stock" | wc -l) symbols of the stock library are there"
done

sha64=$(sha256sum "$out/lib64/libpng.so" | cut -d' ' -f1)
sha32=$(sha256sum "$out/lib/libpng.so" | cut -d' ' -f1)
modversion=$(sed -n 's/^version=//p' "$here/module/module.prop")
[ -n "$modversion" ] || die "no version= line in module/module.prop"
stage=$out/module
rm -rf "$stage"
cp -r "$here/module" "$stage"
mkdir -p "$stage/system/lib64" "$stage/system/lib"
cp "$out/lib64/libpng.so" "$stage/system/lib64/"
cp "$out/lib/libpng.so" "$stage/system/lib/"
cp "$src/LICENSE" "$stage/LICENSE-libpng"
cat > "$stage/hashes" << EOF
# Written by native/libpng/build.sh.
LIBPNG_VERSION=$version
SOURCE_COMMIT=$COMMIT
OURS64_SHA=$sha64
OURS32_SHA=$sha32
EOF

zip=$root/native/dist/secbackports_libpng_$modversion.zip
mkdir -p "$root/native/dist"
rm -f "$zip"
# Stored without compression, in a fixed order and with a fixed date. The only
# binaries allowed in it are the two libraries built above.
python3 -I -B - "$stage" "$zip" "$sha64" "$sha32" << 'EOF'
import hashlib
import os
import sys
import zipfile

src, out, sha64, sha32 = sys.argv[1:5]
allowed = {"system/lib64/libpng.so": sha64, "system/lib/libpng.so": sha32}
names = []
for folder, _, files in os.walk(src):
    for name in files:
        names.append(os.path.relpath(os.path.join(folder, name), src))
with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
    for name in sorted(names):
        data = open(os.path.join(src, name), "rb").read()
        binary = data[:4] == b"\x7fELF" or b"\0" in data
        if binary and allowed.get(name) != hashlib.sha256(data).hexdigest():
            raise SystemExit(f"refusing: {name} is a binary file other than the two libraries")
        info = zipfile.ZipInfo(name.replace(os.sep, "/"), date_time=(2026, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
        z.writestr(info, data)
        print(f"  {len(data):7d}  {info.filename}")
EOF
echo "libpng $version from $COMMIT"
echo "lib64  $out/lib64/libpng.so sha256 $sha64"
echo "lib    $out/lib/libpng.so sha256 $sha32"
echo "module $zip ($(wc -c < "$zip") bytes)"
echo "       sha256 $(sha256sum "$zip" | cut -d' ' -f1)"
