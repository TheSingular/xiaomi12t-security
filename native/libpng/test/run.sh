#!/usr/bin/env bash
# Compares the phone's own libpng with the libpng built by build.sh, on the phone,
# without installing anything: the same images are decoded by BitmapFactory
# (Skia in libhwui, which loads libpng.so) in a 64-bit and a 32-bit app_process,
# once as they are and once with LD_LIBRARY_PATH pointing at the new libraries.
# Every image must give the same pixels (SHA-256) or the same failure, and the
# process maps must show which libpng.so each run used.
#
# Usage: native/libpng/test/run.sh <folder with png/ from harness/make_images.sh>
# Also decodes the test images of the libpng source (build/src/contrib/testpngs).
# Copies go to /data/local/tmp/sbp-png on the phone and are removed afterwards.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
harness=$(cd "$here/../harness" && pwd)
[ $# -eq 1 ] || { echo "usage: $0 <folder with png/>" >&2; exit 2; }
images=$1/png
dex=$harness/build/image-check.dex
for f in "$here/build/lib64/libpng.so" "$here/build/lib/libpng.so" "$dex" "$images"; do
    [ -e "$f" ] || { echo "missing $f" >&2; exit 1; }
done
dir=/data/local/tmp/sbp-png
work=$(mktemp -d)
trap 'rm -rf "$work"; adb shell "rm -rf $dir" > /dev/null 2>&1 || true' EXIT

adb shell "rm -rf $dir && mkdir -p $dir/lib64 $dir/lib $dir/img"
adb push -q "$here/build/lib64/libpng.so" "$dir/lib64/"
adb push -q "$here/build/lib/libpng.so" "$dir/lib/"
adb push -q "$dex" "$dir/"
adb push -q "$images/." "$dir/img/"
adb push -q "$here/build/src/contrib/testpngs/." "$dir/img/"
count=$(adb shell "ls $dir/img/*.png | wc -l" | tr -d '\r')
echo "images: $count"

run() {  # bits, label, LD_LIBRARY_PATH value or empty
    adb shell "cd $dir && CLASSPATH=$dir/image-check.dex ${3:+LD_LIBRARY_PATH=$3} app_process$1 $dir ImageCheck --maps img/*.png" \
        | tr -d '\r' > "$work/$2"
}
fail=0
for bits in 64 32; do
    if [ "$bits" = 64 ]; then lib=lib64; else lib=lib; fi
    run "$bits" "stock$bits" ""
    run "$bits" "new$bits" "$dir/$lib"
    grep -q "^maps /system/$lib/libpng.so$" "$work/stock$bits" || { echo "FAIL $bits-bit stock run did not use /system/$lib/libpng.so"; fail=1; }
    grep -q "^maps $dir/$lib/libpng.so$" "$work/new$bits" || { echo "FAIL $bits-bit new run did not use $dir/$lib/libpng.so"; fail=1; }
    if diff <(grep -v '^maps ' "$work/stock$bits") <(grep -v '^maps ' "$work/new$bits") > "$work/diff$bits"; then
        echo "$bits-bit: $(grep -c -v '^maps ' "$work/new$bits") images, all identical to the stock libpng" \
             "($(grep -v '^maps ' "$work/new$bits" | grep -c -E ' (null|error)') decoded to no image in both)"
    else
        echo "FAIL $bits-bit: decodes differ from the stock libpng:"
        cat "$work/diff$bits"
        fail=1
    fi
done
exit "$fail"
