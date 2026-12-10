#!/system/bin/sh
# Security Backports: libpng - records after boot whether the module's libraries
# are the ones served at /system/lib64/libpng.so and /system/lib/libpng.so.
MODDIR=${0%/*}
LOG="$MODDIR/libpng.log"
. "$MODDIR/hashes"

sha() { sha256sum "$1" 2> /dev/null | cut -d' ' -f1; }
note() {
    sed -i 's/^\(description=\)\[[^]]*\] /\1/' "$MODDIR/module.prop"
    [ -z "$1" ] || sed -i "s/^description=/description=[$1] /" "$MODDIR/module.prop"
}

[ -f "$MODDIR/skip_mount" ] && exit 0
until [ "$(getprop sys.boot_completed)" = 1 ]; do sleep 5; done

h64=$(sha /system/lib64/libpng.so)
h32=$(sha /system/lib/libpng.so)
if [ "$h64" = "$OURS64_SHA" ] && [ "$h32" = "$OURS32_SHA" ]; then
    state="active: libpng $LIBPNG_VERSION (AOSP $(printf '%.12s' "$SOURCE_COMMIT")) is served for 64-bit and 32-bit"
    note "active"
else
    state="NOT active: /system serves sha256 64-bit ${h64:-unreadable}, 32-bit ${h32:-unreadable}"
    note "NOT active"
fi
echo "$(date '+%Y-%m-%dT%H:%M:%S%z') $state" >> "$LOG"
