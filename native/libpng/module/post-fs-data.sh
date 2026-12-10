#!/system/bin/sh
# Security Backports: libpng - boot-time check.
#
# The libraries in this module replace one build of the firmware's libpng and
# must never be served in place of another one. The installer checks that once;
# this script checks it at every boot, because a firmware update can replace the
# files underneath an installed module.
#
# It runs in the post-fs-data stage, before module files are mounted, so /system
# still shows the firmware's own files. If they are not the expected build, it
# creates skip_mount and the firmware's own libpng is used. The block is lifted
# as soon as they are the expected build again. A good verdict is remembered for
# the system image it was reached on (SHA-256 of /system/build.prop).
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=.
LOG="$MODDIR/libpng.log"
STOCK64_SHA=5b96c22e552f733edc8d9102f2be7db37ef051a9aea82a351e202008ae2f593c
STOCK32_SHA=8fbf796fbcbfd4f990f285e93942cbb84ee89e5c01044c335429622e64e11a8c
VERIFIED="$MODDIR/verified_system"
BLOCKED="$MODDIR/blocked"
. "$MODDIR/hashes"

sha() { sha256sum "$1" 2> /dev/null | cut -d' ' -f1; }
say() { echo "$(date '+%m-%d %H:%M:%S') boot check: $*" >> "$LOG"; }

note() {
    sed -i 's/^\(description=\)\[[^]]*\] /\1/' "$MODDIR/module.prop"
    [ -z "$1" ] || sed -i "s/^description=/description=[$1] /" "$MODDIR/module.prop"
}

block() {  # reason for the log, note for the manager
    touch "$MODDIR/skip_mount"
    [ "$(cat "$BLOCKED" 2> /dev/null)" = "$1" ] && return 0
    echo "$1" > "$BLOCKED"
    note "NOT MOUNTED: $2"
    say "$1. The module's libraries are not served."
}

allow() {
    [ -f "$BLOCKED" ] || return 0
    rm -f "$BLOCKED" "$MODDIR/skip_mount"
    note ""
    say "block lifted, the module's libraries are served again"
}

id=$(sha /system/build.prop)
if [ -n "$id" ] && [ "$id" = "$(cat "$VERIFIED" 2> /dev/null)" ]; then
    allow
    exit 0
fi

h64=$(sha /system/lib64/libpng.so)
h32=$(sha /system/lib/libpng.so)
if [ "$h64" = "$STOCK64_SHA" ] && [ "$h32" = "$STOCK32_SHA" ]; then
    [ -z "$id" ] || echo "$id" > "$VERIFIED"
    say "the firmware's own libpng is the expected build (system image $(printf '%.12s' "${id:-unknown}"))"
    allow
elif [ "$h64" = "$OURS64_SHA" ] || [ "$h32" = "$OURS32_SHA" ]; then
    block "the firmware's own libpng was hidden behind this module's, on a system image that has not been checked" \
        "checked again at the next boot"
else
    block "this firmware has another libpng build (sha256 64-bit ${h64:-unreadable}, 32-bit ${h32:-unreadable})" \
        "this firmware has another libpng"
fi
