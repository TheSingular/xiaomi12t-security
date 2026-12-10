# Security Backports: libpng - installer.
#
# The zip holds libpng.so for 64-bit and 32-bit ARM, built from AOSP's
# external/libpng at the commit named in the hashes file (see native/libpng/
# build.sh in the repository), and nothing from the phone's firmware.
#
# They are only installed over the libpng build they were tested against: the
# phone's /system/lib64/libpng.so and /system/lib/libpng.so must be the stock
# files of OS2.0.219.0.VLQMIXM, or the files an installed version of this module
# serves. Otherwise the installation is aborted and nothing is changed.
STOCK64_SHA=5b96c22e552f733edc8d9102f2be7db37ef051a9aea82a351e202008ae2f593c
STOCK32_SHA=8fbf796fbcbfd4f990f285e93942cbb84ee89e5c01044c335429622e64e11a8c
INSTALLED=/data/adb/modules/secbackports_libpng/hashes

sha() { sha256sum "$1" | cut -d' ' -f1; }

[ -f "$MODPATH/hashes" ] || abort "! The zip has no hashes file."
. "$MODPATH/hashes"
[ "$(sha "$MODPATH/system/lib64/libpng.so")" = "$OURS64_SHA" ] ||
    abort "! system/lib64/libpng.so in the zip is not the library this version was built with."
[ "$(sha "$MODPATH/system/lib/libpng.so")" = "$OURS32_SHA" ] ||
    abort "! system/lib/libpng.so in the zip is not the library this version was built with."

check_system() {  # path, stock sha, sha of this version's file
    cur=$(sha "$1")
    if [ "$cur" = "$2" ]; then
        ui_print "- $1 is the stock file of OS2.0.219.0.VLQMIXM."
    elif [ "$cur" = "$3" ] || { [ -f "$INSTALLED" ] && grep -q "_SHA=$cur\$" "$INSTALLED"; }; then
        ui_print "- $1 is served by an installed version of this module."
    else
        abort "! $1 is not the libpng build this module was made for (sha256 $cur). Nothing was installed."
    fi
}
check_system /system/lib64/libpng.so "$STOCK64_SHA" "$OURS64_SHA"
check_system /system/lib/libpng.so "$STOCK32_SHA" "$OURS32_SHA"

for lib in lib64 lib; do
    set_perm "$MODPATH/system/$lib" 0 0 0755 u:object_r:system_lib_file:s0
    set_perm "$MODPATH/system/$lib/libpng.so" 0 0 0644 u:object_r:system_lib_file:s0
done
for f in post-fs-data.sh service.sh; do
    set_perm "$MODPATH/$f" 0 0 0755
done

ui_print "- libpng $LIBPNG_VERSION from AOSP commit $(printf '%.12s' "$SOURCE_COMMIT") takes effect after a reboot."
ui_print "- Every app loads it. If the phone misbehaves after the reboot, use KernelSU safe mode"
ui_print "  (press volume down repeatedly while booting) and remove the module."
