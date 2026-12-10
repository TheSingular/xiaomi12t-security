# libpng: CVE-2026-58936

Status on 2026-12-10: the replacement libpng is installed and served for 64-bit
and 32-bit since the boot at 11:58; zygote, the system server and the system UI
run it. KernelSU module `secbackports_libpng` v1.0.0, package
`native/dist/secbackports_libpng_v1.0.0.zip` (SHA-256 `72d6bedd…4114`), built by
`native/libpng/build.sh`.

## The issue

Android Security Bulletin 2026-11, System, rated Critical (remote code
execution). Upstream fix: four changes to `external/libpng`, listed in the
bulletin row in `triage/android-security-bulletins.csv`. `png_set_tRNS()` and
`png_set_PLTE()` gave `png_struct` a pointer to the buffer owned by `png_info`.
If the caller freed or replaced the tRNS or PLTE data while rows were still
being read (`png_free_data()`, a second `png_set_tRNS()` or `png_set_PLTE()`,
`png_set_quantize()`), the row transforms used freed memory. The fix gives
`png_struct` its own copies, fills the tRNS buffers with 0xff first, and copies
the palette back after the in-place transforms.

Checked on build OS2.0.219.0.VLQMIXM:

- `/system/lib/libpng.so` and `/system/lib64/libpng.so` are libpng 1.6.43
  without the fix: `png_set_tRNS()` makes one allocation and stores it in both
  structs, `png_set_PLTE()` makes one.
- The copies in the VNDK APEXes (v31 and v33: 1.6.37, v34: 1.6.39), used by
  vendor processes, are unfixed as well. The copy in the MediaProvider APEX
  (1.6.58, updated through Google Play) has the fix.
- libpng rejects duplicate PLTE and tRNS chunks, so a file alone does not cause
  the second call. None of the programs that read PNG files through the shared
  library imports one of the functions that do: `libhwui.so` (Skia), the Skia PNG
  code in Xiaomi's `libsurfaceflinger.so` and `libhyos_system_bridge.dylib.so`,
  `libft2.so` (FreeType), `charger`, `libminui.so` and the vendor `libminiui.so`.
  No path from a crafted image to the bug was found, so the replacement is a
  precaution.

## The fix

`native/libpng/build.sh` builds `libpng.so` for 64-bit and 32-bit ARM from
AOSP's `external/libpng` at
[cf863a8a2ea0](https://android.googlesource.com/platform/external/libpng/+/cf863a8a2ea0cd35c430dcbdad2db0d0f32ca894),
the last of the four fix commits on the libpng 1.6.44 line of the Android 16
release branch. That line also carries the libpng fixes of the April and July
2026 bulletins, so building from it drops none of the fixes the phone's 1.6.43
may already have. The Android 15 fix commits are not public.

- Sources and flags are those of the `Android.bp` at that commit (`-O3`,
  `-std=gnu89`, the NEON code in `arm/`); the 32-bit library is Thumb-2, like
  the stock one. Built with NDK r30, API level 35.
- Every one of the 403 symbols the stock libraries export is exported again.
- In both new libraries `png_set_tRNS()` and `png_set_PLTE()` allocate twice, the
  shape of the fixed code.

The module serves the two libraries in place of `/system/lib64/libpng.so` and
`/system/lib/libpng.so`. It installs only over the stock files of build 219 (or
the files of an installed version), checks at every boot, before module files
are served, that `/system` still has those stock files and keeps its files
unserved otherwise, and records after the boot whether its libraries are the
ones served (`libpng.log`). The zip holds the libpng licence.

## Tests

Result on 2026-12-10 on build OS2.0.219.0.VLQMIXM.

`native/libpng/test/run.sh` copies the new libraries to a scratch folder on the
phone and decodes 121 PNG images with `BitmapFactory` (Skia in `libhwui.so`) in a
64-bit and a 32-bit `app_process`: once with the stock libpng and once with
`LD_LIBRARY_PATH` pointing at the new library. The process maps confirm which
library each run used. The images are the 104 test images of the libpng source
(`contrib/testpngs`: every colour type and bit depth, with and without tRNS) and
17 made by `native/harness/make_images.sh` (palette with tRNS, interlaced, 16-bit,
gray with alpha, gAMA and cHRM, 1x1 and 3000x2000).

| Process | Images | Same pixels as with the stock libpng |
|---|---|---|
| 64-bit | 121 | 121 |
| 32-bit | 121 | 121 |

The installer was run on the phone in a scratch folder, with stand-ins for the
KernelSU installer functions: it recognised both stock files.

## Installation, 2026-12-10, build OS2.0.219.0.VLQMIXM

1. 11:57 Installed with `ksud module install`; the installer found both stock
   files.
2. 11:57:37 Rebooted. At 11:58:06 the boot check found the stock libpng; NoMount
   loaded the module and redirects `/system/lib64/libpng.so` and
   `/system/lib/libpng.so` to it. At 11:58:43 the module recorded that both
   paths serve its libraries.
3. The libpng mapped in zygote (64-bit and 32-bit), the system server and the
   system UI, all started at the boot, says `libpng version 1.6.44` in their
   memory; the stock library says 1.6.43. NoMount reports the inode of the
   original file in `stat` and in `/proc/<pid>/maps`, so the device and inode
   numbers there do not tell which file a process mapped; its content does.
4. 12:01 The 17 PNG images of the earlier test, decoded through `BitmapFactory`
   in a 64-bit and a 32-bit process with the installed library, gave the same
   pixels as with the stock library before the installation (34 of 34).
5. 12:03 No new tombstone and no app or system crash entry since the boot.

The record of these steps is `device/2026-12-10-libpng-install.log`.
If the phone ever misbehaves because of this library: KernelSU's safe mode
(press volume down repeatedly while booting) and removing the module.

## Not verified yet

- How every app copes with libpng 1.6.44 over time. The checks cover the
  platform decoders and the first minutes after the boot.

## Limits

- Only the `/system` libraries are replaced. The VNDK copies used by vendor
  processes stay as they are; their only PNG reader on this phone is the vendor
  `libminiui.so`. `libandroidfw.so` and about 25 Xiaomi and MediaTek files
  (camera, video and factory-test libraries, `libpag.hyperos.so`) carry their own
  static libpng copies, which were not checked.
- `png_get_libpng_ver()` reports 1.6.44 instead of 1.6.43.
