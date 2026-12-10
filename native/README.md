# Native fixes

Fixes for native code of the Xiaomi 12T on build OS2.0.219.0.VLQMIXM, each a
KernelSU module. An LSPosed hook cannot change native code, so these replace or
wrap the affected code in the processes that run it.

| Folder | CVE | Module | Record |
|---|---|---|---|
| `libpng/` | CVE-2026-58936 | `libpng.so` built from AOSP with the fix, in place of the stock one | [fixes/libpng.md](../fixes/libpng.md) |
| `harness/` | | `ImageCheck` (decodes images on the phone with its own decoders) and the test images | |

The module zip contains no file of the phone's firmware. It installs only over
the firmware files it was made for (checked by SHA-256 at installation and at
every boot) and is skipped otherwise. It was developed with NoMount as the
module mounter.

## Build

Needs the Android NDK (r30 was used), a JDK, the Android SDK (for the harness)
and, for the test images, ImageMagick 7, `heif-enc` and `avifenc`.

```bash
NDK=~/Android/Sdk/ndk/30.0.16248370 native/libpng/build.sh
native/harness/build.sh
native/harness/make_images.sh /tmp/sbp-images
```

The libpng build fetches AOSP's `external/libpng` at a fixed commit and checks
its id. To compare its exports with the phone's libraries, set `STOCK_LIBPNG64`
and `STOCK_LIBPNG32` to copies of `/system/lib64/libpng.so` and
`/system/lib/libpng.so`. The zip goes to `native/dist/`.

## Test before installing

The test copies files to `/data/local/tmp` on the phone, runs in processes of
its own and removes the copies; nothing is installed.

```bash
native/libpng/test/run.sh /tmp/sbp-images
```

It decodes the same PNG images with the stock and the new libpng in a 64-bit and
a 32-bit `app_process` and compares the pixels.

## Install, check, remove

Install the zip as a module in the KernelSU manager and reboot.
`/data/adb/modules/secbackports_libpng/libpng.log` says after each boot whether
the module's libraries are the ones served. NoMount reports the original file's
inode in `stat` and in `/proc/<pid>/maps`, so to see which libpng a process runs,
read the version string from its memory (1.6.44 is this module's, 1.6.43 the
stock one); see [fixes/libpng.md](../fixes/libpng.md).

To remove the module, remove it in the KernelSU manager and reboot. If the phone
does not get through a boot, KernelSU's safe mode (press volume down repeatedly
while booting) starts it without modules.

To decode images with the phone's own decoders, push
`native/harness/build/image-check.dex` and run, for example:

```bash
adb shell 'CLASSPATH=/data/local/tmp/image-check.dex app_process64 /data/local/tmp ImageCheck --maps /data/local/tmp/a.png /data/local/tmp/b.heic'
```

PNG images are decoded in that process (with `--maps` it prints which
`libpng.so` path it used); HEIF and AVIF images are decoded by the media server.
