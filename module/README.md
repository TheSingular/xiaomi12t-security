# Security Backports

An LSPosed module (libxposed API 102) that carries the fixes ported by hand for
the phone described in the top-level README. Each fix leaves the stock code in
place and puts a guard in front of it; the records are in `../fixes/`.

| Fix | Issues | Scope |
|---|---|---|
| MMS PDU parser | CVE-2026-58865, CVE-2026-58814, CVE-2026-55265 | `com.android.phone` |

## Requirements

- A rooted phone with an Xposed framework that implements libxposed API 102.
  It was built for and tested on Vector 2.2 with Zygisk Next under KernelSU
  Next, on a Xiaomi 12T with OS2.0.219.0.VLQMIXM.
- For building: JDK 17 or newer and the Android SDK (platform 36).

## Build

```bash
echo "sdk.dir=$HOME/Android/Sdk" > local.properties
./gradlew :app:assembleRelease
```

The package is written to `app/build/outputs/apk/release/app-release.apk`. It
is signed with the debug key of the machine that builds it.

From version 1.1.0 on, the [releases](https://github.com/TheSingular/xiaomi12t-security/releases)
of this repository carry the package as it was built for and installed on the
phone above. A package signed on one machine does not install over one signed
on another: uninstall the first before installing the second.

## Install

1. Install the package: `adb install -r app-release.apk`.
2. Enable the module in the framework's manager for `com.android.phone` only.
3. Restart that process, or reboot. Restarting the phone process drops calls
   and mobile data for a moment.

## Check that it is active

Every time a hooked process starts, the module installs its hooks, runs its
checks against the hooked code, and removes the hooks again if a check fails.
It then adds one line to a record in that application's own storage:

```bash
adb shell cat /data/user_de/0/com.android.phone/files/secbackports-status.txt
```

(the file belongs to the application, so this needs a root shell). A healthy
line of version 1.1.0 ends in
`active (CVE-2026-58865, CVE-2026-58814, CVE-2026-55265): 33 checks passed`. The
two groups of guards are checked separately: a line that starts with
`partly active` or `NOT active` says which issues are not covered and why. The
same result is logged under the tag `SecBackports`, where it does not stay
long.

## Test without installing

`harness/run.sh` compiles the fix and its checks, pushes one dex file to the
phone, runs it with `app_process` in a process of its own, and removes the file
again. It shows what the stock code does with the test inputs and what the
guards make of them, without the hooking framework and without touching a
running process. It needs `adb` with a root shell and `d8` from the SDK's
build tools.

## Remove

Disable the module in the framework's manager and restart the phone process,
or uninstall the package `io.github.thesingular.secbackports`. The status
record stays in the application's storage until it is deleted by hand.
