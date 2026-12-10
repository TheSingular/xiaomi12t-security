# Xiaomi 12T security patch tracking

This repository tracks what the monthly Android Security Bulletins and MediaTek
Product Security Bulletins mean for one phone that no longer receives vendor
updates, and records which fixes reach it and how.

It is the working record of one owner keeping one device patched. It is not a
ROM and not a general tool: every statement here is about a Xiaomi 12T on the
firmware build named below. The module in `module/` hooks a system process and
needs a rooted phone with an Xposed framework; do not install it unless you
know how to recover a phone that does not boot.

It holds the triage and the fixes ported so far. On 2026-12-09 the newest
official build was installed by hand, and the first ported fix was installed
and confirmed in the phone process.

| Folder | Content |
|---|---|
| `triage/` | The tables, and `decisions.json` with the decisions made by hand |
| `fixes/` | One record per ported fix: the finding, the change, the test results |
| `module/` | The LSPosed module that carries the ported fixes, and its test harness |
| `native/` | KernelSU modules for fixes in native code, with their tests |
| `tools/` | The scripts that download the bulletins and build the tables |
| `device/` | Logs of changes made to the phone |

## Baseline

Captured over adb on 2026-12-09, after the update described below
(`device.json`):

| | |
|---|---|
| Device | Xiaomi 12T (`plato`, global), MediaTek MT6895 |
| Build | OS2.0.219.0.VLQMIXM, Android 15, built 2026-09-22 |
| Platform and vendor patch level | 2026-09-01 |
| Google Play system update | 2026-10-01 |
| Kernel | 5.10.246, GKI release `android12-5.10-2025-12_r5` (2026-07-16) |
| Newest certified kernel for this line | `android12-5.10-2026-10_r2` (5.10.269, 2026-11-26) |
| Security update end date stated by Xiaomi | 2026-10-13 |

Until that day the phone ran OS2.0.217.0.VLQMIXM: patch level 2026-08-01,
kernel 5.10.236 (`android12-5.10-2025-05_r3`, 2025-07-14).

Xiaomi's Product Software Support Information gives 2026-10-13 as the security
update end date for the Xiaomi 12T (launch date 2022-10-13). When checked on
2026-12-09, the phone was not yet on Xiaomi's separate end-of-life product
list, which was last updated on 2026-12-04.

### How OS2.0.219.0 got onto the phone

OS2.0.219.0.VLQMIXM, published on 2026-09-30, is the newest build Xiaomi has
released for this phone as of 2026-12-09. Xiaomi's update server did not hand
it out. On 2026-12-09:

- A correct update check (device `plato_global`, version OS2.0.217.0.VLQMIXM,
  stable branch) was answered with 217 as the latest version.
- Selecting the full package in the updater was refused by the server with
  code 2099, "Can't flash this ROM."

The package itself is genuine. The full package (5,890,966,345 bytes, MD5
`84ed9d82bfdb96269ccc783de279a5f6`) states patch level 2026-09-01 in its signed
metadata, and the phone's own update engine verified its signature against the
certificates in the firmware (`update_engine_client --verify`).

It was therefore applied with `update_engine_client` from a root shell. The
update engine finished with `kSuccess`; the boot image of the new slot was
patched with KernelSU before the reboot, and its stock copy has the SHA-256
that the package's manifest lists for `boot`. The log is in
`device/2026-12-09-ota219-apply.log`. A full package writes all 33 partitions,
including the boot loader, TEE and modem images, and needs no particular
source build.

After the reboot: no crash in the crash log, mobile network registered, and
the GPU driver files are byte-identical to those of 217.

## Lanes

Every bulletin row gets a lane: the way a fix could reach this phone.

| Lane | Meaning |
|---|---|
| `ota` | Covered by the newest official update (OS2.0.219.0.VLQMIXM). |
| `play` | Delivered by a Google Play system update, for a module that Google updates on this phone. |
| `manual` | Code built by Xiaomi or MediaTek in the system image. A fix has to be ported by hand (hook, dex patch or rebuilt library). |
| `kernel` | Needs a newer certified GKI kernel for `android12-5.10`. |
| `vendor` | Closed vendor firmware (modem, TEE, GPU, codecs, `wpa_supplicant`). No source and no update channel. |
| `n/a` | Android 15 is not affected, or the code is not on this phone. |

The lane is assigned by rule in `tools/build_triage.py`. A row marked
`open (not analysed)` has a lane and nothing more: nobody has compared the fix
with the phone's code. Decisions made by hand for single CVEs, with their
evidence, are in `triage/decisions.json` and override the rule.

On this phone the Bluetooth, Wi-Fi, NFC, UWB and Profiling modules are
Xiaomi or MediaTek builds in `/system/apex`. Fixes that the bulletins deliver
for them through Google Play do not arrive here; those rows are in the
`manual` lane.

## State on 2026-12-10

Android Security Bulletins 2026-09 to 2026-12 (`triage/summary.md`):

| Bulletin | official update, installed | play, installed | play, pending | manual, fixed | manual, open | kernel, open | vendor, no path | not applicable | Rows |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 2026-09 | 51 | 11 | 0 | 0 | 0 | 3 | 14 | 93 | 172 |
| 2026-10 | 0 | 0 | 0 | 2 | 11 | 0 | 1 | 11 | 25 |
| 2026-11 | 0 | 0 | 3 | 2 | 84 | 19 | 23 | 84 | 215 |
| 2026-12 | 0 | 0 | 3 | 0 | 7 | 0 | 1 | 10 | 21 |
| **Total** | 51 | 11 | 6 | 4 | 102 | 22 | 39 | 198 | 433 |

- The 4 `manual, fixed` rows are the three parser issues below, closed by the
  hook module for the phone process, and CVE-2026-58936, closed by the libpng
  module in `native/`.
- The 51 `official update` rows are closed by OS2.0.219.0, which is installed.
  This rests on the patch level the build declares; one of the 51 was checked
  in the code (CVE-2026-49932, below).
- The kernel rows were written against the old kernel. Whether 5.10.246
  contains each fix has not been checked.
- MediaTek's own bulletins for the same months list MT6895 in 99 entries
  (11 critical, 27 high, 61 medium); see `triage/mediatek-mt6895.csv`.
- Seven rows were checked against the phone:
  - CVE-2026-58865 (2026-10, critical) and CVE-2026-58814 (2026-11, critical)
    are both present in the framework's MMS PDU parser.
  - CVE-2026-55265 (2026-10, critical) is present in the same parser. The
    bulletin names no source change for it; it was matched to one through its
    bug number.
  - Guards for these three are installed as a hook module, which passes its
    33 checks inside the phone process at every start of it; see
    [fixes/mms-pdu-parser.md](fixes/mms-pdu-parser.md).
  - CVE-2026-49932 (2026-09, critical) was present in the same parser on 217
    and is fixed in 219: the log messages its fix adds are in the installed
    framework.
  - CVE-2026-58854 (2026-10) does not apply: the phone has no tuner service.
  - CVE-2026-58936 (2026-11, critical) is present in the libpng of `/system`,
    but none of the phone's PNG readers makes the calls that trigger it. A
    libpng built from AOSP with the fix is installed as a KernelSU module and
    served in its place since 2026-12-10; see [fixes/libpng.md](fixes/libpng.md).
  - CVE-2026-58984 (2026-11, critical) does not apply: its fix is for Trusty
    TEE code, and this phone's TEEs are Microtrust ISEE and MediaTek's
    GenieZone, which runs MediaTek's own services without binder.

## Limits

- `play, installed` is derived from the Play system update date, not from a
  check of each fix.
- Kernel rows are not yet matched against the commits of a specific GKI
  release. Rows about protected KVM are marked as probably not applicable and
  need that confirmation.
- The December bulletin had no source links when it was fetched; its `manual`
  rows have no component yet.
- A ported fix is validated with the inputs of the regression tests that ship
  with the upstream fix, plus variants of them where a test does not reach its
  bug. These are malformed messages that make an unfixed parser throw. The
  repository holds nothing that delivers such a message to a device.
- A fix that is a hook protects only the processes the module is enabled for.

## Regenerate

```bash
MTK_LOOKUP="2026-06 2026-07 2026-08" tools/refresh.sh 2026-09 2026-10 2026-11 2026-12
```

Update `device.json` first when the phone's build, Play system update or
kernel changes. Downloaded pages go to `cache/` and are only read as data.

## Using it

- Tables: see Regenerate above. `triage/decisions.json` is edited by hand.
- Module: see [module/README.md](module/README.md) for building, installing,
  checking and removing it.
- Native fixes: see [native/README.md](native/README.md).

## Licence

The code and the text are under the MIT licence, see [LICENSE](LICENSE). The
fixes follow changes of the Android Open Source Project and use inputs of its
regression tests; those parts are attributed in [module/NOTICE](module/NOTICE)
and remain under the Apache License 2.0, see
[LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt). The tables are derived from
the public bulletins and commit histories listed below; see [NOTICE](NOTICE).

## Sources

- Android Security Bulletins: <https://source.android.com/docs/security/bulletin/asb-overview>
- MediaTek Product Security Bulletins: <https://corp.mediatek.com/product-security-bulletin>
- GKI `android12-5.10` release builds: <https://source.android.com/docs/core/architecture/kernel/gki-android12-5_10-release-builds>
- Build OS2.0.219.0.VLQMIXM: <https://xmfirmwareupdater.com/hyperos/plato/stable/OS2.0.219.0.VLQMIXM/>
- Xiaomi's security update pages, with the end-of-life product list and the
  link to the Product Software Support Information: <https://trust.mi.com/misrc/updates/phone>
