# MMS PDU parser: CVE-2026-58865 and CVE-2026-58814

Status on 2026-12-09: the module is installed, enabled for the phone process
and confirmed there: it is loaded when that process starts and logged 16
passed checks. Both issues are closed for the phone process, and only for it
(see Limits).

## The issues

Both are in `com.google.android.mms.pdu.PduParser`, the framework's parser for
MMS and WAP push messages. On this phone the class is in
`/system/framework/framework.jar` (classes5.dex) and is built by Xiaomi, so
Google Play does not update it.

| CVE | Bulletin | Rated | Upstream fix | What is wrong |
|---|---|---|---|---|
| CVE-2026-58865 | 2026-10 | Critical, denial of service | [60f9d9a0bcac](https://android.googlesource.com/platform/frameworks/base/+/60f9d9a0bcac12ff87eec843d42693a18164f5e0) | A content type given as a number is used as an index into a table of 83 entries without a range check. Two more places dereference a missing parameter map or a missing charset string. |
| CVE-2026-58814 | 2026-11 | Critical, denial of service | [7fb1f1303eaf](https://android.googlesource.com/platform/frameworks/base/+/7fb1f1303eaf1766e49b27add02f1c3c7c719f82) | A value length that overflows to a negative number passes the length check and becomes the length of a parameter block, which ends in an allocation of about 2 GiB. |

Checked on build OS2.0.217.0.VLQMIXM by decompiling the class and comparing it
with both upstream changes: all four changed places still have the old code.
OS2.0.219.0.VLQMIXM behaves the same in the tests below, as expected for a
build at patch level 2026-09-01.
MediaTek's subclass `MtkPduParser` (in `mediatek-telephony-common.jar`) inherits
the affected methods and does not copy them.

## The fix

`module/` is an LSPosed module (libxposed API 102), `Security Backports`,
package `io.github.thesingular.secbackports`. It leaves the stock methods in
place and puts a guard in front of two of them:

- `parseContentType`: the guard reads the first octets the way the stock code
  does. For a content type index outside the table, and for a negative value
  length, it returns the type "any" from the position where the fixed upstream
  code returns it. In every other case it rewinds the stream and runs the stock
  method.
- `parseContentTypeParams`: a missing map is replaced by a scratch map. If the
  stock method throws on an empty charset, the guard runs it again for the rest
  of the parameter block, which is what the fixed upstream loop does next.

Differences from upstream, on malformed input only: after 8 empty charset
parameters in one block the rest of the block is skipped instead of parsed; the
scratch map replaces upstream's per-call null checks with the same result.

When the module loads in a process it installs the hooks, runs its checks
against the hooked parser, and removes the hooks again if any check fails. The
log tag is `SecBackports`. The default scope is `com.android.phone`, the process
that handles WAP push and runs the MMS service.

Since version 1.0.1 every start also adds one line to a status record in the
hooked application's own device-protected storage, because the log lines of a
busy process are pruned within minutes and the framework's log is replaced at
every boot. For the phone process the record is

    /data/user_de/0/com.android.phone/files/secbackports-status.txt

A line looks like this (it keeps the last 50):

    2026-12-09T12:47:41+03:00 module=1.0.1 build=OS2.0.219.0.VLQMIXM process=com.android.traceur pid=28579 mms-pdu-parser: active (CVE-2026-58865, CVE-2026-58814): 16 checks passed

If the checks fail or the hooks cannot be installed, the line says `NOT active`
and why. The file belongs to the application, so reading it needs root:
`adb shell cat <path>`.

## Tests

`module/harness/run.sh` runs the same checks with `app_process` in a process of
its own, against the phone's real parser classes and without the hooking
framework. Result on 2026-12-09, the same on builds OS2.0.217.0.VLQMIXM and
OS2.0.219.0.VLQMIXM:

| Check | Stock parser | With the guards |
|---|---|---|
| well-known type | ok | ok |
| text type | ok | ok |
| type with charset parameter | ok | ok |
| type with name parameter | ok | ok |
| CVE-2026-58865 index outside the table | ArrayIndexOutOfBoundsException | ok |
| CVE-2026-58865 type at the end of the data | ArrayIndexOutOfBoundsException | ok |
| CVE-2026-58814 negative value length | OutOfMemoryError | ok |
| CVE-2026-58865 type parameter without a map | NullPointerException | ok |
| CVE-2026-58865 empty charset | NullPointerException | ok |
| CVE-2026-58865 empty charset, then a name | NullPointerException | ok |
| CVE-2026-58865 empty charset without a map | NullPointerException | ok |

Whole messages through `PduParser.parse()`, stock parser only (with the guards
this needs the hook, and the module checks it when it loads):

| Message | Stock parser |
|---|---|
| invalid content type index (upstream test) | ArrayIndexOutOfBoundsException |
| element descriptor after the content type (upstream test) | ok; the parser stops reading headers at the content type and never reaches it |
| element descriptor before the content type (own variant) | NullPointerException |
| empty charset (upstream test) | NullPointerException |
| negative value length (upstream test) | OutOfMemoryError |
| huge part header length (upstream test, see Limits) | OutOfMemoryError |

The test inputs are the ones of the regression tests that ship with the
upstream fixes, plus one variant. They are malformed messages of a few octets;
nothing here goes beyond making an unfixed parser throw.

## Not verified yet

- A real malformed message has not been sent to the phone. The evidence is the
  module's checks, which run the test inputs through the hooked parser in the
  phone process itself.

## Limits

- A hook protects the processes it is scoped to. Google Messages carries its own
  copy of the parser and is updated through the Play Store. The Bluetooth
  process was not analysed.
- CVE-2026-49932 (bulletin 2026-09) is a third issue in the same class: a
  missing data length check, unbounded nesting and an unchecked nested body in
  `parseParts`. It was present on build 217 and is fixed in build 219, where
  the log messages of its fix are in the framework. This module does not
  handle it.
- The message with a huge part header length still ends in OutOfMemoryError on
  build 219. Newer upstream code rejects it with a length check in
  `skipWapValue` and `parseParts` (`isInvalidLength`). That check is in neither
  of the two fixes ported here nor in the September fix, and the bulletin
  entry it belongs to has not been identified. An earlier version of this
  record took this message as evidence for CVE-2026-49932; that was wrong.
- CVE-2026-58882 (bulletin 2026-11), a crash loop on a WAP push message that
  cannot be decoded, is in `telephony-common.jar` and has not been analysed.

## Installation, 2026-12-09, build OS2.0.219.0.VLQMIXM

1. 12:16 Package v1.0.0 installed (SHA-256 `1dec819c…354a`), enabled in Vector
   2.2 for one test application only (`com.android.traceur`, started with a
   broadcast, no window).
2. 12:20:22 In that process the framework loaded the module and the module
   logged: `MMS PDU parser fixes active (CVE-2026-58865, CVE-2026-58814): 16
   checks passed`. The 16 are the 11 checks of the table above plus five whole
   messages through `PduParser.parse()`. The callers did not have to be
   deoptimized, so the guards are reached from the parser's own compiled code.
3. 12:21:55 Scope changed to `com.android.phone`, timed rollback armed
   (240 s), phone process restarted. The framework log shows the module loaded
   into the new process (uid 1001, 12:21:56). The process stayed up, the phone
   was back in service at 12:22:36, and there was no crash entry.
4. 12:25:54 The rollback fired, because the phone could not be reached
   remotely for four minutes after mobile data restarted: module disabled,
   phone process restarted without it. The module's own log line from step 3
   had been pruned from the log buffer by then.
5. 12:36 Module enabled again for `com.android.phone`. It loads at the next
   start of that process. A one-shot script in `/data/adb/service.d` saves the
   module's log lines after the next boot to
   `/data/local/tmp/secbackports/boot-check.log` and removes itself.
6. 12:38:51 At the next boot the framework loaded the module into the phone
   process (uid 1001) and the module logged: `MMS PDU parser fixes active
   (CVE-2026-58865, CVE-2026-58814): 16 checks passed`. The phone was in
   service a minute later, with no crash entry. The saved lines are in
   `device/2026-12-09-secbackports-boot-check.log`; the one-shot script
   removed itself.
7. 12:42:24 After one more reboot the framework loaded the module into the
   phone process again; the module's own lines had left the log buffer a
   minute later. This is what the status record is for.
8. 12:47 Version 1.0.1 installed over 1.0.0 (SHA-256 `b1618ca3…667a`); the
   framework kept the module enabled and its scope. Checked in the test
   application with two starts: both logged 16 passed checks and the record
   had two lines. The test scope and its record were removed afterwards. The
   phone process was not restarted, so it runs the hooks of 1.0.0 until its
   next start; its first record line appears then.

To roll back, disable the module in the LSPosed manager (or `cli modules
disable io.github.thesingular.secbackports` in the Vector module folder) and
restart the phone process; uninstalling the package removes it entirely.
