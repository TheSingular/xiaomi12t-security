# MMS PDU parser: CVE-2026-58865, CVE-2026-58814 and CVE-2026-55265

Status on 2026-12-09: version 1.1.0 of the module is installed, enabled for the
phone process and confirmed there. It is loaded when that process starts, and
at its start at 15:25 it recorded 33 passed checks for all three issues. They
are closed for the phone process, and only for it (see Limits).

## The issues

All three are in `com.google.android.mms.pdu.PduParser`, the framework's parser
for MMS and WAP push messages. On this phone the class is in
`/system/framework/framework.jar` (classes5.dex) and is built by Xiaomi, so
Google Play does not update it.

| CVE | Bulletin | Rated | Upstream fix | What is wrong |
|---|---|---|---|---|
| CVE-2026-58865 | 2026-10 | Critical, denial of service | [60f9d9a0bcac](https://android.googlesource.com/platform/frameworks/base/+/60f9d9a0bcac12ff87eec843d42693a18164f5e0) | A content type given as a number is used as an index into a table of 83 entries without a range check. Two more places dereference a missing parameter map or a missing charset string. |
| CVE-2026-58814 | 2026-11 | Critical, denial of service | [7fb1f1303eaf](https://android.googlesource.com/platform/frameworks/base/+/7fb1f1303eaf1766e49b27add02f1c3c7c719f82) | A value length that overflows to a negative number passes the length check and becomes the length of a parameter block, which ends in an allocation of about 2 GiB. |
| CVE-2026-55265 | 2026-10 | Critical, denial of service | [825ab7ca7739](https://android.googlesource.com/platform/frameworks/base/+/825ab7ca77396c35d090994205ccdf06d110fc78) | A part declares the length of its header block, and a content disposition header declares the length of its value. Both are used as the size of a buffer without being compared with what is left of the message, in `skipWapValue` and in `parsePartHeaders`. A message of 22 octets asks for about 2 GiB. |

The first two were checked on build OS2.0.217.0.VLQMIXM by decompiling the class
and comparing it with both upstream changes: all four changed places still have
the old code. OS2.0.219.0.VLQMIXM behaves the same in the tests below, as
expected for a build at patch level 2026-09-01.
MediaTek's subclass `MtkPduParser` (in `mediatek-telephony-common.jar`) inherits
the affected methods and does not copy them.

### How CVE-2026-55265 was identified

The bulletin gives no source link for this entry, only the reference
A-517377150. The link was found the other way round: that bug number is in the
commit message of the change in the table, "Fix potential OOM in PduParser by
using stream skip", which sits in the upstream history of the parser between
the fixes for the other two issues (committed 2026-08-21). It adds a length
check, `isInvalidLength`, in `parseParts`, `skipWapValue` and `parsePartHeaders`,
and replaces the buffer in `skipWapValue` by a call to `skip()`.

Checked on build OS2.0.219.0.VLQMIXM by decompiling the class: `skipWapValue`
and the content disposition branch of `parsePartHeaders` allocate the length the
message declares, and `parseParts` does not check the header length of a part.

In that upstream branch the regression test for this issue,
`testParse_malformedHugeHeaderLength_doesNotOOM`, arrived before its fix: the
change for CVE-2026-58865 (2026-08-05) creates the test file with this test in
it, and the length check follows sixteen days later. This is why an earlier
version of this record listed the message as an upstream test of an older,
unidentified fix.

## The fix

`module/` is an LSPosed module (libxposed API 102), `Security Backports`,
package `io.github.thesingular.secbackports`. It leaves the stock methods in
place and puts guards in front of them.

For CVE-2026-58865 and CVE-2026-58814 (class `PduParserFix`):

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

For CVE-2026-55265 (class `PduLengthFix`, since version 1.1.0) three guards
work together:

- `skipWapValue`: a length that is negative or larger than the rest of the data
  is answered with -1, as the fixed upstream code does, without reading
  anything.
- `parseValueLength`, only while part headers are being parsed: a value length
  larger than the rest of the data is replaced by 0, so that the stock code
  allocates nothing, and the header block is marked as invalid. Inside the
  part headers the content disposition is the only caller of this method.
- `parsePartHeaders`: answers "invalid" for a header block marked that way,
  which is what the fixed upstream code returns for it.

The stock loop over the part headers is handed to the interpreter before it is
hooked. Compiled code may have the calls to the two small methods inlined,
where a hook does not reach them.

Differences from upstream, on malformed input only:

- The fixed `parseParts` rejects a part whose declared header length exceeds
  the rest of the message before it reads the part. A method cannot be changed
  in the middle from outside, so here such a part is rejected a little later,
  when the parser tries to skip beyond the data. No message is returned either
  way.
- After an oversized content disposition the fixed code returns at once. Here
  the stock loop first reads on to the end of the header block.
- For a valid length the stock `skipWapValue` still runs and allocates a
  buffer, at most as large as the rest of the message; the fixed code calls
  `skip()` instead.

When the module loads in a process it installs the hooks, runs its checks
against the hooked parser, and removes hooks again if a check fails. Since
version 1.1.0 the two classes are installed and checked as separate groups: a
failed check removes the hooks of its own group only, and the status line says
which issues are covered. The second group hooks a method that the guards of
the first one call, so once both are in place the checks of the first group are
run again; if they no longer hold, the second group is removed. The log tag is
`SecBackports`. The default scope is
`com.android.phone`, the process that handles WAP push and runs the MMS
service.

Since version 1.0.1 every start also adds one line to a status record in the
hooked application's own device-protected storage, because the log lines of a
busy process are pruned within minutes and the framework's log is replaced at
every boot. For the phone process the record is

    /data/user_de/0/com.android.phone/files/secbackports-status.txt

A line looks like this (it keeps the last 50):

    2026-12-09T12:47:41+03:00 module=1.0.1 build=OS2.0.219.0.VLQMIXM process=com.android.traceur pid=28579 mms-pdu-parser: active (CVE-2026-58865, CVE-2026-58814): 16 checks passed

Version 1.1.0 names all three issues there and counts 33 checks:

    2026-12-09T15:12:13+03:00 module=1.1.0 build=OS2.0.219.0.VLQMIXM process=com.android.traceur pid=20454 mms-pdu-parser: active (CVE-2026-58865, CVE-2026-58814, CVE-2026-55265): 33 checks passed

If only one group passes, the line starts with `partly active` and names both. If the
checks fail or the hooks cannot be installed, the line says `NOT active` and
why. The file belongs to the application, so reading it needs root:
`adb shell cat <path>`.

## Tests

`module/harness/run.sh` runs the same checks with `app_process` in a process of
its own, against the phone's real parser classes and without the hooking
framework. Result on 2026-12-09 on build OS2.0.219.0.VLQMIXM; the first two
tables were the same on OS2.0.217.0.VLQMIXM.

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

CVE-2026-55265, the method that can be called directly:

| Check | Stock parser | With the guard |
|---|---|---|
| skip inside the data | ok | ok |
| skip to the end of the data | ok | ok |
| skip length beyond the data | answers -1, but only after reading to the end of the data | ok |
| negative skip length | NegativeArraySizeException | ok |
| huge skip length | OutOfMemoryError | ok |

CVE-2026-55265, through the stock loop over the part headers and through
`PduParser.parse()`, stock parser only. The guards for these act from inside
the stock code and need the hook:

| Input | Stock parser |
|---|---|
| part headers: content location | ok |
| part headers: disposition with a file name | ok |
| part headers: unknown header, rest skipped | ok |
| part headers: header length beyond the data (own variant) | "invalid", but only after reading to the end of the data |
| part headers: huge header length | OutOfMemoryError |
| part headers: disposition length beyond the data (own variant) | accepted as valid |
| part headers: huge disposition length (own variant) | OutOfMemoryError |
| message with one part, its headers and data | ok |
| message: part header length beyond the data (own variant) | no message returned |
| message: huge part header length (upstream test) | OutOfMemoryError |
| message: disposition length beyond the data (own variant) | a message is returned |
| message: huge disposition length (own variant) | OutOfMemoryError |

Each input with a huge length has a twin with a length that is only a few
octets too large. It takes the same path without a large allocation and shows
whether the guard is in effect there. When the module checks itself inside a
process, it runs a huge input only after its twin has passed.

The test inputs are the ones of the regression tests that ship with the
upstream fixes, plus the variants marked above. They are malformed messages of
a few octets; nothing here goes beyond making an unfixed parser throw or
allocate.

Under the hook, on 2026-12-09 in the test application `com.android.traceur`
(started twice, without a window): version 1.1.0 logged `active
(CVE-2026-58865, CVE-2026-58814, CVE-2026-55265): 33 checks passed` both times,
without having to deoptimize the loop over the parts. The 33 are the 16 checks
of the first two issues and 17 for CVE-2026-55265: every row of the last two
tables, so all three guards are reached from the parser's own code and the
upstream test message comes back as "no message". The log also shows the
checks of the first two issues being run a second time after all hooks were in
place. The status lines and the module's log are in
`device/2026-12-09-secbackports-1.1.0-test.log`.

In the phone process itself, after a reboot on 2026-12-09: the framework loaded
version 1.1.0 into `com.android.phone` at 15:25:20, and the module recorded
`active (CVE-2026-58865, CVE-2026-58814, CVE-2026-55265): 33 checks passed` a
second later. The phone was in service and the crash buffer had no entry for
the process. The record line and the framework's log lines are in
`device/2026-12-09-secbackports-1.1.0-phone-process.log`.

## Not verified yet

- A real malformed message has not been sent to the phone. The evidence is the
  module's checks, which run the test inputs through the hooked parser in the
  phone process itself.

## Limits

- A hook protects the processes it is scoped to. Google Messages carries its own
  copy of the parser and is updated through the Play Store. The Bluetooth
  process was not analysed.
- CVE-2026-49932 (bulletin 2026-09) is a fourth issue in the same class: a
  missing data length check, unbounded nesting and an unchecked nested body in
  `parseParts`. It was present on build 217 and is fixed in build 219, where
  the log messages of its fix are in the framework. This module does not
  handle it, and its guards for CVE-2026-55265 leave the length of the part
  data to that fix.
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
9. 15:11:51 Version 1.1.0 installed over 1.0.1 (SHA-256 `1b0881c7…3bb1`), which
   adds the guards for CVE-2026-55265. The framework kept the module enabled
   and its scope.
10. 15:12:13 and 15:12:39 Checked in the test application with two starts:
    both logged 33 passed checks for all three issues, with no crash entry.
    The test scope and its record were removed afterwards.
11. The phone process was again not restarted. It still ran the code of
    1.0.0 and was to load 1.1.0 at its next start.
12. 15:24:36 The owner rebooted the phone. At 15:25:20 the framework loaded the
    module into the phone process (uid 1001, pid 3968), and at 15:25:21 the
    module wrote its first line to the status record of that process: version
    1.1.0, `active (CVE-2026-58865, CVE-2026-58814, CVE-2026-55265): 33 checks
    passed`. The phone was in service, with no crash entry. The module's own
    log lines had left the log buffer seven minutes later; the record had not.

To roll back, disable the module in the LSPosed manager (or `cli modules
disable io.github.thesingular.secbackports` in the Vector module folder) and
restart the phone process; uninstalling the package removes it entirely.
