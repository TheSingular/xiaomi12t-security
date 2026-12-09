#!/usr/bin/env python3
"""Build the triage tables for the Android and MediaTek security bulletins.

Usage:
    build_triage.py <device.json> <cache_dir> <out_dir>

<cache_dir> holds what the other tools produced:
    asb-YYYY-MM.json      parsed bulletins (asb_parse.py --json)
    gitiles/<sha>.json    commit metadata  (gitiles_fetch.py)
    mtk.json              MediaTek entries (mtk_parse.py)
    mtk-lookup.json       optional: older MediaTek bulletins, for chipset lookups only

Every row gets a lane (how a fix could reach this phone) and a status. The lane
is assigned by rule from the facts in device.json; rows in the "manual" lane are
NOT analysed one by one here. A decision made by hand for a single CVE goes into
<out_dir>/decisions.json and overrides the rule. See README.md for the definitions.
"""
import csv
import glob
import json
import os
import re
import sys

LINK_RE = re.compile(r"https://android\.googlesource\.com/(.+?)/\+/([0-9a-f]{7,40})")

# Bulletin "Google Play system updates" subcomponent -> module name on the phone.
PLAY_MODULES = {
    "ART": "com.google.android.art",
    "Media Framework components": "com.google.android.media",
    "Media Codecs": "com.google.android.media.swcodec",
    "MediaProvider": "com.google.android.mediaprovider",
    "Documents UI": "com.google.android.documentsui",
    "adbd": "com.google.android.adbd",
    "Cell Broadcast": "com.google.android.cellbroadcast",
    "Permission Controller": "com.google.android.permission",
    "Tethering": "com.google.android.tethering",
    "Conscrypt": "com.google.android.conscrypt",
    "Statsd": "com.google.android.os.statsd",
    "DNS Resolver": "com.google.android.resolv",
    "WiFi": "com.android.wifi",
    "UWB": "com.android.uwb",
    "Profiling": "com.android.profiling",
    "Telephonycore": "(not present)",
}

# AOSP projects whose code does not ship on a phone.
NOT_ON_PHONE = {
    "platform/packages/apps/TV": "Android TV app",
    "platform/packages/apps/Car/Settings": "Android Automotive settings",
    "platform/packages/apps/TvSettings": "Android TV settings",
}

# AOSP projects that need a look before a lane can be given.
NEEDS_CHECK = {
    "trusty/lib": "Trusty TEE code; this phone uses MediaTek's TEE",
    "platform/development": "development tools and samples; usually not on a device",
    "platform/packages/services/Iwlan": "AOSP IWLAN service; MediaTek ships its own",
    "platform/system/keymint": "KeyMint reference code; the phone's KeyMint is in vendor firmware",
    "platform/external/avb": "verified-boot library; lives in the bootloader and first-stage init",
    "platform/hardware/interfaces": "HAL interfaces and default implementations; mostly vendor side",
    "platform/system/libufdt": "device-tree overlay library; bootloader and recovery",
}

VENDOR_PROJECTS = {
    "platform/external/wpa_supplicant_8": "wpa_supplicant is a MediaTek build in /vendor/bin/hw",
}

# Where the code of an AOSP project lives on this phone (all built by Xiaomi or MediaTek).
ARTIFACTS = {
    "platform/frameworks/base": "framework",
    "platform/frameworks/av": "media services and libraries in /system",
    "platform/frameworks/native": "native services and libraries in /system",
    "platform/frameworks/opt/telephony": "telephony-common.jar",
    "platform/packages/apps/Settings": "Settings.apk (Xiaomi fork)",
    "platform/packages/modules/Nfc": "com.android.nfcservices APEX / NFC app (system image)",
    "platform/packages/modules/Bluetooth": "com.android.btservices APEX (MediaTek fork, system image)",
    "platform/packages/modules/Wifi": "com.android.wifi APEX (system image)",
    "platform/packages/modules/IntentResolver": "MiIntentResolver.apk (Xiaomi fork)",
    "platform/packages/modules/NeuralNetworks": "com.google.android.neuralnetworks APEX",
    "platform/packages/services/Telephony": "MtkTeleService.apk",
    "platform/packages/services/Telecomm": "MtkTelecom.apk",
    "platform/packages/services/BuiltInPrintService": "BuiltInPrintService.apk",
    "platform/packages/providers/DownloadProvider": "DownloadProvider.apk",
    "platform/packages/providers/TelephonyProvider": "MtkTelephonyProvider.apk",
    "platform/packages/providers/MediaProvider": "com.google.android.mediaprovider APEX",
    "platform/packages/apps/ManagedProvisioning": "ManagedProvisioning.apk",
    "platform/external/freetype": "libft2.so",
    "platform/external/libpng": "libpng.so",
    "platform/external/exfatprogs": "fsck.exfat / mkfs.exfat",
    "platform/external/aac": "AAC codec library",
    "platform/external/tremolo": "Vorbis codec library",
    "platform/external/libhevc": "HEVC software codec",
    "platform/bionic": "com.android.runtime APEX (system image)",
    "platform/art": "com.google.android.art APEX",
    "platform/system/libfmq": "libfmq (system and vendor copies)",
    "platform/packages/modules/adb": "com.google.android.adbd APEX",
}


def month_of(bulletin):  # "2026-09" -> comparable tuple
    y, m = bulletin.split("-")
    return int(y), int(m)


def load_commits(cache_dir):
    commits = {}
    for path in glob.glob(os.path.join(cache_dir, "gitiles", "*.json")):
        with open(path, encoding="utf-8") as fh:
            info = json.load(fh)
        commits[os.path.basename(path)[:-5]] = info
    return commits


def framework_part(files):
    """Name the on-device artifact a frameworks/base change lands in."""
    parts = set()
    for f in files or []:
        if f.startswith("services/"):
            parts.add("services.jar (system_server)")
        elif f.startswith("core/java/") or f.startswith("core/res/"):
            parts.add("framework.jar / framework-res")
        elif f.startswith("core/jni/") or f.startswith("libs/"):
            parts.add("native framework libraries")
        elif f.startswith("packages/"):
            parts.add(f.split("/")[1] + " (system app)")
        elif f.startswith("media/"):
            parts.add("media framework classes")
        elif f.startswith("telephony/"):
            parts.add("framework.jar (telephony classes)")
        elif f.startswith("tests/") or "/tests/" in f:
            continue
        else:
            parts.add(f.split("/")[0])
    return ", ".join(sorted(parts)) or "frameworks/base"


def play_lookup(rows):
    """CVE -> list of Play system update subcomponents, per bulletin."""
    table = {}
    for row in rows:
        if row["h3"] != "Google Play system updates":
            continue
        cells = dict(zip(row["header"], row["cells"]))
        subs = [s.strip() for s in cells.get("Subcomponent", "").split(",")]
        for cve in re.findall(r"CVE-\d{4}-\d+", cells.get("CVE", "")):
            table.setdefault(cve, []).extend(subs)
    return table


def triage_platform_row(bulletin, cells, links, commits, play, dev):
    """Rows of the -01 patch level (ART, Framework, System, Setup Wizard)."""
    versions = [v.strip() for v in cells.get("Updated AOSP versions", "").split(",") if v.strip()]
    note = []
    if versions and "15" not in versions:
        return "n/a", "not applicable", "", "Android 15 is not in the list of updated versions"

    projects = []
    files = {}  # project -> changed files
    for project, sha in links:
        projects.append(project)
        files.setdefault(project, []).extend((commits.get(sha) or {}).get("files") or [])
    project_set = sorted(set(projects))

    subs = play.get(cells["CVE"], [])
    google = dev["google_updated_modules"]
    component = ""
    play_ok = False
    if subs:
        modules = [PLAY_MODULES.get(s, s) for s in subs]
        component = "; ".join(f"{s} -> {m}" for s, m in zip(subs, modules))
        play_ok = all(m in google for m in modules)
        if not play_ok:
            note.append("the bulletin delivers this through a Play system update, but the module "
                        "on this phone is built by Xiaomi and is not updated by Google")

    ota = dev["official_latest"]
    covered_by_ota = month_of(bulletin) <= month_of(ota["patch_level"][:7])

    if play_ok:
        installed = month_of(bulletin) <= month_of(dev["play_system_update"][:7])
        status = ("installed (Play system update %s)" % dev["play_system_update"]) if installed \
            else "pending (needs a Play system update newer than %s)" % dev["play_system_update"]
        if covered_by_ota:
            note.append("also part of %s" % ota["build"])
        return "play", status, component, "; ".join(note)

    if covered_by_ota:
        status = "covered by official update %s; update %s" % (
            ota["build"], "installed" if ota["installed"] else "NOT installed")
        if not component:
            component = "; ".join(ARTIFACTS.get(p, p) for p in project_set)
        if not component and not versions:
            component = cells.get("Subcomponent", "")
        return "ota", status, component, "; ".join(note)

    if not project_set:
        if not versions:  # Setup Wizard style row
            return "manual", "open (not analysed)", cells.get("Subcomponent", ""), \
                "closed Google component; no public fix"
        note.append("no source link in the bulletin yet")
        return "manual", "open (not analysed)", component, "; ".join(note)

    if all(p in NOT_ON_PHONE for p in project_set):
        return "n/a", "not applicable", "; ".join(NOT_ON_PHONE[p] for p in project_set), \
            "code is not shipped on a phone"
    if all(p in VENDOR_PROJECTS for p in project_set):
        return "vendor", "no path", "; ".join(VENDOR_PROJECTS[p] for p in project_set), \
            "; ".join(note)

    labels = []
    for p in project_set:
        if p in NOT_ON_PHONE:
            continue
        if p == "platform/frameworks/base":
            labels.append(framework_part(files.get(p)))
        elif p in NEEDS_CHECK:
            labels.append(p.split("/", 1)[-1])
            note.append("check first: " + NEEDS_CHECK[p])
        elif p in VENDOR_PROJECTS:
            labels.append(VENDOR_PROJECTS[p])
        else:
            labels.append(ARTIFACTS.get(p, p))
    if not component:
        component = "; ".join(labels)
    else:
        component += " | " + "; ".join(labels)
    return "manual", "open (not analysed)", component, "; ".join(note)


def triage_vendor_row(section, cells, dev, mtk):
    sub = cells.get("Subcomponent", "")
    cve = cells["CVE"]
    if section in ("Kernel", "Kernel components"):
        low = sub.lower()
        if "pkvm" in low or "protected kernel-based virtual machine" in low:
            return "n/a", "not applicable (to confirm)", sub, \
                "protected KVM is not part of the android12-5.10 kernel; confirm against the fix"
        for opt, words in dev["kernel_config_off"].items():
            if any(w in low for w in words):
                return "n/a", "not applicable", sub, "CONFIG_%s is not set in the running kernel" % opt
        return "kernel", "open (needs a newer GKI kernel; fix not yet checked per branch)", sub, \
            "phone runs %s" % dev["kernel"]
    if section == "MediaTek components":
        entry = mtk.get(cve)
        if entry is None:
            return "vendor", "no path", sub, \
                "chipset list not checked (entry is in an older MediaTek bulletin)"
        if entry["affects"]:
            return "vendor", "no path", sub, "MediaTek lists %s as affected" % dev["chipset"]
        return "n/a", "not applicable", sub, "MediaTek does not list %s" % dev["chipset"]
    if section == "Arm components":
        if sub.lower() == "mali":
            return "vendor", "no path", sub, \
                "Mali kernel module and user-space driver are closed MediaTek builds (%s)" % dev["gpu"]
        return "vendor", "no path", sub, "CPU or firmware level; needs vendor firmware"
    return "n/a", "not applicable", sub, "other vendor's hardware"


def main():
    device_path, cache_dir, out_dir = sys.argv[1:4]
    with open(device_path, encoding="utf-8") as fh:
        dev = json.load(fh)
    commits = load_commits(cache_dir)
    mtk_all = {}
    mtk_rows = []
    mtk_path = os.path.join(cache_dir, "mtk.json")
    if os.path.exists(mtk_path):
        with open(mtk_path, encoding="utf-8") as fh:
            for src, entries in json.load(fh).items():
                month = re.search(r"(\d{4}-\d{2})", os.path.basename(src)).group(1)
                for e in entries:
                    mtk_all[e["cve"]] = e
                    if e["affects"]:
                        # MediaTek's description text is left out: it is theirs, and the
                        # CVE number leads to it.
                        mtk_rows.append([month, e["cve"], e["severity"], e["subcomponent"],
                                         e["cwe"]])
    # Older MediaTek bulletins: used only to look up the chipset list of an entry
    # that an Android bulletin cites later.
    lookup_path = os.path.join(cache_dir, "mtk-lookup.json")
    if os.path.exists(lookup_path):
        with open(lookup_path, encoding="utf-8") as fh:
            for _src, entries in json.load(fh).items():
                for e in entries:
                    mtk_all.setdefault(e["cve"], e)

    os.makedirs(out_dir, exist_ok=True)
    # Decisions made by hand for single CVEs, with the evidence in the note.
    decisions = {}
    decisions_path = os.path.join(out_dir, "decisions.json")
    if os.path.exists(decisions_path):
        with open(decisions_path, encoding="utf-8") as fh:
            decisions = json.load(fh)
    rows_out = []
    for path in sorted(glob.glob(os.path.join(cache_dir, "asb-*.json"))):
        bulletin = re.search(r"asb-(\d{4}-\d{2})", path).group(1)
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        play = play_lookup(data["rows"])
        for row in data["rows"]:
            level = row["h2"][:10]
            if not re.match(r"\d{4}-\d{2}-\d{2}", level):
                continue
            section = row["h3"]
            if section == "Google Play system updates":
                continue
            cells = dict(zip(row["header"], row["cells"]))
            if not cells.get("CVE", "").startswith("CVE-"):
                continue
            ref_idx = row["header"].index("References") if "References" in row["header"] else -1
            hrefs = row["hrefs"][ref_idx] if ref_idx >= 0 else []
            links = [m.groups() for m in (LINK_RE.search(h) for h in hrefs) if m]
            if level.endswith("-01") and section != "TV":
                lane, status, component, note = triage_platform_row(
                    bulletin, cells, links, commits, play, dev)
            elif section == "TV":
                lane, status, component, note = "n/a", "not applicable", "Android TV", ""
            else:
                lane, status, component, note = triage_vendor_row(section, cells, dev, mtk_all)
            decided = decisions.get(cells["CVE"])
            if decided:
                lane = decided.get("lane", lane)
                status = decided.get("status", status)
                component = decided.get("component", component)
                note = decided.get("note", note)
            subjects = []
            for _project, sha in links:
                subj = (commits.get(sha) or {}).get("subject")
                if subj and subj not in subjects:
                    subjects.append(subj)
            rows_out.append({
                "bulletin": bulletin,
                "patch_level": level,
                "section": section,
                "cve": cells["CVE"],
                "type": cells.get("Type", ""),
                "severity": cells.get("Severity", ""),
                "aosp_versions": cells.get("Updated AOSP versions", ""),
                "lane": lane,
                "status": status,
                "component": component,
                "fix_subject": " || ".join(subjects),
                "fix_links": " ".join(h for h in hrefs if h.startswith("http")),
                "note": note,
            })

    fields = ["bulletin", "patch_level", "section", "cve", "type", "severity", "aosp_versions",
              "lane", "status", "component", "fix_subject", "fix_links", "note"]
    with open(os.path.join(out_dir, "android-security-bulletins.csv"), "w", newline="",
              encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows_out)

    with open(os.path.join(out_dir, "mediatek-%s.csv" % dev["chipset"].lower()), "w", newline="",
              encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["mediatek_bulletin", "cve", "severity", "subcomponent", "cwe"])
        writer.writerows(sorted(mtk_rows))

    # Summary: one line per bulletin, one column per outcome.
    ota_column = "official update, installed" if dev["official_latest"]["installed"] \
        else "official update, not installed"

    def bucket(r):
        if r["lane"] == "play":
            return "play, installed" if r["status"].startswith("installed") else "play, pending"
        if r["lane"] == "ota":
            return ota_column
        if r["lane"] == "n/a":
            return "not applicable"
        if r["lane"] == "manual" and r["status"].startswith("fixed"):
            return "manual, fixed"
        return {"manual": "manual, open", "kernel": "kernel, open", "vendor": "vendor, no path"}[r["lane"]]

    columns = [ota_column, "play, installed", "play, pending", "manual, fixed",
               "manual, open", "kernel, open", "vendor, no path", "not applicable"]
    counts = {}
    open_sev = {}
    for r in rows_out:
        b = bucket(r)
        counts.setdefault(r["bulletin"], {}).setdefault(b, 0)
        counts[r["bulletin"]][b] += 1
        if b in ("manual, open", "kernel, open", "vendor, no path", "play, pending"):
            open_sev.setdefault(b, {}).setdefault(r["severity"], 0)
            open_sev[b][r["severity"]] += 1
    lines = ["Generated by tools/build_triage.py from device.json (captured %s)." % dev["captured"], "",
             "| Bulletin | " + " | ".join(columns) + " | Rows |",
             "|---|" + "---:|" * (len(columns) + 1)]
    totals = dict.fromkeys(columns, 0)
    for bulletin in sorted(counts):
        row = [counts[bulletin].get(c, 0) for c in columns]
        for c, n in zip(columns, row):
            totals[c] += n
        lines.append("| %s | %s | %d |" % (bulletin, " | ".join(str(n) for n in row), sum(row)))
    lines.append("| **Total** | %s | %d |" % (
        " | ".join(str(totals[c]) for c in columns), sum(totals.values())))
    lines += ["", "Rows that are not closed on this phone, by severity:", "",
              "| Outcome | Critical | High | Other |", "|---|---:|---:|---:|"]
    for b in ("play, pending", "manual, open", "kernel, open", "vendor, no path"):
        sev = open_sev.get(b, {})
        other = sum(n for s, n in sev.items() if s not in ("Critical", "High"))
        lines.append("| %s | %d | %d | %d |" % (b, sev.get("Critical", 0), sev.get("High", 0), other))
    mtk_sev = {}
    for row in mtk_rows:
        mtk_sev[row[2]] = mtk_sev.get(row[2], 0) + 1
    lines += ["", "MediaTek bulletin entries that list %s: %d (%s)." % (
        dev["chipset"], len(mtk_rows),
        ", ".join("%s %d" % (s, mtk_sev[s]) for s in ("Critical", "High", "Medium", "Low") if s in mtk_sev))]
    with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
