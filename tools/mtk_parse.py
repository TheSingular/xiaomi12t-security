#!/usr/bin/env python3
"""List the CVEs of a MediaTek Product Security Bulletin that name a given chipset.

Usage: mtk_parse.py <chipset> <bulletin.txt> [...]   (text made by html_text.py)
Writes JSON to stdout: {month: [{cve, subcomponent, severity, cwe, description, affects}]}.
"""
import json
import re
import sys


def parse(path, chipset):
    with open(path, encoding="utf-8") as fh:
        lines = [ln.strip() for ln in fh]
    entries = []
    cur = None
    for ln in lines:
        m = re.match(r"^\|\s*([A-Za-z ]+?)\s*\|\s*(.*)$", ln)
        if not m:
            continue
        key, val = m.group(1).strip(), m.group(2).strip()
        if key == "CVE" and re.match(r"^CVE-\d{4}-\d+$", val):
            cur = {"cve": val}
            entries.append(cur)
        elif cur is not None:
            cur[key.lower()] = val
    out = []
    for e in entries:
        chips = [c.strip() for c in e.get("affected chipsets", "").split(",")]
        e["affects"] = chipset in chips
        out.append({
            "cve": e["cve"],
            "subcomponent": e.get("subcomponent", ""),
            "severity": e.get("severity", ""),
            "cwe": e.get("cwe", ""),
            "description": e.get("description", ""),
            "software": e.get("affected software versions", ""),
            "affects": e["affects"],
        })
    return out


def main():
    chipset = sys.argv[1]
    result = {}
    for path in sys.argv[2:]:
        result[path] = parse(path, chipset)
    json.dump(result, sys.stdout, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
