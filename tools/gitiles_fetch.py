#!/usr/bin/env python3
"""Fetch commit metadata (subject, changed files) for the AOSP links of bulletin rows.

Usage: gitiles_fetch.py <out_dir> <bulletin.json> [...]
Only rows whose "Updated AOSP versions" include 15 are fetched. Results are cached
as <out_dir>/<sha>.json; a failed fetch is recorded as {"error": ...}.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

LINK_RE = re.compile(r"https://android\.googlesource\.com/(.+?)/\+/([0-9a-f]{7,40})")
UA = "Mozilla/5.0 (X11; Linux x86_64) generic-client"


def fetch(project, sha):
    url = f"https://android.googlesource.com/{project}/+/{sha}?format=JSON"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read().decode("utf-8", "replace")
            if body.startswith(")]}'"):
                body = body[4:]
            data = json.loads(body)
            return {
                "project": project,
                "sha": data.get("commit", sha),
                "subject": (data.get("message") or "").splitlines()[0] if data.get("message") else "",
                "message": data.get("message", ""),
                "committed": (data.get("committer") or {}).get("time", ""),
                "files": [d.get("new_path") if d.get("new_path") != "/dev/null" else d.get("old_path")
                          for d in data.get("tree_diff", [])],
            }
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503):
                time.sleep(5 * (attempt + 1))
                continue
            return {"project": project, "sha": sha, "error": f"HTTP {exc.code}"}
        except Exception as exc:  # noqa: BLE001 - record and move on
            time.sleep(2)
            last = str(exc)
    return {"project": project, "sha": sha, "error": locals().get("last", "retries exhausted")}


def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    wanted = {}
    for path in sys.argv[2:]:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        for row in data["rows"]:
            header = row["header"]
            if "Updated AOSP versions" not in header:
                continue
            cells = dict(zip(header, row["cells"]))
            versions = [v.strip() for v in cells.get("Updated AOSP versions", "").split(",")]
            if "15" not in versions:
                continue
            ref_idx = header.index("References")
            for href in row["hrefs"][ref_idx]:
                m = LINK_RE.search(href)
                if m:
                    wanted[m.group(2)] = m.group(1)
    done = failed = 0
    for sha, project in sorted(wanted.items()):
        target = os.path.join(out_dir, sha + ".json")
        if os.path.exists(target):
            continue
        info = fetch(project, sha)
        with open(target, "w", encoding="utf-8") as fh:
            json.dump(info, fh, ensure_ascii=False)
        if "error" in info:
            failed += 1
        done += 1
        time.sleep(0.25)
    print(f"links wanted: {len(wanted)}, fetched now: {done}, failed: {failed}")


if __name__ == "__main__":
    main()
