#!/usr/bin/env bash
# Download the bulletins, parse them and rebuild the triage tables.
#
# Usage: [MTK_LOOKUP="2026-06 2026-07 2026-08"] tools/refresh.sh 2026-09 2026-10 2026-11 2026-12
#
# Pages are saved under cache/pages/<name>/page.html and treated as untrusted
# input: the Python tools run with -I and only read them.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cache="$root/cache"
tools="$root/tools"
agent="Mozilla/5.0 (X11; Linux x86_64) generic-client"
month_names=(x January February March April May June July August September October November December)

fetch() { # name url
  mkdir -p "$cache/pages/$1"
  curl -sS -L --fail --max-time 60 -A "$agent" -o "$cache/pages/$1/page.html" "$2"
}

[ "$#" -gt 0 ] || { echo "usage: $0 YYYY-MM [YYYY-MM ...]" >&2; exit 2; }

mtk_texts=()
for ym in "$@"; do
  year="${ym%-*}"
  month="${ym#*-}"
  fetch "asb-$ym" "https://source.android.com/docs/security/bulletin/$year/$ym-01"
  python3 -I "$tools/asb_parse.py" "$cache/pages/asb-$ym/page.html" --json > "$cache/asb-$ym.json"
  name="${month_names[$((10#$month))]}"
  fetch "mtk-$ym" "https://corp.mediatek.com/product-security-bulletin/$name-$year"
  python3 -I "$tools/html_text.py" "$cache/pages/mtk-$ym/page.html" > "$cache/mtk-$ym.txt"
  mtk_texts+=("$cache/mtk-$ym.txt")
done

chipset="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["chipset"])' "$root/device.json")"
python3 -I "$tools/mtk_parse.py" "$chipset" "${mtk_texts[@]}" > "$cache/mtk.json"

# An Android bulletin can cite MediaTek entries from earlier months. List those
# months in MTK_LOOKUP (for example "2026-06 2026-07 2026-08") to resolve them.
if [ -n "${MTK_LOOKUP:-}" ]; then
  lookup_texts=()
  for ym in $MTK_LOOKUP; do
    year="${ym%-*}"
    month="${ym#*-}"
    name="${month_names[$((10#$month))]}"
    fetch "mtk-$ym" "https://corp.mediatek.com/product-security-bulletin/$name-$year"
    python3 -I "$tools/html_text.py" "$cache/pages/mtk-$ym/page.html" > "$cache/mtk-$ym.txt"
    lookup_texts+=("$cache/mtk-$ym.txt")
  done
  python3 -I "$tools/mtk_parse.py" "$chipset" "${lookup_texts[@]}" > "$cache/mtk-lookup.json"
fi

python3 -I "$tools/gitiles_fetch.py" "$cache/gitiles" "$cache"/asb-*.json
python3 -I "$tools/build_triage.py" "$root/device.json" "$cache" "$root/triage"
