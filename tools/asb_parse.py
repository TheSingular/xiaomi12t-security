#!/usr/bin/env python3
"""Extract the vulnerability tables from an Android Security Bulletin page.

Usage: asb_parse.py <page.html> [--json]
Prints one record per table row: section heading, sub-heading, and the cells.
Link targets inside cells are kept as "text <href>".
"""
import json
import sys
from html.parser import HTMLParser


class Bulletin(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.h2 = ""
        self.h3 = ""
        self.in_heading = None
        self.heading_text = []
        self.in_table = False
        self.in_cell = False
        self.cell_parts = []
        self.row = []
        self.header = []
        self.rows = []  # dicts
        self.in_article = False
        self.skip = 0
        self.title = ""
        self.in_title = False
        self.paragraphs = []  # (h2, h3, text) for prose directly under headings
        self.in_p = False
        self.p_parts = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self.skip += 1
            return
        if tag == "title":
            self.in_title = True
        if tag in ("h2", "h3"):
            self.in_heading = tag
            self.heading_text = []
        elif tag == "table":
            self.in_table = True
            self.header = []
        elif tag == "tr" and self.in_table:
            self.row = []
        elif tag in ("td", "th") and self.in_table:
            self.in_cell = True
            self.cell_parts = []
        elif tag == "a" and self.in_cell:
            href = a.get("href", "")
            self.cell_parts.append(("href", href))
        elif tag == "br" and self.in_cell:
            self.cell_parts.append(("text", " "))
        elif tag == "p" and not self.in_table:
            self.in_p = True
            self.p_parts = []

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
            return
        if tag == "title":
            self.in_title = False
        if tag in ("h2", "h3") and self.in_heading == tag:
            text = " ".join("".join(self.heading_text).split())
            if tag == "h2":
                self.h2, self.h3 = text, ""
            else:
                self.h3 = text
            self.in_heading = None
        elif tag in ("td", "th") and self.in_cell:
            text_bits = []
            hrefs = []
            for kind, val in self.cell_parts:
                if kind == "text":
                    text_bits.append(val)
                else:
                    hrefs.append(val)
            text = " ".join("".join(text_bits).split())
            self.row.append({"text": text, "hrefs": hrefs, "th": tag == "th"})
            self.in_cell = False
        elif tag == "tr" and self.in_table:
            if self.row:
                if all(c["th"] for c in self.row):
                    self.header = [c["text"] for c in self.row]
                else:
                    self.rows.append({
                        "h2": self.h2,
                        "h3": self.h3,
                        "header": list(self.header),
                        "cells": [c["text"] for c in self.row],
                        "hrefs": [c["hrefs"] for c in self.row],
                    })
            self.row = []
        elif tag == "table":
            self.in_table = False
        elif tag == "p" and self.in_p:
            text = " ".join("".join(self.p_parts).split())
            if text:
                self.paragraphs.append((self.h2, self.h3, text))
            self.in_p = False

    def handle_data(self, data):
        if self.skip:
            return
        if self.in_title:
            self.title += data
        if self.in_heading:
            self.heading_text.append(data)
        elif self.in_cell:
            self.cell_parts.append(("text", data))
        elif self.in_p:
            self.p_parts.append(data)


def main():
    path = sys.argv[1]
    as_json = "--json" in sys.argv
    with open(path, encoding="utf-8", errors="replace") as fh:
        doc = fh.read()
    p = Bulletin()
    p.feed(doc)
    if as_json:
        json.dump({"title": p.title.strip(), "rows": p.rows,
                   "paragraphs": p.paragraphs}, sys.stdout, ensure_ascii=False)
        return
    print("TITLE:", " ".join(p.title.split()))
    last = None
    for r in p.rows:
        key = (r["h2"], r["h3"])
        if key != last:
            print(f"\n## {r['h2']} / {r['h3']}")
            print("   columns:", " | ".join(r["header"]))
            last = key
        print("   " + " | ".join(r["cells"]))


if __name__ == "__main__":
    main()
