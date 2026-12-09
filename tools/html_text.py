#!/usr/bin/env python3
"""Reduce an HTML page to readable text (headings, paragraphs, list items, table rows).

Usage: html_text.py <page.html>
"""
import sys
from html.parser import HTMLParser

BLOCK = {"p", "li", "tr", "h1", "h2", "h3", "h4", "h5", "div", "section", "article", "br", "table", "ul", "ol"}
SKIP = {"script", "style", "noscript", "svg", "nav", "footer", "header"}


class Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.skip = 0
        self.cur = []

    def flush(self):
        text = " ".join("".join(self.cur).split())
        if text:
            self.out.append(text)
        self.cur = []

    def handle_starttag(self, tag, attrs):
        if tag in SKIP:
            self.skip += 1
            return
        if tag in BLOCK:
            self.flush()
        if tag in ("h1", "h2", "h3", "h4"):
            self.cur.append("#" * int(tag[1]) + " ")
        if tag in ("td", "th"):
            self.cur.append(" | ")

    def handle_endtag(self, tag):
        if tag in SKIP:
            self.skip = max(0, self.skip - 1)
            return
        if tag in BLOCK:
            self.flush()

    def handle_data(self, data):
        if not self.skip:
            self.cur.append(data)


def main():
    with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
        doc = fh.read()
    p = Text()
    p.feed(doc)
    p.flush()
    seen_prev = None
    for line in p.out:
        if line != seen_prev:
            print(line)
        seen_prev = line


if __name__ == "__main__":
    main()
