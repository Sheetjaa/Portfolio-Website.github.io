#!/usr/bin/env python3
"""Validate the static site's links and security invariants without dependencies."""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_CSP = {
    "default-src": "'none'", "script-src": "'none'", "style-src": "'self'",
    "img-src": "'self'", "connect-src": "'none'", "object-src": "'none'",
    "frame-src": "'none'", "base-uri": "'none'", "form-action": "'none'",
}
errors = []

class Page(HTMLParser):
    def __init__(self, file):
        super().__init__(convert_charrefs=True)
        self.file = file
        self.ids = set()
        self.links = []
        self.csp = None
        self.referrer = None

    def fail(self, message):
        errors.append(f"{self.file.name}: {message}")

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in {"script", "style", "iframe", "embed", "object", "form", "base"}:
            self.fail(f"Unexpected active element <{tag}>")
        if any(k.startswith("on") or k == "style" for k in attrs):
            self.fail(f"Inline handler or style on <{tag}>")
        if "id" in attrs:
            if attrs["id"] in self.ids:
                self.fail(f"Duplicate ID {attrs['id']}")
            self.ids.add(attrs["id"])
        if tag == "meta" and attrs.get("http-equiv", "").lower() == "content-security-policy":
            self.csp = attrs.get("content", "")
        if tag == "meta" and attrs.get("name") == "referrer":
            self.referrer = attrs.get("content")
        for key in ("href", "src"):
            if key in attrs:
                self.links.append((tag, attrs[key]))
        if attrs.get("target") == "_blank" and not {"noopener", "noreferrer"}.issubset(set(attrs.get("rel", "").split())):
            self.fail("New tab link must include noopener and noreferrer")
        if tag == "img" and "alt" not in attrs:
            self.fail("Missing image alt attribute")

pages = {}
for f in sorted(ROOT.glob("*.html")):
    p = Page(f)
    p.feed(f.read_text(encoding="utf-8"))
    p.close()
    pages[f.resolve()] = p
    directives = {d.strip().split(maxsplit=1)[0]: d.strip().split(maxsplit=1)[1] for d in (p.csp or "").split(";") if len(d.strip().split(maxsplit=1)) == 2}
    for key, value in REQUIRED_CSP.items():
        if directives.get(key) != value:
            p.fail(f"Missing strict CSP directive: {key} {value}")
    if p.referrer != "no-referrer":
        p.fail("Missing no-referrer policy")

for file, page in pages.items():
    for tag, url in page.links:
        parsed = urlsplit(url)
        if parsed.scheme or parsed.netloc:
            if tag != "a" or parsed.scheme not in {"https", "mailto"} or parsed.username or parsed.password:
                page.fail(f"Disallowed external resource or URL: {url}")
            continue
        target = (file.parent / unquote(parsed.path)).resolve() if parsed.path else file
        if not target.is_relative_to(ROOT) or not target.is_file():
            page.fail(f"Broken or out-of-root resource: {url}")
            continue
        if parsed.fragment and target in pages and unquote(parsed.fragment) not in pages[target].ids:
            page.fail(f"Broken anchor: {url}")

if errors:
    raise SystemExit("\n".join(errors))
print(f"Checked {len(pages)} HTML pages: local links, anchors, CSP, inline code, external resources and image alt text passed.")
