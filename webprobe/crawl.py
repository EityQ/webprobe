"""Same-origin crawl for attack-surface inventory.

Breadth-first from a start URL, GET only, hard caps on depth and
page count, a pause between requests. It never leaves the origin,
never submits a form and never follows non-HTTP links. The output
is an inventory: pages seen, links found, and every form with its
parameters - the inputs a manual assessment would start from.
"""

import urllib.parse
from html.parser import HTMLParser

from . import _http

MAX_DEPTH = 3
MAX_PAGES = 50
_SKIPPED_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css",
                     ".js", ".ico", ".pdf", ".zip", ".woff", ".woff2")


class _PageParser(HTMLParser):
    """Collect links and forms (with their fields) from one page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "a" and attributes.get("href"):
            self.links.append(attributes["href"])
        elif tag == "form":
            self._form = {
                "action": attributes.get("action", ""),
                "method": (attributes.get("method") or "get").upper(),
                "parameters": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = attributes.get("name")
            if name:
                self._form["parameters"].append({
                    "name": name,
                    "type": attributes.get("type", tag).lower(),
                })

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _normalise(url):
    """Drop the fragment; fragments never change the server response."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(parts._replace(fragment=""))


def _crawlable(url, start_origin):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return False
    if _http.origin(url) != start_origin:
        return False
    return not parts.path.lower().endswith(_SKIPPED_SUFFIXES)


def crawl(start_url, max_depth=2, max_pages=20,
          timeout=_http.DEFAULT_TIMEOUT, delay=_http.REQUEST_DELAY):
    """Crawl same-origin pages from start_url within the caps."""
    _http.validate_url(start_url)
    max_depth = max(0, min(max_depth, MAX_DEPTH))
    max_pages = max(1, min(max_pages, MAX_PAGES))
    start_origin = _http.origin(start_url)

    queue = [(_normalise(start_url), 0)]
    seen = {_normalise(start_url)}
    pages = []
    all_links = set()
    forms = []
    errors = []

    while queue and len(pages) < max_pages:
        url, depth = queue.pop(0)
        if pages:
            _http.pause(delay)
        try:
            response = _http.fetch(url, timeout=timeout)
        except _http.FetchError as exc:
            errors.append({"url": url, "error": str(exc)})
            continue
        final_url = _normalise(response["url"])
        pages.append({"url": final_url, "status": response["status"],
                      "depth": depth})
        content_type = _http.header_value(
            response["headers"], "Content-Type", "") or ""
        if "html" not in content_type.lower():
            continue
        parser = _PageParser()
        parser.feed(response["body"])
        for href in parser.links:
            absolute = _normalise(urllib.parse.urljoin(final_url, href))
            if urllib.parse.urlsplit(absolute).scheme in ("http", "https"):
                all_links.add(absolute)
            if depth < max_depth and absolute not in seen \
                    and _crawlable(absolute, start_origin):
                seen.add(absolute)
                queue.append((absolute, depth + 1))
        for form in parser.forms:
            forms.append({
                "page": final_url,
                "action": _normalise(urllib.parse.urljoin(
                    final_url, form["action"] or final_url)),
                "method": form["method"],
                "parameters": form["parameters"],
            })

    parameters = sorted({field["name"] for form in forms
                         for field in form["parameters"]})
    query_parameters = sorted({
        name for link in all_links
        for name, _value in _http.query_params(link)})
    return {
        "start_url": start_url,
        "max_depth": max_depth,
        "max_pages": max_pages,
        "pages": pages,
        "links": sorted(all_links),
        "forms": forms,
        "form_parameters": parameters,
        "query_parameters": query_parameters,
        "errors": errors,
    }
