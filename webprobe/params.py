"""Parameter discovery from a single page or JSON response.

One GET request. Parameter names are harvested from three sources
and reported grouped by source, deduplicated:

- form: name attributes of input/select/textarea fields inside
  HTML forms (the same fields the crawler inventories).
- script: inline <script> heuristics, documented below.
- json: object keys, recursively, when the response body is JSON.

Inline-script heuristics (deliberately simple regular expressions,
not a JavaScript parser, so expect both misses and the odd false
positive; treat the output as leads for manual testing):

- query strings in quoted URLs anywhere in the script, which covers
  fetch('/api/items?sort=asc&page=2') and $.ajax({url: '...?q=1'});
- FormData / URLSearchParams append() and set() first arguments;
- object keys inside data:, params: and body: JSON.stringify({...})
  payloads, e.g. $.ajax({data: {term: q, limit: 10}}).

Names must look like parameter names (letters, digits, underscore,
dot, hyphen; not starting with a digit) and results are capped.
Nothing is submitted and no discovered parameter is probed; this
is inventory, like the crawler.
"""

import json
import re
import urllib.parse
from html.parser import HTMLParser

from . import _http

MAX_PARAMETERS = 200
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$")
_QUERY_IN_STRING = re.compile(r"""['"`]([^'"`\s]*\?[^'"`\s]*)['"`]""")
_APPEND_SET = re.compile(
    r"""\.(?:append|set)\(\s*['"`]([A-Za-z_][A-Za-z0-9_.\-]*)['"`]""")
_PAYLOAD_BLOCK = re.compile(
    r"(?:data|params)\s*:\s*\{([^{}]*)\}"
    r"|JSON\.stringify\(\s*\{([^{}]*)\}")
_OBJECT_KEY = re.compile(
    r"""(?:^|,)\s*['"]?([A-Za-z_$][A-Za-z0-9_$]*)['"]?\s*:""")


class _PageParser(HTMLParser):
    """Collect form field names and inline script text from a page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.form_parameters = []
        self.scripts = []
        self._in_form = False
        self._in_script = False
        self._script_chunks = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            self._in_form = True
        elif tag in ("input", "select", "textarea") and self._in_form:
            if attributes.get("name"):
                self.form_parameters.append(attributes["name"])
        elif tag == "script" and not attributes.get("src"):
            self._in_script = True
            self._script_chunks = []

    def handle_endtag(self, tag):
        if tag == "form":
            self._in_form = False
        elif tag == "script" and self._in_script:
            self._in_script = False
            self.scripts.append("".join(self._script_chunks))

    def handle_data(self, data):
        if self._in_script:
            self._script_chunks.append(data)


def _clean(names):
    """Keep plausible parameter names, deduplicated and sorted."""
    return sorted({name for name in names if _NAME.match(name)})


def script_parameters(script):
    """Parameter names from one inline script, per the heuristics."""
    names = []
    for url in _QUERY_IN_STRING.findall(script):
        query = url.split("?", 1)[1].split("#", 1)[0]
        names.extend(name for name, _value in
                     urllib.parse.parse_qsl(query, keep_blank_values=True))
    names.extend(_APPEND_SET.findall(script))
    for match in _PAYLOAD_BLOCK.finditer(script):
        block = match.group(1) or match.group(2) or ""
        names.extend(_OBJECT_KEY.findall(block))
    return _clean(names)


def json_keys(data):
    """All object keys in parsed JSON, recursively."""
    keys = []
    if isinstance(data, dict):
        for key, value in data.items():
            keys.append(key)
            keys.extend(json_keys(value))
    elif isinstance(data, list):
        for item in data:
            keys.extend(json_keys(item))
    return _clean(keys)


def discover_parameters(url, timeout=_http.DEFAULT_TIMEOUT):
    """Fetch url once and harvest parameter names by source."""
    _http.validate_url(url)
    response = _http.fetch(url, timeout=timeout)
    content_type = (_http.header_value(response["headers"],
                                       "Content-Type", "") or "")
    sources = {"form": [], "script": [], "json": []}
    body = response["body"]
    parsed_json = None
    if "json" in content_type.lower() or body.lstrip()[:1] in ("{", "["):
        try:
            parsed_json = json.loads(body)
        except ValueError:
            parsed_json = None
    if parsed_json is not None:
        sources["json"] = json_keys(parsed_json)
    elif "html" in content_type.lower() or "<" in body[:512]:
        parser = _PageParser()
        parser.feed(body)
        sources["form"] = _clean(parser.form_parameters)
        script_names = []
        for script in parser.scripts:
            script_names.extend(script_parameters(script))
        sources["script"] = _clean(script_names)
    sources = {name: values[:MAX_PARAMETERS]
               for name, values in sources.items()}
    all_parameters = _clean(
        name for values in sources.values() for name in values)
    return {
        "url": url,
        "final_url": response["url"],
        "status": response["status"],
        "requests": 1,
        "sources": sources,
        "parameters": all_parameters[:MAX_PARAMETERS],
        "counts": {name: len(values) for name, values in sources.items()},
    }
