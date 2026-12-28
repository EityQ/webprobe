"""Reflected XSS detection probe.

Sends one request with a harmless unique marker plus benign special
characters (quotes and angle brackets) in a query parameter, then
looks at where and how the marker comes back: unescaped in the HTML
body, inside a tag attribute, inside a script block, inside a JSON
string value, or properly escaped for its context. With
headers=True it additionally probes reflection of the Referer and
User-Agent request headers (two more requests), a classic spot for
stored-in-logs and error-page reflection. No script payload is ever
sent and nothing is executed; an unescaped reflection is a lead to
confirm manually, not proof of exploitable XSS.
"""

import json
import secrets

from . import _http

SPECIAL_CHARS = "\"'<>"
_ESCAPED_FORMS = ("&lt;", "&gt;", "&quot;", "&#x27;", "&#39;", "&apos;")
# Escaped forms inside a JSON string: backslash-escaped quote and
# unicode escapes for the angle brackets / quote.
_JSON_ESCAPED_FORMS = ('\\"', "\\u003c", "\\u003e", "\\u0022",
                       "\\u0027", "\\u0026")
HEADER_PROBES = ("Referer", "User-Agent")
MAX_REQUESTS = 3  # parameter probe + the two header probes


def make_marker():
    return "wp" + secrets.token_hex(4)


def reflection_context(body, index):
    """Classify where in the document the reflection at index sits."""
    before = body[:index].lower()
    script_open = before.rfind("<script")
    script_close = before.rfind("</script")
    if script_open > script_close:
        return "script"
    comment_open = before.rfind("<!--")
    comment_close = before.rfind("-->")
    if comment_open > comment_close:
        return "comment"
    last_open = before.rfind("<")
    last_close = before.rfind(">")
    if last_open > last_close:
        return "attribute"
    return "html body"


def _is_json_response(body, content_type):
    if content_type and "json" in content_type.lower():
        return True
    stripped = body.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            json.loads(body)
            return True
        except ValueError:
            return False
    return False


def _inside_json_string(body, index):
    """True if index sits inside a JSON string (odd unescaped quotes)."""
    quotes = 0
    position = 0
    while position < index:
        char = body[position]
        if char == "\\":
            position += 2
            continue
        if char == '"':
            quotes += 1
        position += 1
    return quotes % 2 == 1


def analyze_reflection(body, marker, probe, content_type=None):
    """Classify how probe (marker + special chars) is reflected.

    JSON responses get JSON contexts: a marker inside a JSON string
    value is "json string", and escaping means the quote/brackets
    came back backslash- or unicode-escaped. A verbatim probe inside
    a JSON string means the value can break out of the string, which
    matters when the JSON is embedded in a page or consumed by a
    DOM sink.
    """
    index = body.find(marker)
    if index == -1:
        return {"reflected": False, "escaped": None, "context": None,
                "verdict": "not reflected"}
    is_json = _is_json_response(body, content_type)
    if probe in body:
        probe_index = body.find(probe)
        if is_json:
            context = ("json string"
                       if _inside_json_string(body, probe_index)
                       else "json")
        else:
            context = reflection_context(body, probe_index)
        return {"reflected": True, "escaped": False, "context": context,
                "verdict": "reflected unescaped in %s" % context}
    # Marker came back but the special characters did not survive
    # verbatim: escaped output, or the value was filtered/truncated.
    window = body[index:index + len(probe) + 32]
    if is_json:
        context = ("json string" if _inside_json_string(body, index)
                   else "json")
        escaped = any(form in window for form in _JSON_ESCAPED_FORMS)
    else:
        context = reflection_context(body, index)
        escaped = any(form in window for form in _ESCAPED_FORMS)
    return {"reflected": True, "escaped": escaped, "context": context,
            "verdict": "reflected escaped in %s" % context if escaped
                       else "reflected with special characters altered"}


def _reflection_finding(source, analysis):
    """Finding for one reflected source, or None if not reflected.

    source names what was probed, e.g. "Parameter 'q'" or
    "Referer header".
    """
    if not analysis["reflected"]:
        return None
    if analysis["escaped"] is False:
        return _http.finding(
            "xss", "high", "%s reflected unescaped" % source,
            "%s is reflected without escaping in the %s context, "
            "special characters included. This is the precondition "
            "for reflected XSS; confirm manually with a harmless "
            "proof before reporting."
            % (source, analysis["context"]))
    if analysis["escaped"]:
        return _http.finding(
            "xss", "info", "%s reflected escaped" % source,
            "%s is reflected with special characters escaped for the "
            "%s context, which is the safe behaviour for this "
            "context." % (source, analysis["context"]))
    return _http.finding(
        "xss", "low", "%s reflected, characters altered" % source,
        "%s is reflected but the probe characters were filtered or "
        "truncated; worth a manual look." % source)


def probe_xss(url, param, marker=None, timeout=_http.DEFAULT_TIMEOUT,
              delay=_http.REQUEST_DELAY, headers=False):
    """Probe one query parameter for reflected XSS.

    One request, or three with headers=True (parameter, Referer,
    User-Agent; hard cap MAX_REQUESTS). Each source gets its own
    marker so reflections are attributable.
    """
    _http.validate_url(url)
    marker = marker or make_marker()
    probe = marker + SPECIAL_CHARS
    target = _http.set_query_param(url, param, probe)
    response = _http.fetch(target, timeout=timeout)
    analysis = analyze_reflection(
        response["body"], marker, probe,
        content_type=_http.header_value(response["headers"],
                                        "Content-Type", ""))
    requests = 1
    findings = []
    param_finding = _reflection_finding("Parameter %r" % param, analysis)
    if param_finding:
        findings.append(param_finding)
    else:
        findings.append(_http.finding(
            "xss", "info", "Parameter not reflected",
            "The probe marker did not appear in the response body."))

    header_probes = []
    if headers:
        for header in HEADER_PROBES:
            _http.pause(delay)
            header_marker = make_marker()
            header_probe = header_marker + SPECIAL_CHARS
            # Referer must look like a URL to survive strict parsers;
            # the marker rides in its query string.
            value = ("https://probe.invalid/?r=" + header_probe
                     if header == "Referer" else header_probe)
            header_response = _http.fetch(
                url, timeout=timeout, headers={header: value})
            requests += 1
            header_analysis = analyze_reflection(
                header_response["body"], header_marker, header_probe,
                content_type=_http.header_value(
                    header_response["headers"], "Content-Type", ""))
            header_probes.append({
                "header": header,
                "marker": header_marker,
                "status": header_response["status"],
                "reflected": header_analysis["reflected"],
                "escaped": header_analysis["escaped"],
                "context": header_analysis["context"],
                "verdict": header_analysis["verdict"],
            })
            finding = _reflection_finding("%s header" % header,
                                          header_analysis)
            if finding:
                findings.append(finding)

    return {
        "url": url,
        "parameter": param,
        "marker": marker,
        "status": response["status"],
        "requests": requests,
        "reflected": analysis["reflected"],
        "escaped": analysis["escaped"],
        "context": analysis["context"],
        "verdict": analysis["verdict"],
        "header_probes": header_probes,
        "findings": findings,
    }
