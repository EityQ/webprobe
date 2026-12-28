"""Reflected XSS detection probe.

Sends one request with a harmless unique marker plus benign special
characters (quotes and angle brackets) in a query parameter, then
looks at where and how the marker comes back: unescaped in the HTML
body, inside a tag attribute, inside a script block, or properly
escaped. No script payload is ever sent and nothing is executed;
an unescaped reflection is a lead to confirm manually, not proof
of exploitable XSS.
"""

import secrets

from . import _http

SPECIAL_CHARS = "\"'<>"
_ESCAPED_FORMS = ("&lt;", "&gt;", "&quot;", "&#x27;", "&#39;", "&apos;")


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


def analyze_reflection(body, marker, probe):
    """Classify how probe (marker + special chars) is reflected."""
    index = body.find(marker)
    if index == -1:
        return {"reflected": False, "escaped": None, "context": None,
                "verdict": "not reflected"}
    if probe in body:
        context = reflection_context(body, body.find(probe))
        return {"reflected": True, "escaped": False, "context": context,
                "verdict": "reflected unescaped in %s" % context}
    # Marker came back but the special characters did not survive
    # verbatim: escaped output, or the value was filtered/truncated.
    window = body[index:index + len(probe) + 32]
    escaped = any(form in window for form in _ESCAPED_FORMS)
    context = reflection_context(body, index)
    return {"reflected": True, "escaped": escaped, "context": context,
            "verdict": "reflected escaped in %s" % context if escaped
                       else "reflected with special characters altered"}


def probe_xss(url, param, marker=None, timeout=_http.DEFAULT_TIMEOUT):
    """Probe one query parameter for reflected XSS. One request."""
    _http.validate_url(url)
    marker = marker or make_marker()
    probe = marker + SPECIAL_CHARS
    target = _http.set_query_param(url, param, probe)
    response = _http.fetch(target, timeout=timeout)
    analysis = analyze_reflection(response["body"], marker, probe)

    findings = []
    if analysis["reflected"] and analysis["escaped"] is False:
        findings.append(_http.finding(
            "xss", "high", "Parameter reflected unescaped",
            "Parameter %r is reflected without escaping in the %s "
            "context, special characters included. This is the "
            "precondition for reflected XSS; confirm manually with a "
            "harmless proof before reporting."
            % (param, analysis["context"])))
    elif analysis["reflected"] and analysis["escaped"]:
        findings.append(_http.finding(
            "xss", "info", "Parameter reflected escaped",
            "Parameter %r is reflected with special characters "
            "HTML-escaped in the %s context, which is the safe "
            "behaviour for this context."
            % (param, analysis["context"])))
    elif analysis["reflected"]:
        findings.append(_http.finding(
            "xss", "low", "Parameter reflected, characters altered",
            "Parameter %r is reflected but the probe characters were "
            "filtered or truncated; worth a manual look." % param))
    else:
        findings.append(_http.finding(
            "xss", "info", "Parameter not reflected",
            "The probe marker did not appear in the response body."))

    return {
        "url": url,
        "parameter": param,
        "marker": marker,
        "status": response["status"],
        "requests": 1,
        "reflected": analysis["reflected"],
        "escaped": analysis["escaped"],
        "context": analysis["context"],
        "verdict": analysis["verdict"],
        "findings": findings,
    }
