"""Security response header audit.

Fetches one URL and grades the defensive headers a browser relies
on: Content-Security-Policy, Strict-Transport-Security,
X-Content-Type-Options, clickjacking protection (X-Frame-Options or
CSP frame-ancestors), Referrer-Policy and Permissions-Policy.
Presence alone is not enough; obviously weak values are flagged too.
"""

from . import _http

# header name -> label used in output
AUDITED = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

_DEDUCTIONS = {"info": 0, "low": 1, "medium": 3, "high": 6}


def _directives(csp):
    """Parse a CSP value into {directive: [sources]}."""
    parsed = {}
    for chunk in csp.split(";"):
        tokens = chunk.split()
        if tokens:
            parsed[tokens[0].lower()] = tokens[1:]
    return parsed


def audit_headers(headers, https=True):
    """Audit a list of (name, value) response headers.

    Returns (present, findings): present maps each audited header to
    its value or None, findings is a list of finding dicts.
    """
    present = {name: _http.header_value(headers, name) for name in AUDITED}
    findings = []

    def add(severity, title, detail):
        findings.append(_http.finding("headers", severity, title, detail))

    csp = present["Content-Security-Policy"]
    directives = _directives(csp) if csp else {}
    if not csp:
        add("medium", "Missing Content-Security-Policy",
            "No CSP header; the page has no policy restricting where "
            "scripts and other resources may load from.")
    else:
        script_sources = directives.get(
            "script-src", directives.get("default-src", []))
        if "'unsafe-inline'" in script_sources:
            add("low", "Content-Security-Policy allows inline scripts",
                "script sources include 'unsafe-inline', which weakens "
                "CSP as a defence against injected markup.")
        if "*" in script_sources:
            add("medium", "Content-Security-Policy allows any script origin",
                "script sources include the * wildcard.")

    hsts = present["Strict-Transport-Security"]
    if not https:
        add("low", "Page served over plain HTTP",
            "Traffic is unencrypted; HSTS only takes effect over HTTPS, "
            "so move the site to HTTPS first.")
    elif not hsts:
        add("medium", "Missing Strict-Transport-Security",
            "Browsers are not told to stick to HTTPS, leaving the first "
            "visit open to downgrade attacks.")
    else:
        max_age = None
        for part in hsts.split(";"):
            part = part.strip()
            if part.lower().startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = None
        if max_age is None or max_age < 31536000:
            add("low", "Strict-Transport-Security max-age is short",
                "max-age should be at least 31536000 (one year); got: %s"
                % hsts)

    xcto = present["X-Content-Type-Options"]
    if not xcto:
        add("low", "Missing X-Content-Type-Options",
            "Browsers may MIME-sniff responses into a different content "
            "type than the server declared.")
    elif xcto.strip().lower() != "nosniff":
        add("low", "X-Content-Type-Options is not nosniff",
            "Only 'nosniff' has an effect; got: %s" % xcto)

    xfo = present["X-Frame-Options"]
    if "frame-ancestors" not in directives:
        if not xfo:
            add("medium", "No clickjacking protection",
                "Neither X-Frame-Options nor a CSP frame-ancestors "
                "directive restricts framing of this page.")
        elif xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
            add("low", "X-Frame-Options value is not DENY or SAMEORIGIN",
                "Browsers ignore unrecognised values; got: %s" % xfo)

    referrer = present["Referrer-Policy"]
    if not referrer:
        add("low", "Missing Referrer-Policy",
            "Full URLs may leak to third parties in the Referer header; "
            "strict-origin-when-cross-origin is a sane default.")
    elif referrer.strip().lower() == "unsafe-url":
        add("low", "Referrer-Policy is unsafe-url",
            "Full URLs, including query strings, are sent to every "
            "destination.")

    if not present["Permissions-Policy"]:
        add("low", "Missing Permissions-Policy",
            "Powerful browser features (camera, microphone, geolocation) "
            "are not restricted by policy.")

    powered_by = _http.header_value(headers, "X-Powered-By")
    if powered_by:
        add("info", "X-Powered-By header discloses the stack",
            "Value: %s. Harmless on its own, but free fingerprinting "
            "for an attacker; consider removing it." % powered_by)
    server = _http.header_value(headers, "Server")
    if server:
        add("info", "Server header discloses software details",
            "Value: %s." % server)

    return present, findings


def grade(findings):
    """Letter grade from finding severities (info findings are free)."""
    score = sum(_DEDUCTIONS[item["severity"]] for item in findings)
    if score == 0:
        return "A"
    if score <= 2:
        return "B"
    if score <= 5:
        return "C"
    if score <= 9:
        return "D"
    return "F"


def audit_url(url, timeout=_http.DEFAULT_TIMEOUT):
    """Fetch url once and audit its security headers."""
    response = _http.fetch(url, timeout=timeout)
    present, findings = audit_headers(
        response["headers"], https=_http.is_https(response["url"]))
    return {
        "url": response["url"],
        "status": response["status"],
        "https": _http.is_https(response["url"]),
        "headers": present,
        "grade": grade(findings),
        "findings": findings,
    }
