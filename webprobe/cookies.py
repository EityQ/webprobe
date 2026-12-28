"""Cookie flag audit from Set-Cookie response headers.

Checks the three flags that decide how a cookie can be abused:
Secure (HTTPS only), HttpOnly (not readable from script) and
SameSite (cross-site sending). Session-looking cookies missing
HttpOnly are graded harder than preference cookies.
"""

from . import _http

_SESSION_HINTS = ("sess", "auth", "token", "login", "jwt")


def parse_set_cookie(value):
    """Parse one Set-Cookie header value into a cookie dict."""
    parts = [part.strip() for part in value.split(";") if part.strip()]
    cookie = {"name": "", "secure": False, "httponly": False,
              "samesite": None, "path": None, "domain": None}
    if not parts:
        return cookie
    cookie["name"] = parts[0].split("=", 1)[0].strip()
    for attribute in parts[1:]:
        if "=" in attribute:
            key, val = attribute.split("=", 1)
            key, val = key.strip().lower(), val.strip()
        else:
            key, val = attribute.lower(), None
        if key == "secure":
            cookie["secure"] = True
        elif key == "httponly":
            cookie["httponly"] = True
        elif key == "samesite":
            cookie["samesite"] = val
        elif key == "path":
            cookie["path"] = val
        elif key == "domain":
            cookie["domain"] = val
    return cookie


def audit_cookies(headers, https=True):
    """Audit every Set-Cookie header. Returns (cookies, findings)."""
    cookies = [parse_set_cookie(value)
               for value in _http.header_values(headers, "Set-Cookie")]
    findings = []

    def add(severity, title, detail):
        findings.append(_http.finding("cookies", severity, title, detail))

    if not cookies:
        add("info", "No cookies set",
            "The response sets no cookies, so there are no flags to audit.")
        return cookies, findings

    for cookie in cookies:
        name = cookie["name"] or "(unnamed)"
        session_like = any(hint in name.lower() for hint in _SESSION_HINTS)
        if not cookie["secure"]:
            add("medium" if https else "low",
                "Cookie %s missing Secure flag" % name,
                "The cookie can travel over plain HTTP and be read or "
                "overwritten on the network path.")
        if not cookie["httponly"]:
            add("medium" if session_like else "low",
                "Cookie %s missing HttpOnly flag" % name,
                "Script on the page can read this cookie, so any XSS "
                "flaw can exfiltrate it.")
        samesite = (cookie["samesite"] or "").lower()
        if not samesite:
            add("low", "Cookie %s missing SameSite attribute" % name,
                "Cross-site sending falls back to browser defaults; set "
                "SameSite=Lax or Strict explicitly.")
        elif samesite == "none" and not cookie["secure"]:
            add("medium", "Cookie %s uses SameSite=None without Secure"
                % name,
                "Browsers reject SameSite=None cookies that are not "
                "Secure, and the intent is cross-site exposure.")
        elif samesite not in ("lax", "strict", "none"):
            add("low", "Cookie %s has unrecognised SameSite value" % name,
                "Got SameSite=%s; expected Lax, Strict or None."
                % cookie["samesite"])
    return cookies, findings


def audit_url(url, timeout=_http.DEFAULT_TIMEOUT):
    """Fetch url once and audit the cookies it sets."""
    response = _http.fetch(url, timeout=timeout)
    cookies, findings = audit_cookies(
        response["headers"], https=_http.is_https(response["url"]))
    return {
        "url": response["url"],
        "status": response["status"],
        "https": _http.is_https(response["url"]),
        "cookies": cookies,
        "findings": findings,
    }
