"""Shared HTTP plumbing for webprobe: fetching, URL handling, findings.

Only ever point this at systems you own or have written permission to
test. Every CLI command enforces that with an explicit --authorized
flag; the helpers here stay small, capped and rate-limited by design:
short timeouts, a bounded response size, and a delay between the few
requests a probe is allowed to make.
"""

import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

AUTHORIZED_WARNING = (
    "Only test systems you own or have written permission to test. "
    "Unauthorised testing can be illegal.")

USER_AGENT = "webprobe/%s (authorized security assessment)" % __version__

DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 30.0
MAX_RESPONSE_BYTES = 512 * 1024
REQUEST_DELAY = 0.2  # seconds between requests in multi-request probes

SEVERITIES = ("info", "low", "medium", "high")


class FetchError(RuntimeError):
    """A request could not be completed (DNS, connect, TLS, timeout)."""


def finding(check, severity, title, detail):
    """Build one finding dict, the shape every module reports in."""
    if severity not in SEVERITIES:
        raise ValueError("unknown severity: %s" % severity)
    return {"check": check, "severity": severity,
            "title": title, "detail": detail}


def validate_url(url):
    """Return url unchanged if usable, else raise ValueError.

    Requires an explicit http:// or https:// scheme and a host, so a
    bare hostname fails with a hint instead of a confusing network
    error. Credentials embedded in the URL are rejected: webprobe
    never sends authentication.
    """
    if not url or not url.strip():
        raise ValueError("URL must not be empty")
    url = url.strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError(
            "URL must start with http:// or https://, got: %s" % url)
    if not parts.hostname:
        raise ValueError("URL has no host: %s" % url)
    if parts.username or parts.password:
        raise ValueError(
            "URLs with embedded credentials are not supported; "
            "webprobe never sends authentication")
    return url


def is_https(url):
    return urllib.parse.urlsplit(url).scheme == "https"


def origin(url):
    """scheme://host:port identity used for same-origin checks."""
    parts = urllib.parse.urlsplit(url)
    return (parts.scheme, parts.hostname,
            parts.port or (443 if parts.scheme == "https" else 80))


def query_params(url):
    """Ordered (name, value) pairs from the URL query string."""
    query = urllib.parse.urlsplit(url).query
    return urllib.parse.parse_qsl(query, keep_blank_values=True)


def set_query_param(url, name, value):
    """Return url with one query parameter set (added if absent)."""
    parts = urllib.parse.urlsplit(url)
    pairs = [(key, val) for key, val in query_params(url) if key != name]
    pairs.append((name, value))
    return urllib.parse.urlunsplit(parts._replace(
        query=urllib.parse.urlencode(pairs)))


def header_values(headers, name):
    """All values for a header name, case-insensitive, in order.

    headers is a list of (name, value) pairs so duplicates such as
    multiple Set-Cookie headers survive.
    """
    wanted = name.lower()
    return [value for key, value in headers if key.lower() == wanted]


def header_value(headers, name, default=None):
    values = header_values(headers, name)
    return values[0] if values else default


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the 3xx itself comes back as the response."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, timeout=DEFAULT_TIMEOUT, max_bytes=MAX_RESPONSE_BYTES,
          headers=None, follow_redirects=True):
    """GET a URL once and return a plain response dict.

    Redirects are followed by urllib unless follow_redirects is
    False, in which case a 3xx is returned as-is (the exposure check
    needs the real status, not wherever a login redirect lands).
    Extra request headers may be passed as a dict; they override the
    defaults, which is how the XSS probe tests header reflection.
    HTTP error statuses are data, not exceptions: a 500 page is
    exactly what some checks look at. Transport failures raise
    FetchError with a one-line message. The body read is capped at
    max_bytes so a hostile or broken server cannot exhaust memory.
    """
    validate_url(url)
    request_headers = {"User-Agent": USER_AGENT,
                       "Accept": "text/html, */*;q=0.5"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    opener = (urllib.request.build_opener() if follow_redirects
              else urllib.request.build_opener(_NoRedirect))
    try:
        with opener.open(request, timeout=timeout) as response:
            return _read_response(response, max_bytes)
    except urllib.error.HTTPError as exc:
        # An HTTP status came back; treat it as a normal response.
        return _read_response(exc, max_bytes)
    except urllib.error.URLError as exc:
        raise FetchError("could not fetch %s: %s" % (url, exc.reason))
    except (TimeoutError, ConnectionError, OSError) as exc:
        raise FetchError("could not fetch %s: %s" % (url, exc))


def _read_response(response, max_bytes):
    raw = response.read(max_bytes + 1)
    truncated = len(raw) > max_bytes
    raw = raw[:max_bytes]
    charset = "utf-8"
    content_type = response.headers.get("Content-Type", "")
    if "charset=" in content_type:
        charset = content_type.split("charset=", 1)[1].split(";")[0].strip()
    try:
        body = raw.decode(charset, errors="replace")
    except (LookupError, UnicodeError):
        body = raw.decode("utf-8", errors="replace")
    return {
        "url": response.geturl(),
        "status": response.status,
        "headers": list(response.headers.items()),
        "body": body,
        "truncated": truncated,
    }


def pause(delay=REQUEST_DELAY):
    """Rate-limit pause between requests of a multi-request probe."""
    if delay > 0:
        time.sleep(delay)
