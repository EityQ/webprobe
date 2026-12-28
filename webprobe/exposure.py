"""Sensitive-path exposure check.

Requests a short curated list of paths at the target's origin root
(version-control metadata, environment files, backups, config
leftovers) and reports the status code and content length of each.
Response bodies are never printed, stored in the result, or
inspected: a 200 on /.env is the finding, its contents are none of
this tool's business. Redirects are not followed, so a 3xx to a
login page is reported as a redirect, not mistaken for exposure.

robots.txt and security.txt are expected to be public; they are
classified separately (info, "public") and their presence is not a
finding against the target. Everything else that answers 200 is
classified by the severity in the table below; 401/403 means the
path likely exists but is protected, reported at low severity.

Detection only, bounded: one request per listed path, rate-limited
with the usual pause. Only run against systems you own or have
written permission to test, like every webprobe command.
"""

import urllib.parse

from . import _http

# (path, severity if exposed, kind, why it matters)
# kind is "sensitive" or "public" (expected-public files).
PATHS = [
    ("/.git/config", "high", "sensitive",
     "Git repository config; usually means the whole .git directory "
     "is downloadable, source history included."),
    ("/.git/HEAD", "high", "sensitive",
     "Git HEAD reference; confirms an exposed .git directory."),
    ("/.env", "high", "sensitive",
     "Environment file; typically holds database credentials and "
     "API keys."),
    ("/.env.bak", "high", "sensitive",
     "Backup of an environment file, same secrets as /.env."),
    ("/backup.zip", "high", "sensitive",
     "Site backup archive left in the web root."),
    ("/backup.sql", "high", "sensitive",
     "Database dump left in the web root."),
    ("/db.sql", "high", "sensitive",
     "Database dump left in the web root."),
    ("/config.php.bak", "high", "sensitive",
     "Backup of a PHP config file; served as plain text, often "
     "with credentials."),
    ("/wp-config.php.bak", "high", "sensitive",
     "Backup of the WordPress config; database credentials inside."),
    ("/.svn/entries", "medium", "sensitive",
     "Subversion metadata; source tree structure and history."),
    ("/phpinfo.php", "medium", "sensitive",
     "phpinfo() page; full server and environment disclosure."),
    ("/server-status", "medium", "sensitive",
     "Apache server-status; live request and client details."),
    ("/.DS_Store", "low", "sensitive",
     "macOS folder metadata; leaks file and directory names."),
    ("/robots.txt", "info", "public",
     "Expected-public crawler guidance; check it does not list "
     "sensitive paths."),
    ("/security.txt", "info", "public",
     "Expected-public vulnerability-disclosure contact file."),
    ("/.well-known/security.txt", "info", "public",
     "Expected-public vulnerability-disclosure contact file "
     "(canonical location)."),
]
MAX_REQUESTS = len(PATHS)


def classify(status, kind):
    """Classify one path's response: exposed/protected/redirect/etc."""
    if 200 <= status < 300:
        return "public" if kind == "public" else "exposed"
    if status in (401, 403):
        return "protected"
    if 300 <= status < 400:
        return "redirect"
    if status in (404, 410):
        return "not found"
    return "other"


def _content_length(response):
    """Declared Content-Length, else the measured body length.

    Only the number is kept; the body itself is discarded by the
    caller and never reaches the result dict.
    """
    declared = _http.header_value(response["headers"],
                                  "Content-Length", "")
    try:
        return int(declared)
    except (TypeError, ValueError):
        return len(response["body"].encode("utf-8", errors="replace"))


def check_exposure(url, timeout=_http.DEFAULT_TIMEOUT,
                   delay=_http.REQUEST_DELAY):
    """Check the curated paths at url's origin root.

    At most MAX_REQUESTS requests (one per path), rate-limited.
    The path and query of url are ignored: exposure lives at the
    root. Result entries carry status and content length only.
    """
    _http.validate_url(url)
    parts = urllib.parse.urlsplit(url)
    root = urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, "", "", ""))
    results = []
    findings = []
    for index, (path, severity, kind, why) in enumerate(PATHS):
        if index:
            _http.pause(delay)
        try:
            response = _http.fetch(root + path, timeout=timeout,
                                   follow_redirects=False)
        except _http.FetchError as exc:
            results.append({"path": path, "kind": kind, "status": None,
                            "content_length": None,
                            "classification": "error",
                            "severity": None, "error": str(exc)})
            continue
        classification = classify(response["status"], kind)
        entry_severity = None
        if classification == "exposed":
            entry_severity = severity
            findings.append(_http.finding(
                "exposure", severity, "Exposed %s" % path,
                "%s answered %d (%d bytes). %s Remove it from the "
                "web root and rotate anything it contained; "
                "webprobe did not read the body."
                % (path, response["status"],
                   _content_length(response), why)))
        elif classification == "protected" and kind == "sensitive":
            entry_severity = "low"
            findings.append(_http.finding(
                "exposure", "low", "%s present but protected" % path,
                "%s answered %d: the path likely exists but access "
                "is denied. Confirm the denial holds for every "
                "method and vhost." % (path, response["status"])))
        elif classification == "public":
            entry_severity = "info"
            findings.append(_http.finding(
                "exposure", "info", "Public file %s present" % path,
                "%s answered %d. %s"
                % (path, response["status"], why)))
        results.append({
            "path": path,
            "kind": kind,
            "status": response["status"],
            "content_length": _content_length(response),
            "classification": classification,
            "severity": entry_severity,
        })
    if not any(item["classification"] == "exposed" for item in results):
        findings.append(_http.finding(
            "exposure", "info", "No sensitive paths exposed",
            "None of the %d curated sensitive paths answered 200. "
            "The list is deliberately short; absence here is not "
            "proof nothing is exposed." % len(PATHS)))
    return {
        "url": url,
        "root": root,
        "requests": len(PATHS),
        "results": results,
        "exposed": [item["path"] for item in results
                    if item["classification"] == "exposed"],
        "findings": findings,
    }
