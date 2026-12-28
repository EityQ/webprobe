"""Local test server fixture: 127.0.0.1, ephemeral port, no external sites.

Routes model the shapes webprobe checks for: a page with full
security headers, a bare one, reflected parameters (escaped,
unescaped, attribute and script contexts), an error-based SQLi
endpoint plus a safe one, cookie variants, and a small link/form
graph for the crawler.
"""

import html
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECURE_HEADERS = [
    ("Content-Security-Policy",
     "default-src 'self'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]

RESULTS_PAGE = ("<html><body><h1>Results</h1><ul>"
                "<li>widget</li><li>gadget</li><li>sprocket</li>"
                "</ul></body></html>")
EMPTY_PAGE = "<html><body><h1>Results</h1><p>Nothing found.</p></body></html>"
MYSQL_ERROR = ("<html><body>You have an error in your SQL syntax; "
               "check the manual that corresponds to your MySQL server "
               "version for the right syntax to use near ''' at line 1"
               "</body></html>")


class _Handler(BaseHTTPRequestHandler):
    server_version = "FixtureServer/1.0"
    sys_version = ""

    def version_string(self):
        return self.server_version

    def log_message(self, *args):
        pass

    def _send(self, body, status=200, headers=(), content_type="text/html"):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        params = dict(urllib.parse.parse_qsl(parts.query))
        path = parts.path

        if path == "/secure":
            self._send("<html><body>secure</body></html>",
                       headers=SECURE_HEADERS + [
                           ("Set-Cookie",
                            "session=abc; Path=/; Secure; HttpOnly; "
                            "SameSite=Lax")])
        elif path == "/insecure":
            self._send("<html><body>insecure</body></html>",
                       headers=[("X-Powered-By", "FixturePHP/8.0"),
                                ("Set-Cookie", "session=abc; Path=/")])
        elif path == "/cookies":
            self._send("<html><body>cookies</body></html>", headers=[
                ("Set-Cookie", "good=1; Path=/; Secure; HttpOnly; "
                               "SameSite=Strict"),
                ("Set-Cookie", "bare=2; Path=/"),
                ("Set-Cookie", "cross=3; Path=/; SameSite=None"),
            ])
        elif path == "/reflect":
            self._send("<html><body>Results for %s</body></html>"
                       % params.get("q", ""))
        elif path == "/reflect-escaped":
            self._send("<html><body>Results for %s</body></html>"
                       % html.escape(params.get("q", ""), quote=True))
        elif path == "/reflect-attr":
            self._send('<html><body><input value="%s"></body></html>'
                       % params.get("q", ""))
        elif path == "/reflect-script":
            self._send('<html><body><script>var q = "%s";</script>'
                       "</body></html>" % params.get("q", ""))
        elif path == "/search":
            value = params.get("id", "")
            if "AND 1=2" in value or "'1'='2" in value:
                self._send(EMPTY_PAGE)
            elif "'" in value and "AND" not in value:
                self._send(MYSQL_ERROR, status=500)
            else:
                self._send(RESULTS_PAGE)
        elif path == "/safe-search":
            self._send(RESULTS_PAGE)
        elif path == "/":
            self._send(
                "<html><body>"
                '<a href="/secure">secure</a>'
                '<a href="/page2">page two</a>'
                '<a href="/search?id=1">search</a>'
                '<a href="https://example.com/external">external</a>'
                '<a href="mailto:someone@example.com">mail</a>'
                '<form action="/search" method="get">'
                '<input name="id" type="text">'
                '<input name="q" type="search">'
                "</form>"
                '<form action="/login" method="post">'
                '<input name="username" type="text">'
                '<input name="password" type="password">'
                "</form>"
                "</body></html>")
        elif path == "/page2":
            self._send(
                "<html><body>"
                '<a href="/">home</a>'
                '<a href="/insecure">insecure</a>'
                '<form action="/subscribe" method="post">'
                '<input name="email" type="email">'
                "</form>"
                "</body></html>")
        elif path == "/login" or path == "/subscribe":
            self._send("<html><body>ok</body></html>")
        else:
            self._send("<html><body>not found</body></html>", status=404)


class FixtureServer:
    """Context manager running the fixture on an ephemeral port."""

    def __enter__(self):
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        return False

    def url(self, path):
        return self.base + path
