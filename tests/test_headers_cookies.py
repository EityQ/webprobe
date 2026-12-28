"""Header and cookie audits against the local fixture server."""

import unittest

from fixture_server import FixtureServer
from webprobe import cookies, headers


def titles(findings):
    return [item["title"] for item in findings]


class TestHeaders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_secure_page_grades_well(self):
        result = headers.audit_url(self.server.url("/secure"))
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["headers"]["X-Content-Type-Options"],
                         "nosniff")
        # Plain HTTP locally, so the only findings are the HTTP note
        # and the Server disclosure, both low/info.
        self.assertNotIn("Missing Content-Security-Policy",
                         titles(result["findings"]))
        self.assertIn(result["grade"], ("A", "B"))

    def test_insecure_page_flags_missing_headers(self):
        result = headers.audit_url(self.server.url("/insecure"))
        found = titles(result["findings"])
        self.assertIn("Missing Content-Security-Policy", found)
        self.assertIn("Missing X-Content-Type-Options", found)
        self.assertIn("No clickjacking protection", found)
        self.assertIn("Missing Referrer-Policy", found)
        self.assertIn("Missing Permissions-Policy", found)
        self.assertIn("X-Powered-By header discloses the stack", found)
        self.assertIn(result["grade"], ("D", "F"))

    def test_hsts_checked_only_over_https(self):
        _present, findings = headers.audit_headers([], https=True)
        self.assertIn("Missing Strict-Transport-Security", titles(findings))
        _present, findings = headers.audit_headers([], https=False)
        self.assertNotIn("Missing Strict-Transport-Security",
                         titles(findings))
        self.assertIn("Page served over plain HTTP", titles(findings))

    def test_weak_csp_and_short_hsts_flagged(self):
        weak = [
            ("Content-Security-Policy",
             "default-src 'self' 'unsafe-inline'"),
            ("Strict-Transport-Security", "max-age=300"),
        ]
        _present, findings = headers.audit_headers(weak, https=True)
        found = titles(findings)
        self.assertIn("Content-Security-Policy allows inline scripts",
                      found)
        self.assertIn("Strict-Transport-Security max-age is short", found)

    def test_frame_ancestors_satisfies_clickjacking(self):
        csp_only = [("Content-Security-Policy",
                     "default-src 'self'; frame-ancestors 'none'")]
        _present, findings = headers.audit_headers(csp_only, https=True)
        self.assertNotIn("No clickjacking protection", titles(findings))

    def test_grade_scale(self):
        self.assertEqual(headers.grade([]), "A")
        self.assertEqual(headers.grade(
            [{"severity": "info"}]), "A")
        self.assertEqual(headers.grade(
            [{"severity": "high"}, {"severity": "medium"}]), "D")


class TestCookies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_parse_set_cookie(self):
        cookie = cookies.parse_set_cookie(
            "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.assertEqual(cookie["name"], "session")
        self.assertTrue(cookie["secure"])
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")
        self.assertEqual(cookie["path"], "/")

    def test_cookie_variants_audited(self):
        result = cookies.audit_url(self.server.url("/cookies"))
        self.assertEqual([c["name"] for c in result["cookies"]],
                         ["good", "bare", "cross"])
        found = titles(result["findings"])
        self.assertIn("Cookie bare missing Secure flag", found)
        self.assertIn("Cookie bare missing HttpOnly flag", found)
        self.assertIn("Cookie bare missing SameSite attribute", found)
        self.assertIn("Cookie cross uses SameSite=None without Secure",
                      found)
        self.assertFalse(any(title.startswith("Cookie good")
                             for title in found))

    def test_session_cookie_without_httponly_is_medium(self):
        result = cookies.audit_url(self.server.url("/insecure"))
        httponly = [item for item in result["findings"]
                    if "HttpOnly" in item["title"]]
        self.assertEqual(len(httponly), 1)
        self.assertEqual(httponly[0]["severity"], "medium")

    def test_no_cookies_is_info(self):
        cookie_list, findings = cookies.audit_cookies([], https=True)
        self.assertEqual(cookie_list, [])
        self.assertEqual(findings[0]["severity"], "info")


if __name__ == "__main__":
    unittest.main()
