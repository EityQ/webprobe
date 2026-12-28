"""Crawler inventory and TLS certificate logic.

TLS is unit-tested with fabricated getpeercert() dicts: no real TLS
server, no external site, and expiry/hostname edge cases stay
deterministic.
"""

import datetime
import unittest

from fixture_server import FixtureServer
from webprobe import crawl, tls


class TestCrawl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FixtureServer().__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.server.__exit__()

    def test_inventory_of_forms_and_parameters(self):
        result = crawl.crawl(self.server.url("/"), max_depth=2,
                             max_pages=20, delay=0)
        paths = [page["url"].replace(self.server.base, "")
                 for page in result["pages"]]
        self.assertIn("/", paths)
        self.assertIn("/secure", paths)
        self.assertIn("/page2", paths)
        self.assertIn("/insecure", paths)  # depth 2 via /page2
        actions = {(form["method"], form["action"].replace(
            self.server.base, "")) for form in result["forms"]}
        self.assertIn(("GET", "/search"), actions)
        self.assertIn(("POST", "/login"), actions)
        self.assertIn(("POST", "/subscribe"), actions)
        self.assertEqual(result["form_parameters"],
                         ["email", "id", "password", "q", "username"])
        self.assertIn("id", result["query_parameters"])

    def test_never_leaves_the_origin(self):
        result = crawl.crawl(self.server.url("/"), max_depth=3,
                             max_pages=50, delay=0)
        for page in result["pages"]:
            self.assertTrue(page["url"].startswith(self.server.base),
                            page["url"])
        # The external link is inventoried but never fetched.
        self.assertIn("https://example.com/external", result["links"])

    def test_depth_and_page_caps(self):
        shallow = crawl.crawl(self.server.url("/"), max_depth=0, delay=0)
        self.assertEqual(len(shallow["pages"]), 1)
        capped = crawl.crawl(self.server.url("/"), max_depth=3,
                             max_pages=2, delay=0)
        self.assertLessEqual(len(capped["pages"]), 2)
        clamped = crawl.crawl(self.server.url("/"), max_depth=99,
                              max_pages=9999, delay=0)
        self.assertEqual(clamped["max_depth"], crawl.MAX_DEPTH)
        self.assertEqual(clamped["max_pages"], crawl.MAX_PAGES)


def fake_cert(not_after="Jun  1 12:00:00 2027 GMT", san=("example.com",
                                                        "www.example.com"),
              subject_cn="example.com", issuer_org="Fixture CA"):
    return {
        "subject": ((("commonName", subject_cn),),),
        "issuer": ((("organizationName", issuer_org),),
                   (("commonName", issuer_org),)),
        "subjectAltName": tuple(("DNS", name) for name in san),
        "notBefore": "Jun  1 12:00:00 2026 GMT",
        "notAfter": not_after,
    }


NOW = datetime.datetime(2026, 12, 28, tzinfo=datetime.timezone.utc)


class TestTlsLogic(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(tls.parse_target("example.com"),
                         ("example.com", 443))
        self.assertEqual(tls.parse_target("example.com:8443"),
                         ("example.com", 8443))
        self.assertEqual(tls.parse_target("https://example.com/path"),
                         ("example.com", 443))
        with self.assertRaises(ValueError):
            tls.parse_target("http://example.com")
        with self.assertRaises(ValueError):
            tls.parse_target("not a host")

    def test_hostname_matching_and_wildcards(self):
        self.assertTrue(tls.hostname_matches(
            "www.example.com", ["*.example.com"]))
        self.assertFalse(tls.hostname_matches(
            "example.com", ["*.example.com"]))
        self.assertFalse(tls.hostname_matches(
            "a.b.example.com", ["*.example.com"]))
        self.assertTrue(tls.hostname_matches(
            "EXAMPLE.com", ["example.com"]))
        self.assertTrue(tls.hostname_matches(
            "example.com", [], common_name="example.com"))
        self.assertFalse(tls.hostname_matches(
            "other.com", ["example.com"]))

    def test_expiry_math(self):
        self.assertEqual(
            tls.days_until("Jan 27 00:00:00 2027 GMT", now=NOW), 30)
        self.assertLess(
            tls.days_until("Dec  1 00:00:00 2026 GMT", now=NOW), 0)

    def test_summarize_healthy_cert(self):
        result = tls.summarize_cert(fake_cert(), "www.example.com",
                                    protocol="TLSv1.3", now=NOW)
        self.assertTrue(result["hostname_match"])
        self.assertFalse(result["expired"])
        self.assertGreater(result["days_remaining"], 30)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["issuer"]["organizationName"],
                         "Fixture CA")

    def test_summarize_expired_mismatched_weak_cert(self):
        cert = fake_cert(not_after="Dec  1 00:00:00 2026 GMT",
                         san=("other.com",))
        result = tls.summarize_cert(cert, "example.com",
                                    protocol="TLSv1.1", now=NOW)
        titles = [item["title"] for item in result["findings"]]
        self.assertIn("Certificate has expired", titles)
        self.assertIn("Certificate does not match hostname", titles)
        self.assertIn("Weak TLS protocol negotiated", titles)
        self.assertTrue(result["expired"])
        self.assertFalse(result["hostname_match"])

    def test_summarize_expiring_soon_and_self_signed(self):
        cert = fake_cert(not_after="Jan 10 00:00:00 2027 GMT")
        cert["issuer"] = cert["subject"]
        result = tls.summarize_cert(cert, "example.com",
                                    protocol="TLSv1.2", now=NOW)
        titles = [item["title"] for item in result["findings"]]
        self.assertIn("Certificate expires soon", titles)
        self.assertIn("Self-signed certificate", titles)


if __name__ == "__main__":
    unittest.main()
