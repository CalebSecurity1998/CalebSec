import sys, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from email_analysis.parser import analyze


class ParserTests(unittest.TestCase):
    def test_untrusted(self):
        r = analyze(
            "From: a@example.com\nAuthentication-Results: mx.example; dmarc=fail; spf=fail"
        )
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["statuses"]["dmarc"], "unknown")

    def test_trusted(self):
        r = analyze(
            "From: a@example.com\nReply-To: b@example.net\nAuthentication-Results: mx.example; dmarc=fail; spf=fail; dkim=fail",
            {"mx.example"},
        )
        self.assertEqual(r["score"], 55)

    def test_body_ignored(self):
        r = analyze("From: a@example.com\n\nReply-To: b@example.net")
        self.assertEqual(r["reply_to"], [])

    def test_ipv6(self):
        r = analyze(
            "From: a@example.com\nReceived: from mail [IPv6:2001:db8::1]; Sat, 28 Nov 2026 12:00:00 +0000"
        )
        self.assertIn("2001:db8::1", r["indicators"])

    def test_invalid(self):
        with self.assertRaises(ValueError):
            analyze("not a header")

    def test_mixed_dkim(self):
        r = analyze(
            "From: a@example.com\nAuthentication-Results: mx; dkim=fail; dkim=pass",
            {"mx"},
        )
        self.assertEqual(r["score"], 0)


if __name__ == "__main__":
    unittest.main()
