import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cacheguard.dashboard import app, snapshot
from cacheguard.graph import analyze
from cacheguard.policies import parse
from cacheguard.reports import export
from cacheguard.storage import history, location

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test.txt"
        self.enterContext(patch.dict(os.environ, CACHEGUARD_HOME=tmp.name, CACHEGUARD_MODEL=""))
        self.connect = self.enterContext(patch("socket.socket.connect", side_effect=AssertionError))
        self.dns = self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError))

    def tearDown(self):
        self.connect.assert_not_called()
        self.dns.assert_not_called()

    def test_har(self):
        report = analyze(EXAMPLES / "demo.har")
        self.assertEqual(report["count"], 4)
        self.assertEqual([f["code"] for f in report["findings"]], ["cookie", "unspecified", "conflict"])
        self.assertEqual(history(), [report])
        self.assertEqual(json.loads(export(report, "json"))["id"], 1)

    def test_private(self):
        self.assertFalse(analyze(EXAMPLES / "headers.txt")["findings"])

    def test_directives_and_cache_override(self):
        self.path.write_text('Cache-Control: public, max-age=600, immutable, stale-while-revalidate=20\nCDN-Cache-Control: public\n')
        result = analyze(self.path, rules_only=True)
        self.assertEqual([f['code'] for f in result['findings']], ['override'])
        self.path.write_text('Cache-Control: max-age=oops, custom-extension=3\n')
        result = analyze(self.path, rules_only=True)
        self.assertEqual({f['code'] for f in result['findings']}, {'unknown', 'malformed'})

    def test_capture_context_and_cookie_limitation(self):
        har = self.path.with_suffix('.har')
        har.write_text(json.dumps({'log': {'entries': [{'request': {'url': 'https://example.test/SECRET'}, 'response': {'status': 200, 'content': {'mimeType': 'application/json; charset=utf-8'}, 'headers': []}}]}}))
        report = analyze(har, rules_only=True)
        self.assertEqual(report['findings'][0]['response'], {'status': 200, 'content_type': 'application/json'})
        self.assertIn('sanitized', report['limitations'][0])
        self.assertNotIn('SECRET', json.dumps(report))
        self.assertIn('<details>', export(report, 'html'))

    def test_secrets(self):
        self.path.write_text('Authorization: Bearer SECRET\nSet-Cookie: SECRET\nCache-Control: public, x="SECRET, private"\n\nSECRET')
        self.assertNotIn("SECRET", str(parse(self.path)))
        report = analyze(self.path)
        self.assertNotIn("SECRET", snapshot())
        self.assertNotIn(b"SECRET", location().read_bytes())
        self.assertNotIn("conflict", str(report["findings"]))

    def test_invalid(self):
        for content in ["", "bad data", "https://example.org/"]:
            self.path.write_text(content)
            with self.assertRaises(ValueError):
                analyze(self.path)
        self.assertFalse(history())

    def test_fallback(self):
        with patch.dict(os.environ, CACHEGUARD_MODEL="test"), patch.dict("sys.modules", {"langchain": None}):
            self.assertIn("unavailable", analyze(EXAMPLES / "demo.har")["mode"])

    def test_dashboard(self):
        report = analyze(EXAMPLES / "demo.har")
        def request(path, params=""):
            return b"".join(app(dict(HTTP_HOST="localhost", PATH_INFO=path, QUERY_STRING=params),
                                lambda status, headers: self.assertEqual(status, "200 OK"))).decode()
        for fmt in ["json", "html"]:
            self.assertEqual(request("/report-1." + fmt), export(report, fmt))
        view = request("/", "level=High")
        self.assertIn("Conflicting sharing directives", view)
        self.assertNotIn("Shared caching alongside", view)
        self.assertIn("report-1.json", snapshot())

    def test_escape(self):
        report = analyze(EXAMPLES / "demo.har")
        report["notes"]["cookie"] = "<script>alert(1)</script>"
        self.assertNotIn("<script>", export(report, "html"))
