"""Pages UI + local runner wiring: hits only, No result summary, no keys.

Mocked HTTP only, fictional example.com. Run: python3 tests/test_runner_ui.py
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runner"))
import dorks_runner as dr  # noqa: E402
from test_runner import ROUTES, fake_fetcher  # noqa: E402


class PayloadTests(unittest.TestCase):
    def test_counts_and_summary(self):
        results = dr.run("example.com", authorized=True,
                         fetcher=fake_fetcher(ROUTES), env={})
        p = dr.payload("example.com", results)
        self.assertEqual(p["counts"], {"found": 4, "no_result": 0,
                                       "errors": 0, "skipped": 2})
        self.assertEqual(p["summary"],
                         "Found: 4 checks · No result: 0 checks · "
                         "Errors: 0 · Skipped (no key): 2")
        # A check with no hits counts as No result, not as a hit card.
        empty = dr.run("example.com", authorized=True,
                       fetcher=fake_fetcher({"crt.sh": (200, [])}), env={},
                       checks=[c for c in dr.CHECKS
                               if c.id == "crtsh-subdomains"])
        self.assertEqual(dr.counts(empty)["no_result"], 1)
        self.assertEqual(dr.payload("example.com", empty)["results"][0]["hits"],
                         [])

    def test_payload_never_contains_keys(self):
        env = {"SHODAN_API_KEY": "test-shodan", "GITHUB_TOKEN": "test-gh"}
        results = dr.run("example.com", authorized=True,
                         fetcher=fake_fetcher(ROUTES), env=env)
        blob = json.dumps(dr.payload("example.com", results))
        self.assertNotIn("test-shodan", blob)
        self.assertNotIn("test-gh", blob)


class ServeTests(unittest.TestCase):
    def setUp(self):
        self.server = dr.make_server(0, fetcher=fake_fetcher(ROUTES), env={})
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _req(self, path, data=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_serves_ui_and_checks(self):
        code, body = self._req("/")
        self.assertEqual(code, 200)
        self.assertIn("only hits out", body)
        code, body = self._req("/api/checks")
        self.assertEqual(len(json.loads(body)["checks"]), len(dr.CHECKS))

    def test_run_requires_authorization_and_valid_target(self):
        code, _ = self._req("/api/run", {"target": "example.com"})
        self.assertEqual(code, 403)
        code, _ = self._req("/api/run", {"target": "https://example.com",
                                         "authorized": True})
        self.assertEqual(code, 400)
        code, _ = self._req("/api/run", {"target": "example.com",
                                         "authorized": True,
                                         "checks": ["nope"]})
        self.assertEqual(code, 400)

    def test_run_selected_checks_hits_only_payload(self):
        code, body = self._req("/api/run", {
            "target": "example.com", "authorized": True,
            "checks": ["crtsh-subdomains", "shodan-hosts"]})
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual(data["counts"]["found"], 1)
        self.assertEqual(data["counts"]["skipped"], 1)  # no Shodan key
        self.assertIn("No result: 0 checks", data["summary"])


class StaticUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "index.html").read_text(encoding="utf-8")

    def test_hits_only_and_no_result_summary_wiring(self):
        for needle in ('fetch("/api/run"', "AbortController",
                       'id="authorized"', 'id="target"', 'id="go"',
                       "No result: ", "results.filter(r=>r.hits",
                       "Show no-result", "Export ", "aria-live"):
            self.assertIn(needle, self.html)
        # Check chips mirror the runner's check ids exactly.
        for check in dr.CHECKS:
            self.assertIn(check.id, self.html)

    def test_no_third_party_requests_on_load(self):
        # No external scripts/styles/images/fonts; fetch only same-origin.
        self.assertNotRegex(self.html, r'<script[^>]+src=')
        self.assertNotRegex(self.html, r'<link[^>]+href="https?://')
        self.assertNotRegex(self.html, r'<img[^>]+src="https?://')
        for url in re.findall(r'fetch\("([^"]+)"', self.html):
            self.assertTrue(url.startswith("/"), url)
        # Manual pages stay linked; counts stay honest.
        self.assertIn('href="Google.html"', self.html)
        self.assertIn('href="Shodan.html"', self.html)
        self.assertIn("56 curated", self.html)
        self.assertNotIn("1000+", self.html)

    def test_inline_js_syntax(self):
        if not shutil.which("node"):
            self.skipTest("node not available")
        js = re.findall(r"<script>(.*?)</script>", self.html, re.S)
        self.assertEqual(len(js), 1)
        with tempfile.NamedTemporaryFile("w", suffix=".js",
                                         delete=False) as fh:
            fh.write(js[0])
            name = fh.name
        proc = subprocess.run(["node", "--check", name],
                              capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())


if __name__ == "__main__":
    unittest.main()
