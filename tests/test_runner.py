"""Runner tests — mocked HTTP only, fictional example.com, no live requests.
Run: python3 -m unittest tests.test_runner  (from repo root)
or:  python3 tests/test_runner.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
import dorks_runner as dr  # noqa: E402


def fake_fetcher(routes):
    calls = []

    def fetch(url, headers, timeout):
        calls.append((url, headers))
        for needle, (status, payload) in routes.items():
            if needle in url:
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                return status, body
        return 404, b"{}"

    fetch.calls = calls
    return fetch


ROUTES = {
    "crt.sh": (200, [{"name_value": "www.example.com\napi.example.com"},
                     {"name_value": "*.example.com"}, {"name_value": "other.test"}]),
    "web.archive.org": (200, [["original"],
                              ["https://example.com/old/.env"],
                              ["https://example.com/about"],
                              ["https://example.com/backup.sql"]]),
    "urlscan.io": (200, {"results": [
        {"page": {"title": "Example admin", "url": "https://example.com/admin"}}]}),
    "api.shodan.io": (200, {"matches": [
        {"ip_str": "192.0.2.10", "port": 443, "product": "nginx"}]}),
    "api.github.com": (200, {"items": [
        {"repository": {"full_name": "someone/example"}, "path": "config.txt",
         "html_url": "https://github.com/someone/example/blob/main/config.txt"}]}),
}


class RunnerTests(unittest.TestCase):
    def test_validate_target(self):
        self.assertEqual(dr.validate_target(" Example.COM. "), "example.com")
        for bad in ("https://example.com", "example.com/path", "a@b.com",
                    "localhost", "", "exa mple.com"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dr.validate_target(bad)

    def test_live_run_requires_authorization(self):
        with self.assertRaises(PermissionError):
            dr.run("example.com", fetcher=fake_fetcher(ROUTES), env={})

    def test_hits_only_and_summary(self):
        fetch = fake_fetcher(ROUTES)
        results = dr.run("example.com", authorized=True, fetcher=fetch, env={})
        by_id = {r.check.id: r for r in results}
        self.assertEqual([h["title"] for h in by_id["crtsh-subdomains"].hits],
                         ["api.example.com", "example.com", "www.example.com"])
        self.assertEqual(len(by_id["wayback-sensitive-files"].hits), 2)
        self.assertTrue(by_id["shodan-hosts"].skipped)  # no key -> skipped, not error
        self.assertTrue(by_id["github-code-mentions"].skipped)
        text = dr.render_text("example.com", results)
        self.assertIn("Found: 4 checks · No result: 0 checks · Errors: 0 · "
                      "Skipped (no key): 2", text)
        self.assertNotIn("Shodan API", text)  # empty/skipped hidden by default
        self.assertIn("Shodan API", dr.render_text("example.com", results, show_empty=True))
        # No key material in any requested URL when keys are absent.
        self.assertTrue(all("key=" not in u for u, _ in fetch.calls))

    def test_keyed_engines_use_env_and_dedupe(self):
        env = {"SHODAN_API_KEY": "test-shodan", "GITHUB_TOKEN": "test-gh"}
        results = dr.run("example.com", authorized=True,
                         fetcher=fake_fetcher(ROUTES), env=env)
        by_id = {r.check.id: r for r in results}
        self.assertEqual(by_id["shodan-hosts"].hits[0]["title"], "192.0.2.10:443 nginx")
        self.assertEqual(len(by_id["github-code-mentions"].hits), 1)
        rendered = dr.render_text("example.com", results) + dr.render_csv(results)
        self.assertNotIn("test-shodan", rendered)
        self.assertNotIn("test-gh", rendered)

    def test_engine_error_is_reported_not_silent_and_retries_429(self):
        calls = {"n": 0}

        def flaky(url, headers, timeout):
            calls["n"] += 1
            if "crt.sh" in url and calls["n"] == 1:
                return 429, b"{}"
            return fake_fetcher(ROUTES)(url, headers, timeout)

        check = [c for c in dr.CHECKS if c.id == "crtsh-subdomains"]
        # sleep injected via fetch_json default is real; keep retry count small
        results = dr.run("example.com", authorized=True, fetcher=flaky,
                         env={}, checks=check)
        self.assertTrue(results[0].hits)

        down = fake_fetcher({"crt.sh": (503, b"{}")})
        results = dr.run("example.com", authorized=True, fetcher=down,
                         env={}, checks=check)
        self.assertIn("HTTP 503", results[0].error)
        self.assertIn("Errors: 1", dr.summarise(results))

    def test_cache_avoids_second_fetch(self):
        fetch = fake_fetcher(ROUTES)
        with tempfile.TemporaryDirectory() as tmp:
            dr.run("example.com", authorized=True, fetcher=fetch, env={}, cache_dir=tmp)
            first = len(fetch.calls)
            dr.run("example.com", authorized=True, fetcher=fetch, env={}, cache_dir=tmp)
            self.assertEqual(len(fetch.calls), first)

    def test_exports(self):
        results = dr.run("example.com", authorized=True,
                         fetcher=fake_fetcher(ROUTES), env={})
        self.assertIn("# Recon report — example.com", dr.render_markdown("example.com", results))
        self.assertTrue(dr.render_csv(results).startswith("category,engine,noise,title,url"))


if __name__ == "__main__":
    unittest.main()
