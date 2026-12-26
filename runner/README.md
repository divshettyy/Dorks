# Dorks runner (automated mode)

One target in, only hits out. Local Python (stdlib only, no install):

```bash
python3 runner/dorks_runner.py --serve                        # web UI + /api/run on 127.0.0.1:8765
python3 runner/dorks_runner.py example.com --dry-run          # plan, no requests
python3 runner/dorks_runner.py <your-domain> --i-am-authorized
python3 runner/dorks_runner.py <your-domain> --i-am-authorized --format md --cache-dir .cache
```

- **Authorized use only:** live mode refuses without `--i-am-authorized`.
  Only recon domains you own or have explicit written permission to test.
- **Architecture honesty:** the static GitHub Pages site cannot scrape
  Google/Shodan (CORS, CAPTCHA, ToS), so Pages mode stays manual
  click/copy with no keys and no backend. This runner is the automated
  mode: official APIs / keyless public indexes only, run locally.
- **Keyless checks:** crt.sh (subdomains), Wayback CDX (archived URLs +
  sensitive filenames), urlscan search (scanned pages).
- **Optional keys (environment only, never committed/printed):**
  `SHODAN_API_KEY` (Shodan host search), `GITHUB_TOKEN` (GitHub code
  search). Missing key = that check is skipped and counted, not an error.
  Google Custom Search / Bing are deliberately not in the MVP (paid/quota
  keys); add as new `Check` entries the same way.
- **Output:** hits only, grouped by category with a plain-language
  "what it means" and noise level; one summary line
  `Found: X checks · No result: Y checks · Errors: Z · Skipped (no key): W`
  (`--show-empty` expands the rest). Export `--format md|json|csv`.
  Bounded parallelism (4 workers), per-engine timeout, one backoff retry
  on 429/5xx, per-engine error lines instead of silent failure, hit URLs
  deduped across checks, optional 24h cache (`--cache-dir`).
- **Tests:** `python3 tests/test_runner.py` — mocked HTTP, fictional
  `example.com`, zero live requests.

## Web UI (Pages + local runner)

`index.html` is the clean futuristic UI: one target input, one Go button,
check chips, authorization checkbox, progress bar with Cancel, hits-only
cards grouped with sensitive files first, noise dots, and one summary line
`Found: X checks · No result: Y checks · Errors: Z · Skipped (no key): W`
with an expandable no-result list. Export hits as Markdown/JSON/CSV.
Designed empty/loading/error states, responsive, keyboard/screen-reader
accessible, no third-party requests on load.

Architecture honesty: GitHub Pages is static, so pressing Go there shows a
designed error telling you to start the local runner. With
`python3 runner/dorks_runner.py --serve`, the same page is served on
127.0.0.1 and Go posts to `/api/run` (authorization required, selected
check ids validated, keys from environment only and never returned).
Manual Google/Shodan cheat-sheets work in both modes.
