#!/usr/bin/env python3
"""Dorks automated runner (MVP) — one target in, only hits out.

Local-only. Uses official APIs / keyless public indexes only; never scrapes
Google/Shodan result pages. Keyless: crt.sh, Wayback CDX, urlscan search.
Optional keys from environment only (never committed, never printed):
SHODAN_API_KEY, GITHUB_TOKEN. Live mode requires --i-am-authorized;
--dry-run prints the plan and makes no requests.
"""
import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SENSITIVE_EXT = (".env", ".bak", ".sql", ".zip", ".tar.gz", ".log", ".pem",
                 ".key", ".config", ".old", ".swp")
MAX_HITS = 20


@dataclass
class Check:
    id: str
    engine: str
    category: str
    meaning: str
    noise: str  # low | medium | high
    needs_key: str = ""  # env var name, "" = keyless


@dataclass
class Result:
    check: Check
    hits: list = field(default_factory=list)  # list of {title, url}
    error: str = ""
    skipped: str = ""


CHECKS = [
    Check("crtsh-subdomains", "crt.sh", "Subdomains",
          "Hostnames in public certificate logs — attack surface you may not know you expose.", "low"),
    Check("wayback-urls", "Wayback CDX", "Archived URLs",
          "URLs the Wayback Machine archived — old endpoints often still live.", "medium"),
    Check("wayback-sensitive-files", "Wayback CDX", "Sensitive files",
          "Archived backup/config/log-style filenames — check whether still reachable.", "low"),
    Check("urlscan-pages", "urlscan", "Scanned pages",
          "Pages of this domain submitted to urlscan — look for panels and staging hosts.", "medium"),
    Check("shodan-hosts", "Shodan API", "Exposed hosts",
          "Internet-facing hosts/services Shodan sees for this hostname.", "medium",
          needs_key="SHODAN_API_KEY"),
    Check("github-code-mentions", "GitHub code search", "Code mentions",
          "Public code mentioning the domain — look for leaked configs/endpoints (never secrets-hunting people).",
          "high", needs_key="GITHUB_TOKEN"),
]


def validate_target(raw):
    target = (raw or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.match(target):
        raise ValueError(
            f"Target must be a bare domain like example.com (no scheme/path/@), got {raw!r}")
    return target


def default_fetcher(url, headers, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": "dorks-runner/0.1", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read() if hasattr(e, "read") else b""


def fetch_json(fetcher, url, headers=None, timeout=15, retries=1, sleep=time.sleep):
    """GET JSON with one backoff retry on 429/5xx. Errors never echo keys/URLs with keys."""
    last = ""
    for attempt in range(retries + 1):
        status, body = fetcher(url, headers or {}, timeout)
        if status == 200:
            return json.loads(body.decode("utf-8", "replace"))
        last = f"HTTP {status}"
        if status not in (429, 500, 502, 503, 504) or attempt == retries:
            break
        sleep(1.5 * (attempt + 1))
    raise RuntimeError(last)


def _hits(pairs):
    seen, out = set(), []
    for title, url in pairs:
        url = (url or "").strip()
        if url and url not in seen:
            seen.add(url)
            out.append({"title": (title or url).strip()[:160], "url": url})
        if len(out) >= MAX_HITS:
            break
    return out


def run_check(check, target, fetcher, env):
    q = urllib.parse.quote
    try:
        if check.needs_key and not env.get(check.needs_key):
            return Result(check, skipped=f"no {check.needs_key} in environment")
        if check.id == "crtsh-subdomains":
            data = fetch_json(fetcher, f"https://crt.sh/?q=%25.{q(target)}&output=json")
            names = sorted({n.strip().lower().lstrip("*.")
                            for row in data for n in str(row.get("name_value", "")).splitlines()
                            if n.strip().lower().endswith(target)})
            return Result(check, _hits([(n, f"https://{n}") for n in names]))
        if check.id in ("wayback-urls", "wayback-sensitive-files"):
            data = fetch_json(fetcher,
                "https://web.archive.org/cdx/search/cdx"
                f"?url=*.{q(target)}&output=json&fl=original&collapse=urlkey&limit=500")
            urls = [row[0] for row in data[1:] if row] if isinstance(data, list) else []
            if check.id == "wayback-sensitive-files":
                urls = [u for u in urls
                        if urllib.parse.urlparse(u).path.lower().endswith(SENSITIVE_EXT)]
            return Result(check, _hits([(u, u) for u in urls]))
        if check.id == "urlscan-pages":
            data = fetch_json(fetcher,
                f"https://urlscan.io/api/v1/search/?q=domain%3A{q(target)}&size=50")
            return Result(check, _hits([
                (r.get("page", {}).get("title", ""), r.get("page", {}).get("url", ""))
                for r in data.get("results", [])]))
        if check.id == "shodan-hosts":
            data = fetch_json(fetcher,
                "https://api.shodan.io/shodan/host/search"
                f"?key={q(env['SHODAN_API_KEY'])}&query=hostname%3A{q(target)}")
            return Result(check, _hits([
                (f"{m.get('ip_str','')}:{m.get('port','')} {m.get('product','')}".strip(),
                 f"https://www.shodan.io/host/{m.get('ip_str','')}")
                for m in data.get("matches", [])]))
        if check.id == "github-code-mentions":
            data = fetch_json(fetcher,
                f"https://api.github.com/search/code?q={q(target)}&per_page=20",
                headers={"Authorization": f"Bearer {env['GITHUB_TOKEN']}",
                         "Accept": "application/vnd.github+json"})
            return Result(check, _hits([
                (f"{i.get('repository',{}).get('full_name','')} {i.get('path','')}",
                 i.get("html_url", "")) for i in data.get("items", [])]))
        return Result(check, error="unknown check")
    except Exception as e:  # per-engine error state, never silent, never a key
        return Result(check, error=f"{type(e).__name__}: {e}"[:200])


def run(target, *, authorized=False, fetcher=default_fetcher, env=None,
        checks=CHECKS, workers=4, cache_dir=None, cache_ttl=86400, now=time.time):
    target = validate_target(target)
    if not authorized:
        raise PermissionError(
            "Live run refused: confirm scope/authorization first "
            "(CLI: --i-am-authorized; only test domains you own or may test).")
    env = os.environ if env is None else env
    cache = Path(cache_dir) if cache_dir else None
    if cache:
        cache.mkdir(parents=True, exist_ok=True)

    def one(check):
        key = hashlib.sha256(f"{target}|{check.id}".encode()).hexdigest()
        path = cache / f"{key}.json" if cache else None
        if path and path.exists() and now() - path.stat().st_mtime < cache_ttl:
            d = json.loads(path.read_text())
            return Result(check, d["hits"], d["error"], d["skipped"])
        result = run_check(check, target, fetcher, env)
        if path and not result.error:
            path.write_text(json.dumps(
                {"hits": result.hits, "error": result.error, "skipped": result.skipped}))
        return result

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(checks)))) as pool:
        results = list(pool.map(one, checks))
    # Dedupe hit URLs across checks; specific checks win over generic ones
    # (a sensitive-file hit must not be swallowed by the generic URL list).
    priority = {"wayback-sensitive-files": 0, "crtsh-subdomains": 1}
    seen = set()
    for r in sorted(results, key=lambda r: priority.get(r.check.id, 2)):
        r.hits = [h for h in r.hits if not (h["url"] in seen or seen.add(h["url"]))]
    return results


def counts(results):
    return {"found": sum(1 for r in results if r.hits),
            "no_result": sum(1 for r in results
                             if not r.hits and not r.error and not r.skipped),
            "errors": sum(1 for r in results if r.error),
            "skipped": sum(1 for r in results if r.skipped)}


def payload(target, results):
    """JSON shape the web UI renders: hits-only cards + No result summary.
    Keys never appear here -- only check metadata, hits, error/skipped text."""
    return {"target": target, "summary": summarise(results),
            "counts": counts(results),
            "results": [{"check": asdict(r.check), "hits": r.hits,
                         "error": r.error, "skipped": r.skipped}
                        for r in results]}


def summarise(results):
    found = sum(1 for r in results if r.hits)
    empty = sum(1 for r in results if not r.hits and not r.error and not r.skipped)
    errors = sum(1 for r in results if r.error)
    skipped = sum(1 for r in results if r.skipped)
    return (f"Found: {found} checks · No result: {empty} checks · "
            f"Errors: {errors} · Skipped (no key): {skipped}")


def render_text(target, results, show_empty=False):
    lines = [f"Dorks runner — {target}", ""]
    for r in results:
        if r.hits:
            lines += [f"[{r.check.noise} noise] {r.check.category} · {r.check.engine} "
                      f"— {len(r.hits)} hit(s)", f"  What it means: {r.check.meaning}"]
            lines += [f"  - {h['title']}  {h['url']}" for h in r.hits]
            lines.append("")
        elif r.error:
            lines.append(f"! {r.check.engine}: {r.error}")
        elif show_empty:
            lines.append(f"· {r.check.engine} ({r.check.category}): "
                         f"{r.skipped or 'no result'}")
    lines.append(summarise(results))
    return "\n".join(lines)


def render_markdown(target, results):
    lines = [f"# Recon report — {target}", "", summarise(results), ""]
    for r in results:
        if r.hits:
            lines += [f"## {r.check.category} ({r.check.engine})", r.check.meaning, ""]
            lines += [f"- [{h['title']}]({h['url']})" for h in r.hits] + [""]
    return "\n".join(lines)


def render_csv(results):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["category", "engine", "noise", "title", "url"])
    for r in results:
        for h in r.hits:
            w.writerow([r.check.category, r.check.engine, r.check.noise, h["title"], h["url"]])
    return buf.getvalue()



def make_server(port=8765, fetcher=default_fetcher, env=None):
    """Localhost-only UI server: serves ../index.html and POST /api/run.

    This is the automated mode the Pages UI wires to. Pages itself stays
    static (no keys, no backend); here keys come from the environment and
    are never returned. Binds 127.0.0.1 only.
    """
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    index = Path(__file__).resolve().parents[1] / "index.html"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                body = index.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/checks":
                self._json(200, {"checks": [asdict(c) for c in CHECKS]})
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/api/run":
                return self._json(404, {"error": "not found"})
            try:
                length = min(int(self.headers.get("Content-Length") or 0), 65536)
                data = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, TypeError):
                return self._json(400, {"error": "invalid JSON body"})
            if data.get("authorized") is not True:
                return self._json(403, {"error": "confirm scope/authorization "
                                        "first (authorized: true)"})
            wanted = data.get("checks") or [c.id for c in CHECKS]
            checks = [c for c in CHECKS if c.id in wanted]
            if len(checks) != len(set(wanted)):
                return self._json(400, {"error": "unknown check id"})
            try:
                target = validate_target(data.get("target") or "")
                results = run(target, authorized=True, fetcher=fetcher,
                              env=env, checks=checks)
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            self._json(200, payload(target, results))

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(port=8765):
    server = make_server(port)
    print(f"Dorks runner UI at http://127.0.0.1:{port}/ (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="dorks-runner",
                                description="One target in, only hits out (official APIs / keyless indexes).")
    p.add_argument("target", nargs="?", help="Bare domain, e.g. example.com")
    p.add_argument("--serve", action="store_true",
                   help="Serve the web UI + /api/run on 127.0.0.1 (automated mode)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Attest you own / have written permission to recon this target")
    p.add_argument("--dry-run", action="store_true", help="Print the plan; make no requests")
    p.add_argument("--show-empty", action="store_true", help="Also list no-result/skipped checks")
    p.add_argument("--format", choices=("text", "md", "json", "csv"), default="text")
    p.add_argument("--cache-dir", help="Cache results per target+check (24h TTL)")
    p.add_argument("--workers", type=int, default=4)
    args = p.parse_args(argv)
    if args.serve:
        return serve(args.port)
    if not args.target:
        p.error("target is required unless --serve")
    try:
        target = validate_target(args.target)
    except ValueError as e:
        p.error(str(e))
    if args.dry_run:
        print(f"Plan for {target} (no requests made):")
        for c in CHECKS:
            print(f"  {c.engine:20} {c.category}"
                  + (f"  [needs {c.needs_key}]" if c.needs_key else "  [keyless]"))
        return 0
    if not args.i_am_authorized:
        print("Refused: pass --i-am-authorized only for domains you own or "
              "have explicit permission to test.", file=sys.stderr)
        return 2
    results = run(target, authorized=True, cache_dir=args.cache_dir, workers=args.workers)
    if args.format == "json":
        print(json.dumps(payload(target, results), indent=2))
    elif args.format == "md":
        print(render_markdown(target, results))
    elif args.format == "csv":
        print(render_csv(results), end="")
    else:
        print(render_text(target, results, show_empty=args.show_empty))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
