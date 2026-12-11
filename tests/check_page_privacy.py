"""Verify public pages render without sending requests to third parties."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def main():
    root = Path(__file__).resolve().parents[1]
    handler = partial(SimpleHTTPRequestHandler, directory=str(root))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                for name in ("index.html", "Google.html", "Shodan.html"):
                    page = browser.new_page()
                    external = []

                    def check_origin(route):
                        if urlsplit(route.request.url).netloc == urlsplit(origin).netloc:
                            route.continue_()
                        else:
                            external.append(route.request.url)
                            route.abort()

                    page.route("**/*", check_origin)
                    page.goto(f"{origin}/{name}", wait_until="networkidle")
                    expect(page.locator("body")).to_be_visible()
                    assert not external, (name, external)
                    page.close()
                browser.close()
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
