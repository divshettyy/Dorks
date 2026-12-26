# Changelog

All notable changes to this project are documented here.

## Unreleased

- Pages UI rebuilt clean/futuristic: one target, Go/Cancel, check chips,
  authorization gate, progress, hits-only cards (sensitive files first),
  `Found: X checks · No result: Y checks · Errors: Z · Skipped (no key): W`
  summary with expandable no-result list, Markdown/JSON/CSV export, designed
  empty/loading/error states. No third-party requests on load.
- Runner `--serve` mode: localhost-only UI server (`GET /`, `GET /api/checks`,
  `POST /api/run` with authorization + check-id validation); payload counts
  shared with CLI JSON. 8 new UI/wiring tests (mocked, example.com).

## 2026-11-20

### Added
- `CHANGELOG.md` to track changes over time.

### Verified
- GitHub Pages is live and serving from the `main` branch root at https://divshettyy.github.io/Dorks/.
- Accessibility basics confirmed across `index.html`, `Google.html`, and `Shodan.html`: each page declares `lang="en"`, a descriptive `<title>`, a UTF-8 charset, and a responsive viewport. No images are missing `alt` text.
- The inline JavaScript powering the search filter and copy-to-clipboard buttons on the Google and Shodan pages was syntax-checked and passes cleanly.

## Earlier

- Overhauled the README with badges and full dork category lists.
- Rebuilt the landing page (`index.html`) with a hero section and card navigation.
- Redesigned `Shodan.html` with a dark theme, a categorized dork grid, a search filter, and copy buttons.
- Added copy-to-clipboard buttons to every dork card on `Google.html`.
- Set the repository description and topics for discoverability.
