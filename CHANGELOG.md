# Changelog

All notable changes to this project are documented here.

## 2026-12-05

### Added
- `EXTRA-DORKS.md`: parameter-class Google dorks, surface and index-of dorks, GitHub code-search patterns and urlscan queries.
- `Google.html`: now also loads the fenced Google dorks from `EXTRA-DORKS.md` (surfaces, index-of) after the TakSec list, with the same domain substitution, filter and copy button. The parameter-class table is not loaded (it is query fragments, not full dorks). Parsing logic checked offline against the real file (19 dorks) and the page script parses; not tested in a live browser.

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
