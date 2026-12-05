# Extra dorks

Patterns that complement the live pages. Replace `example.com` with a domain you are authorized to test.
Use them for scoping and recon only; do not open or keep personal data you find.

## Google: vulnerability-prone parameters

Append `inurl:& site:example.com` where useful.

| Class | Query fragments |
|---|---|
| XSS | `inurl:q=` `inurl:s=` `inurl:search=` `inurl:query=` `inurl:keyword=` `inurl:lang=` |
| Open redirect | `inurl:url=` `inurl:return=` `inurl:next=` `inurl:redirect=` `inurl:redir=` `inurl:ret=` `inurl:page=` plus `inurl:http` |
| SQL injection | `inurl:id=` `inurl:pid=` `inurl:category=` `inurl:cat=` `inurl:action=` `inurl:sid=` `inurl:dir=` |
| SSRF | `inurl:http` `inurl:url=` `inurl:path=` `inurl:dest=` `inurl:html=` `inurl:data=` `inurl:domain=` |
| LFI / path | `inurl:include` `inurl:dir` `inurl:detail=` `inurl:file=` `inurl:folder=` `inurl:inc=` `inurl:doc=` `inurl:conf=` |
| Command execution | `inurl:cmd` `inurl:exec=` `inurl:query=` `inurl:code=` `inurl:run=` `inurl:read=` `inurl:ping=` |
| Sensitive params | `inurl:email=` `inurl:phone=` `inurl:password=` `inurl:secret=` |

Combine with `|` (OR) inside one query, or run them separately if Google truncates.

## Google: surfaces

```
site:example.com ext:php inurl:?                                   # scripts with parameters
site:example.com inurl:api | inurl:rest | inurl:v1 | inurl:v2 | inurl:v3
site:example.com inurl:apidocs | inurl:api-docs | inurl:swagger | inurl:api-explorer
site:example.com inurl:login | inurl:signin | intitle:login | intitle:signin
site:example.com inurl:test | inurl:dev | inurl:staging | inurl:sandbox | inurl:debug | inurl:internal | inurl:demo
site:example.com "choose file"                                     # upload endpoints
site:example.com intext:"confidential" | intext:"internal use only" | intext:"do not distribute"
site:example.com ext:log | ext:txt | ext:conf | ext:ini | ext:env | ext:bak | ext:old | ext:sql | ext:htaccess | ext:json
site:example.com "database error" | "SQL syntax" | "stack trace" | "unhandled exception" | "undefined index"
site:example.com inurl:/content/dam | inurl:/jcr:content | inurl:/libs/granite | inurl:/crx/de   # Adobe Experience Manager
```

## Google: directory listings ("index of")

```
intitle:"index of" "admin/config"
intitle:"index of" "system/config"
intitle:"index of" "/config/sql"
intitle:"index of" "/admin/backup"  | "/db_backups/"
intitle:"index of" "owncloud/config"
intitle:"index of" "symfony/config"
intitle:"index of" "proxy.pac"
intitle:"index of" "global.asa"
intitle:"index of" db.frm
```

Add `site:example.com` to keep results in scope.

## GitHub code search

Look for credentials that mention the target, filtering out obvious placeholders:

```
"example.com" API_KEY NOT sample NOT example NOT test NOT demo
"example.com" AUTH_TOKEN NOT sample NOT example NOT test NOT demo
"AWS_ACCESS_KEY_ID" "AWS_SECRET_ACCESS_KEY" NOT example NOT test
```

If you find a live secret, do not use it beyond a harmless "is this valid" check the vendor documents. Report
it to the owner or program.

## urlscan.io search

Every URL submitted to urlscan is indexed with its page content, so exposed files and tokens sometimes show up
there. Examples (syntax per urlscan's docs; check the current field names):

```
domain:example.com AND filename:.env
page.url:"/api/" AND status_code:200
```

## Crawling/archive helpers

`katana`, `gau`, `waybackurls` and urlscan together give you URL lists to filter. See the pipelines in
`pentest-toolkit/docs/recon-oneliners.md`. A separate repo, "One Million Dorks", holds a large raw list; use it
as input for automation rather than copy-pasting by hand.

## Credits

Vajranetra, Engr. Muhammad Usman, and the "interesting dorks", urlscan and GitHub-dork posts shared on
LinkedIn. Queries were not re-run for this document and Google
changes operator behavior often; remove any dork that stops returning useful results.
