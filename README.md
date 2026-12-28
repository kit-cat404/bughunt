# bh.py — Bug Hunter Lite Toolkit

[![CI](https://github.com/kit-cat404/bughunt/actions/workflows/ci.yml/badge.svg)](https://github.com/kit-cat404/bughunt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/kit-cat404/bughunt?display_name=tag)](https://github.com/kit-cat404/bughunt/releases)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#why-another-recon-tool)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**One Python file. 32 modules. From passive subdomain discovery to a SARIF report — no Docker, no Go binaries, no `pip install`.**

`bh.py` is a zero-dependency recon toolkit for bug bounty programs and authorized
pentests. Drop it on any box with Python 3.9+ and run the full pipeline, a single
module, or a diff-aware monitor on a schedule.

## Quick start

```bash
# one-shot pipeline: recon + urls + secrets + offline JWT audit
curl -fsSLO https://raw.githubusercontent.com/kit-cat404/bughunt/main/bh.py
python bh.py all -d example.com

# full active pipeline (crawl, takeover, cors, fuzz, graphql, api, api-probe,
# cache, backups, origin, sourcemaps, headers, redirects, exposure, wellknown, dns, oidc)
python bh.py all -d example.com --active

# prioritized P1/P2/P3 work list + self-contained HTML/PDF/SARIF report (offline, from a run dir)
python bh.py triage -d example.com
python bh.py export -d example.com --format html,pdf,md,sarif

# diff-aware monitoring: first cycle = baseline, later cycles alert only on NEW findings
python bh.py watch -d example.com --root ./bh_runs --iterations 0 --interval 3600 --fail-on-new
```

Or run it in GitHub Actions — no VPS, cached state between runs, SARIF in code scanning:

```yaml
- uses: kit-cat404/bughunt-action@v1
  with:
    domain: example.com
    mode: watch          # or: scan
    fail-on-new: true
```

**Modules at a glance**

| Area | Modules |
|---|---|
| Recon & surface | `recon` · `urls` · `crawl` · `dirs` · `params` |
| Secrets & JS | `secrets` · `jwt` · `sourcemaps` |
| Active checks | `fuzz` · `cors` · `takeover` · `graphql` · `api` · `api-probe` · `cache` · `authz` · `origin` · `backups` |
| Posture audits | `headers` · `redirects` · `exposure` · `wellknown` · `dns` · `oidc` |
| Workflow | `all` · `diff` · `history` · `watch` · `export` · `ingest` · `triage` · `config` |

**Companion tools:** [`bughunt-action`](https://github.com/kit-cat404/bughunt-action) (GitHub Action) ·
[`keycheck`](https://github.com/kit-cat404/keycheck) (prove which leaked keys are actually live) ·
[`scopekit`](https://github.com/kit-cat404/scopekit) (scope guard + change detector — exports straight to `bh.py --scope`)

Jump to: [Commands](#commands) · [Usage](#usage) · [Scope & rate limiting](#scope-filtering--rate-limiting) · [Export](#export-export) · [Continuous monitoring](#continuous-monitoring-watch) · [How detection works](#how-detection-works) · [Notes and limits](#notes-and-limits) · [Legal](#legal)

<details>
<summary><b>Pipeline diagram</b> — what <code>all --active</code> chains together (click to expand)</summary>

```
passive subdomain enum → DNS resolve → live probe → tech fingerprint
      → security header audit → URL harvest (archive + live HTML)
      → parameter/file triage → JS secret hunt → offline JWT audit
      → param fuzz / hidden params / CORS / takeover / GraphQL / OpenAPI
      → source map exposure + embedded-source secret scan
      → HTTP security header / CSP / HSTS / cookie-flag / cache-policy audit
      → redirect chain audit (hop-by-hop) + open-redirect param probes
      → sensitive file exposure audit (.env/.git/backups/actuator, content-validated)
      → well-known & config file audit (robots/sitemap/security.txt/app-link manifests)
      → same-origin crawl → API live probe → cache poison/deception → authz diff
      → CDN origin discovery → backup mutation scan
      → report → diff vs baseline → multi-run history → scheduled watch (+ webhook alerts)
      → export (HTML/PDF/SARIF report, checklist.md, findings.csv)
      → nuclei/httpx ingest → triage queue (P1/P2/P3 prioritized work list)
```

</details>

## Why another recon tool?

Because most of them need Docker, Go, 20 binaries and a config file. `bh.py` is a single
file you can `scp` to a clean VPS and run immediately — useful when your access is a shell
and nothing else.

What it does differently:

- **Wildcard DNS filtering** — resolves a random label first, so wildcard A records don't
  produce hundreds of fake "subdomains".
- **Soft-404 detection** — baselines a random path, so a 200-response catch-all doesn't
  produce hundreds of fake "directories".
- **Source fallback chain** — Wayback throttles with 429 aggressively; it retries with
  backoff then falls back to CommonCrawl, OTX and urlscan.
- **Live HTML asset discovery** — when archives are empty or throttled (fresh Next.js/SPA
  deploys), it crawls the live homepage + `robots.txt`, follows `Disallow` pages and extracts
  `<script src>`, `<link href>` and same-domain links — so `secrets` can find JS chunks that
  were never archived.
- **WAF-aware dir brute** — soft-404 baseline, bot-challenge detection (body + headers),
  `x-vercel-mitigated: deny` filtering, redirect-chain reporting and adaptive backoff/retry
  when challenges spike.
- **Security header audit** — every live host is checked for CSP, X-Frame-Options, nosniff,
  Referrer-Policy, HSTS and Permissions-Policy; missing headers land in the report.
- **Active checks with proof** — `fuzz` sends unique markers and reports raw XSS reflection,
  SQL error strings, open redirects and `/etc/passwd` traversal; per-param CRLF/header-injection
  and IDOR-mutation probes plus `OPTIONS`/`TRACE` method probes (XST, advertised unsafe verbs);
  `cors` proves origin reflection/null-origin/credentials; `takeover` follows the CNAME chain
  over DNS-over-HTTPS and matches dangling-provider fingerprints.
- **Pipe-friendly output** — `--json` streams NDJSON findings on stdout (logs go to stderr)
  and `--quiet` drops banners/summary so `bh.py ... --json --quiet | jq` is clean.
- **Authenticated testing** — `-H 'Name: value'` (repeatable), `-b 'cookie=value'` and
  `--user-agent` attach per-session credentials. They are sent **only to the target host(s)**
  and never to archive/DoH third parties, and values are never written to logs or output files.
- **Config file + profiles** — `~/.bh/config.json` (or `--config PATH` / `$BH_CONFIG`) holds
  defaults and named profiles (`--profile bugcrowd`); CLI flags always override.
- **Opt-in body fuzzing** — `--post-json '{"q":"x"}'` (or `@file.json`) and `--post-form "a=1"`
  fuzz JSON/form bodies with the same marker/SQL/traversal/redirect probes; requires `-u`.
- **GraphQL probing** — discovers candidate endpoints (`/graphql`, `/graphiql`, `/api/graphql`…),
  confirms GraphQL via `{__typename}`, detects GraphiQL/Playground IDEs, field suggestions,
  GET query execution, array batching, introspection (POST with GET fallback) and safe
  no-required-arg root-query probes. Never sends mutations. Full schema saved to
  `graphql_schemas.json`; suspicious mutation names surfaced in the report.
- **OpenAPI / Swagger discovery** — `bh.py api -u URL` / `-d DOMAIN` probes common spec paths
  (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/v2/api-docs`, `/api-docs`, `.yaml`
  variants…) and API-docs UI pages (Swagger UI, ReDoc, Rapidoc, Scalar), follows spec URLs
  referenced by those pages, parses JSON or YAML specs, extracts endpoints, parameters and auth
  schemes, and flags sensitive-looking operations (`admin`, `internal`, `token`, `export`…) with
  no declared auth. Only GET requests to spec/docs pages — API operations are never called.
- **Offline JWT audit** — `bh.py jwt` decodes JSON Web Tokens found in cached `secrets.json`,
  `--token` or `--file` (no target requests), flags `alg=none`/unsigned tokens, missing, expired
  or over-long lifetimes, `kid`/`jku`/`x5u`/`jwk` headers, readable privileged claims and PII
  claim names, and dictionary-cracks weak HMAC (HS256/384/512) signing secrets offline. Raw
  tokens are never written to outputs — only an id/hash, short hint, metadata and bounded claims.
- **Source map exposure audit** — `bh.py sourcemaps` collects in-scope JS/map URLs from cached
  `urls.json` + live HTML (or checks a single `-u` JS/map URL) and finds each map through the
  `SourceMap` / `X-SourceMap` response headers, `//# sourceMappingURL=` / `/*# sourceMappingURL= */`
  directives (including inline `data:` URIs), or by guessing `<js>.map` (`--no-guess` disables).
  Version-3 maps (including `sections` index maps) are parsed for source paths and embedded
  `sourcesContent`, which is scanned with the 26 secret regexes: a reachable map is source
  disclosure, embedded original source is a medium finding, and secrets inside it are high
  findings (JWT values are redacted in outputs). Only GET requests to JS/map URLs.
- **Security header & cookie audit** — `bh.py headers` audits response headers and cookie
  attributes with a read-only GET: `-u URL` checks one page, `-d domain` walks live hosts from
  `hosts.json` + live discovery (fallback `https://domain/` + `https://www.domain/`, capped by
  `--max-urls`). Flags missing/weak CSP (`'unsafe-inline'`, `'unsafe-eval'`, wildcards,
  report-only), missing/short HSTS, missing `X-Frame-Options` (unless CSP `frame-ancestors`
  covers it), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, version/banner
  disclosure (`Server`, `X-Powered-By`, …), and cookie `Secure`/`HttpOnly`/`SameSite`/prefix
  issues (`__Host-`/`__Secure-`). Cookies with sensitive-sounding names are bumped to medium;
  **cookie values are never stored** — only name and attributes. Duplicate CSP headers are all
  evaluated (a weakness is only flagged when every policy allows it). Cache responses are
  analyzed too: `Cache-Control`/`Age`/`X-Cache`/`CF-Cache-Status`/`Vary` are parsed into a
  `cache` block, and a shared-cache hit on a sensitive path (`/account`, `/api/`, `/order`…)
  with `Set-Cookie` becomes a high `cache-auth-shared` finding.
- **Redirect chain & open-redirect audit** — `bh.py redirects` traces each candidate URL
  hop-by-hop with **no auto-follow** (`-u URL` or `-d domain`, read-only GET): every
  301/302/303/307/308 `Location` is resolved and recorded, chains stop at loops, `--max-hops`
  (default 10), non-HTTP schemes (`javascript:`/`data:`/`vbscript:`), challenge pages or transport
  errors, and a redirect that leaves the target's registrable domain is **recorded but never
  requested** (`stopped: external`). Flags HTTPS→HTTP downgrade hops (medium), dangerous non-HTTP
  `Location` schemes (low), loops, long chains (>5 hops), truncation, HTML meta-refresh, external
  JS `location` redirects and info-level off-scope hops. It also probes up to 5 redirect-ish or
  URL-valued query parameters (or `--no-probe` to skip) with a reserved `bhro<hex>.example`
  payload that is never fetched; reflection in the `Location` header, meta refresh or JS redirect
  becomes a high `redirect-open-param` finding (ref `redirect:param:<name>`).
- **Sensitive file exposure audit** — `bh.py exposure` probes well-known sensitive paths on each
  base origin (`-u URL` or `-d domain` via `hosts.json` + live discovery, `--max-urls` cap) with
  **content validation**, not just status codes: `.env` needs several `KEY=value` lines,
  `.git/HEAD` needs `ref: refs/…` or a SHA, `package.json`/`composer.json` must parse as JSON,
  `phpinfo()`, Spring Actuator (`/actuator`, `/actuator/env`, `/actuator/mappings`),
  `server-status`/`server-info`, Prometheus `/metrics`, Go `debug/pprof/`, and backup
  `.sql`/`.zip`/`.bak` files are matched by content (weak validators also require a soft-404
  baseline mismatch). A `.env` containing secret-looking keys is escalated to **critical**.
  401/403 are not counted as hits; bot-challenge pages skip the base.
- **Well-known & config file audit** — `bh.py wellknown` fetches `robots.txt`, `sitemap.xml`,
  `.well-known/security.txt`, `.well-known/change-password`, `host-meta`,
  `assetlinks.json`, `apple-app-site-association` and `manifest.json` on each base origin and
  **analyzes** them: robots `Disallow` rules naming sensitive paths, sitemap plain-`http` or
  off-host `<loc>` entries, security.txt expiry/contact gaps, reachable change-password
  endpoints, Android/iOS app-link statements and web-manifest inventory. Dual-path targets
  (AASA) are deduplicated per base.
- **DNS record audit over DoH** — `bh.py dns -d target.com` queries the apex (`A`, `AAAA`,
  `NS`, `MX`, `TXT`, `CNAME`, `SOA`, `CAA`, `DS`) plus `_dmarc`/`_mta-sts`/`_smtp._tls` policy
  TXTs and common DKIM selectors through public DoH (no raw-DNS dependency), probes a random
  label for wildcard DNS, then resolves every NS/MX target to catch **dangling delegations**.
  Findings: missing/multiple/`+all` SPF, missing/`p=none` DMARC, DKIM selector inventory,
  missing CAA/MTA-STS/TLS-RPT, single nameserver, dangling NS/MX, wildcard. Transport failures
  suppress "record missing" verdicts so a dead resolver never fabricates findings.
- **OIDC discovery audit** — `bh.py oidc -u URL` probes `/.well-known/openid-configuration`
  on origin + path-segment issuer candidates (or `origin`/`www`/`auth`/`oauth` for `-d`),
  inventories all endpoints/grant/response types, and audits the JWKS: issuer mismatch,
  plain-`http` endpoints, missing PKCE (S256), implicit/hybrid token response types,
  unauthenticated dynamic registration, empty/symmetric (`oct`)/`alg=none`/weak-RSA/
  kid-less JWKS and unreachable `jwks_uri`.
- **Live OpenAPI endpoint probe** — `bh.py api-probe` reads sensitive endpoints from `api.json`
  and probes them read-only: GET endpoints get an unauthenticated request (`no_custom` — your
  `-H`/`-b` headers are deliberately ignored) and, when custom headers are configured, an
  authorized comparison request. Write methods (POST/PUT/PATCH/DELETE) are never called — only
  `OPTIONS` (`write-skipped`). A 2xx non-HTML/JSON response without credentials becomes
  `api-unauth-accessible` (high when the spec declares auth or the path/operation looks
  high-risk, else medium). Results merge into `api_probe.json`.
- **Cache poisoning & deception probes** — `bh.py cache` uses cache-buster URLs to test six
  unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Host`,
  `X-Original-URL`, `X-Rewrite-URL`): a unique token reflected on the poisoned request and
  still present on a follow-up request for the same cache-buster is `cache-poisoning` (high if
  it lands in `Location`/CSP/HSTS, else medium); reflection only on the direct response is
  low `cache-unkeyed-reflection`. Path-confusion variants (`/path/<tok>.css`, `/path;<tok>.js`)
  that serve the same body as a sensitive, non-`no-store` page become `cache-deception`
  (medium); `--no-deception` skips those.
- **Two-session authorization differential** — `bh.py authz -u URL --auth-a ... --auth-b ...`
  (or `--urls-file`, cached `urls.json`) replays candidate URLs once with session A and once
  with session B (`no_custom`, no redirects) and compares status/hash/length/body similarity.
  Object-ID URLs readable by both sessions are `authz-bola-candidate` candidates (medium when
  the bodies match, low otherwise); non-ID responses that differ by session are informational
  `authz-session-differential`; one session denied while the other succeeds is
  `authz-access-asymmetry` (low). Bodies and header values (cookies/tokens) are never stored.
- **CDN / origin discovery** — `bh.py origin -d domain` collects IP candidates over DoH
  (apex A/AAAA, CNAME, MX hosts, SPF ip4/ip6/include hosts) plus cached `hosts.json` IPs,
  detects the CDN from headers and CNAME suffixes, then probes primary public IPs with
  `Host: domain` over HTTP and HTTPS and compares each answer with the CDN baseline
  (body hash/similarity, title, redirect-to-domain). A non-CDN answer matching the baseline
  while the public edge is behind a CDN is `origin-direct-access` (medium). `--no-probe` does
  DNS/CDN analysis only; `--probe-aux` also probes SPF/MX-derived IPs; `--max-ips` caps probes
  (default 20).
- **Backup mutation scan** — `bh.py backups` mutates source URLs (`.php`, `.js`, `.env`, docs…)
  into classic backup names (`.bak`, `.old`, `.orig`, `~`, `.save`, `.swp`, `.tmp`, `.backup`,
  plus stem `.bak/.old/.zip/.tar.gz` and vim `.name.swp`) and probes each with read-only GET
  (`--max-urls` default 20 sources, `--max-candidates` default 250). Soft-404 baselines,
  source-body hash and challenge pages are filtered out, and only validated content is
  reported: code, env, SQL dump, zip, config/JSON, secret-looking text. Hits become
  `backup-file` (critical env with secret keys, high for env/sql/zip/secret-bearing
  code/config, medium otherwise) with redacted snippets.
- **Bounded same-origin crawl** — `bh.py crawl` performs a bounded same-domain BFS (fetch
  `robots.txt` + up to 4 sitemaps, then HTML pages) starting from `-u URL` or `-d domain`
  (https/http roots + cached URLs), default `--max-pages 30`, `--max-depth 2`. Static assets
  and destructive-looking URLs (logout/delete/remove/unsubscribe) are never fetched as pages,
  though assets stay in the discovered URL set, and off-domain links are dropped. Discovered
  URLs merge into `urls.json` (re-triaged: params/files/keywords/js_files) for `secrets`,
  `api`, `api-probe`, `authz`, `backups`, etc.; the crawl record is saved to `crawl.json`.
- **Retest diff mode** — `bh.py diff --old <prev> --new <cur>` compares two output directories
  and highlights **new** and **resolved** findings/modules, writes `diff.md` + `diff.json`, and
  `--fail-on-new` exits 2 when new medium/high/critical findings appear (CI-friendly).
- **Hidden parameter discovery** — `bh.py params -u URL` baselines the response twice, sends two
  random-parameter controls, then tests common parameter names (or `-w wordlist`): status change,
  length delta beyond control spread, body-hash change against a stable control, or marker
  reflection. Accepted params get a raw-XSS follow-up, and `--probe` runs the full
  reflection/SQL/redirect/traversal probes on accepted params.
- **Multi-run history** — `bh.py history --root ./bh_runs` (or `--runs a b c`) builds a timeline
  across runs: new/resolved findings per run, findings still open with first-seen run and age,
  skipped modules carried over instead of falsely resolved, `history.md` + `history.json`.
- **Continuous monitoring** — `bh.py watch -d target.com --root ./bh_runs` runs pipeline cycles
  into timestamped run dirs, diffs each cycle against the accumulated state, writes the history
  report automatically, and `--fail-on-new` exits 2 on new medium/high/critical findings. The
  baseline-seeding cycle never fails. A scheduled GitHub Actions workflow is included. With
  `--webhook URL`, any cycle with new findings also POSTs a compact JSON alert (Discord webhook
  URLs automatically get Discord's `content` format) — the alert bypasses the scope gate and
  request budget, and custom target headers are never sent to the webhook host.
- **Self-contained export** — `bh.py export --dir ./bh_out/target.com` turns any run directory
  into a print-ready `report.html` (inline CSS/JS: severity cards, search, interactive finding
  checklist, print styles), a native dependency-free `report.pdf`, `checklist.md`,
  formula-safe `findings.csv`, SARIF 2.1.0 `report.sarif` and `export.json`. Every finding gets
  an ID (`F-001`…), a manual verification hint, and a 5-step checklist. No new requests to the
  target.
- **nuclei/httpx ingest** — `bh.py ingest --dir ./bh_out/target.com --nuclei hits.jsonl
  --httpx pro.json` imports external scanner output (offline): nuclei/httpx JSON(ND) lines are
  parsed into the run dir's `nuclei.json`/`httpx.json`, merged by key with any existing rows,
  and `report.md` is regenerated with `## Imported Nuclei Findings` / `## Imported httpx Probes`
  sections — imported hits then flow into `diff`, `history`, `watch`, `export` and `triage`
  like native findings.
- **Triage queue** — `bh.py triage --dir ./bh_out/target.com` turns any run into a prioritized
  P1/P2/P3 work queue (fully offline): deterministic score = severity weight (crit 100 / high 80 /
  med 50 / low 20 / info 5) + exploitability boost (env/.git/takeover +20, secrets/JWT +15,
  SQLi/RCE/SSTI/traversal/IDOR/auth-bypass +12, XSS/open-redirect/host-header/CORS +8), clamped
  0–100. Writes `triage.json` (stable `T-NNN` ids) + `triage.md` checkbox sections grouped by
  priority.
- **Scope & rate controls** — `--scope FILE` (host/domain/`*.domain`/URL-prefix allowlist, one per
  line, `#` comments), `--exclude REGEX`, `--rps N` global pacing and `--max-requests N` request
  budget on every command. OSINT sources and DoH bypass the scope gate (they never talk to the
  target) but still count against the budget; HTTP 429/503 responses honor `Retry-After`
  (capped at 60s), and `--retries N` retries transient transport failures (reset, timeout,
  refused, DNS) per request with capped exponential backoff.
- **Cumulative report** — run `recon`, then `urls`, then `dirs` into the same output dir and
  every section lands in one `report.md`.
- **Readable terminal UI** — colored header, boxed section banners, TTY-only progress bar and
  a summary box per command; automatically plain text when piped or logged.

## Install

```bash
git clone https://github.com/kit-cat404/bughunt.git
cd bughunt
python bh.py --help
```

Requirements: Python 3.9+ and network access. That's it.

**Quick start (no clone):**

```bash
curl -O https://raw.githubusercontent.com/kit-cat404/bughunt/main/bh.py
python bh.py recon -d target.com
```

## Commands

| Command   | What it does |
|-----------|--------------|
| `recon`   | 6 passive sources → DNS resolve → live probe → tech fingerprint → missing security-header audit |
| `urls`    | Harvest from Wayback (retry/backoff), CommonCrawl, OTX url_list, urlscan **plus live HTML** (scripts/links/robots/sitemap) → triage params, sensitive files, keywords |
| `secrets` | Fetch JS bundles (from `urls.json`, live HTML discovery, or archive fallback) → 26 secret patterns + internal endpoint extraction |
| `jwt`     | Offline JWT audit (reads `secrets.json`, `--token`, `--file`; no requests): decode claims, `alg=none`/unsigned, weak HMAC secret crack, risky headers/claims, `jwt.json` + report |
| `sourcemaps` | Source map exposure audit: `SourceMap`/`X-SourceMap` headers, `sourceMappingURL` directives, inline `data:` maps, guessed `<js>.map`; parses v3 maps + scans embedded `sourcesContent` for secrets |
| `headers` | HTTP security header + cookie + cache audit (read-only GET): CSP `unsafe-inline`/`unsafe-eval`/wildcard/report-only, HSTS, XFO/XCTO/Referrer-Policy/Permissions-Policy, server banner disclosure, cookie `Secure`/`HttpOnly`/`SameSite`/prefix flags (cookie values never stored), cache-policy analysis (`cache-auth-shared`, `cache-hit-sensitive`, `cache-no-store-missing`, `cache-shared-private`) |
| `redirects` | Redirect chain audit (hop-by-hop, no auto-follow, never follows off-scope hosts) + open-redirect query-parameter probes (`--no-probe` to skip): downgrade, non-HTTP `Location`, loop, long/truncated chain, meta-refresh, external JS redirect, open param |
| `exposure` | Sensitive public file & surface audit (content-validated vs soft-404): `.env` (critical when secret keys present), `.git`/`.svn`, `package.json`/`composer.json`, `phpinfo()`, Spring Actuator (`/actuator/env` high), `server-status`, Prometheus `/metrics`, Go pprof, backup `.sql`/`.zip`/`.bak` |
| `wellknown` | Well-known & config file audit: robots.txt sensitive `Disallow` paths, sitemap http/off-host `<loc>`, security.txt expiry/contact, change-password endpoint, `assetlinks.json`/AASA app-link statements, `manifest.json`, host-meta |
| `dns`     | DNS record audit over DoH (no raw-DNS dependency): apex A/AAAA/NS/MX/TXT/CNAME/SOA/CAA/DS + `_dmarc`/`_mta-sts`/`_smtp._tls` policy TXTs + common DKIM selectors + wildcard probe → SPF/DMARC/DKIM/CAA/MTA-STS/TLS-RPT findings, dangling NS/MX targets, single-NS; transport failures never fabricate "record missing" |
| `oidc`    | OIDC discovery audit: `/.well-known/openid-configuration` on origin/path-segment issuer candidates → endpoint inventory + issuer match, plain-http endpoints, missing PKCE, implicit/hybrid grants, open dynamic registration + JWKS hygiene (empty/symmetric/alg=none/weak RSA/no kid/unreachable) |
| `dirs`    | Directory brute force with soft-404 detection, WAF/challenge filtering, redirect reporting, adaptive retry, `--delay` throttling and `--preset` wordlists (`backup,config,cms,api,dev`) + `--ext` presets (`backup,web,src`) |
| `fuzz`    | Parameter fuzzer: raw XSS reflection, SQL error strings, open redirect, path traversal + `Host` / `X-Forwarded-Host` injection probes + CRLF/header-injection and IDOR-mutation probes (`--no-crlf`/`--no-idor`) + `OPTIONS`/`TRACE` method probes (`--no-methods`); opt-in `--post-json` / `--post-form` body fuzzing |
| `cors`    | CORS check: arbitrary-origin reflection, `null` origin, wildcard, credentialed preflight |
| `takeover`| Subdomain takeover: DoH CNAME chain + provider fingerprint + dangling-DNS detection |
| `graphql` | GraphQL endpoint discovery + `{__typename}` confirm + IDE/suggestions/batch/GET probes + introspection + safe root-query probes (no mutations) |
| `api`     | OpenAPI/Swagger spec discovery (JSON/YAML) + API-docs UI refs + endpoint/param/auth extraction + sensitive-operation findings |
| `api-probe` | Live read-only probe of sensitive endpoints from `api.json`: unauth GET (custom headers ignored) vs authorized GET when headers are configured, write methods `OPTIONS`-only (`write-skipped`); flags `api-unauth-accessible` |
| `cache`   | Cache poisoning + deception probes with cache-buster URLs: 6 unkeyed headers → `cache-poisoning` / `cache-unkeyed-reflection`; path-confusion variants → `cache-deception` (`--no-deception` skips) |
| `authz`   | Two-session authorization differential (`--auth-a`/`--auth-b`, `--urls-file`): BOLA candidates on object-ID URLs, session differential and access asymmetry; bodies/header values never stored |
| `origin`  | CDN/origin discovery: DoH A/AAAA/CNAME/MX/SPF + `hosts.json` IP candidates, CDN fingerprint, Host-header probes vs baseline → `origin-direct-access` (`--no-probe`, `--probe-aux`, `--max-ips`) |
| `backups` | Backup/source mutation scan (`.bak/.old/.orig/~/.swp/.tmp/.zip/.tar.gz`): soft-404 + source-hash guards, content-validated → `backup-file` findings with redacted snippets (`--max-urls`, `--max-candidates`) |
| `crawl`   | Bounded same-origin crawl (robots/sitemap/HTML links; `--max-pages`, `--max-depth`): skips logout/delete/static pages, merges discovered URLs into `urls.json` + writes `crawl.json` |
| `params`  | Hidden query-parameter discovery: baseline ×2 vs random-param controls, builtin/`-w` names, raw-XSS follow-up, `--probe` full probes on accepted params |
| `diff`    | Retest mode: compare two output dirs, list new/resolved findings, write `diff.md` + `diff.json`; `--fail-on-new` exits 2 |
| `history` | Multi-run timeline from run dirs (`--runs` or `--root`): new/resolved per run, open findings with first-seen/age, `history.md` + `history.json` |
| `watch`   | Monitor cycles into `ROOT/run-<timestamp>`: full/selected modules per cycle, diff vs accumulated state, auto history, `--fail-on-new` exits 2, `--webhook URL` posts a JSON/Discord alert when a cycle has new findings |
| `export`  | Export a run dir to self-contained `report.html`, native `report.pdf`, `checklist.md`, formula-safe `findings.csv`, SARIF 2.1.0 `report.sarif`, `export.json` (filters, hints, finding IDs) |
| `ingest`  | Import `nuclei -json`/`-jsonl` and `httpx -json` output into a run dir (offline): parse → merge by key → `nuclei.json`/`httpx.json` + regenerated `report.md`, so imported hits land in `diff`/`history`/`watch`/`export`/`triage` |
| `triage`  | Offline P1/P2/P3 prioritized work queue from a previous run: severity + exploitability scoring, `triage.json` (`T-NNN` ids) + `triage.md` checkbox sections; `--min-severity`, `--only`, `--top` |
| `config`  | Show resolved config/profile (secrets redacted), print path, or write an example `--init` |
| `all`     | `recon` + `urls` + `secrets` + offline `jwt` in one pass; add `--active` to chain `crawl` + `takeover` + `cors` + `fuzz` + `graphql` + `api` + `api-probe` + `cache` + `backups` + `origin` + `sourcemaps` + `headers` + `redirects` + `exposure` + `wellknown` + `dns` + `oidc` |

## Usage

```bash
# 1. Subdomain discovery + live hosts + tech
python bh.py recon -d target.com

# 2. Historical URL harvest
python bh.py urls -d target.com --limit 8000

# 3. Scan harvested JS for secrets and endpoints
python bh.py secrets -d target.com --max-js 200

# 4. Single JS file
python bh.py secrets -u https://target.com/static/app.js

# 5. Directory brute force (built-in wordlist)
python bh.py dirs -u https://target.com

# 5b. Throttled brute force for sensitive / WAF-fronted targets
python bh.py dirs -u https://target.com --threads 5 --delay 0.3

# 6. Directory brute force + custom wordlist + extensions
python bh.py dirs -u https://target.com \
  -w SecLists/Discovery/Web-Content/raft-medium-directories.txt \
  --ext php,bak,old,zip

# 6b. Preset wordlists / extension packs (backup, config, cms, api, dev)
python bh.py dirs -u https://target.com --preset backup --ext backup
python bh.py dirs -u https://target.com --preset config
python bh.py dirs -u https://target.com --preset dev --ext src

# 7. Full pipeline into one report
python bh.py all -d target.com -o ./out_target

# 8. Parameter fuzzing on triaged URLs (reads urls.json)
python bh.py fuzz -d target.com --max-urls 20 --max-params 10

# 8b. Fuzz a single URL
python bh.py fuzz -u "https://target.com/search?q=1&redirect=/home"

# 8c. Skip the newer probe groups (CRLF / IDOR mutation / OPTIONS+TRACE)
python bh.py fuzz -d target.com --no-crlf --no-idor --no-methods

# 9. CORS check on an API endpoint
python bh.py cors -u https://target.com/api/profile

# 10. Subdomain takeover check (all hosts from hosts.json)
python bh.py takeover -d target.com

# 10b. GraphQL endpoint check (single endpoint or discovered candidates)
python bh.py graphql -u https://target.com/graphql
python bh.py graphql -d target.com --max-urls 12 --max-probes 5
python bh.py graphql -u https://target.com/graphql -H "Authorization: Bearer $TOKEN"

# 10c. Hidden query-parameter discovery
python bh.py params -u https://target.com/search
python bh.py params -u https://target.com/search --probe --max-fuzz 8
python bh.py params -d target.com --max-urls 3 -w params.txt --max-words 120
python bh.py params -u https://target.com/api/items --json --quiet | jq -c 'select(.event=="param")'

# 10d. OpenAPI / Swagger spec discovery
python bh.py api -u https://target.com/openapi.json
python bh.py api -u https://target.com/swagger-ui.html
python bh.py api -d target.com --max-urls 16
python bh.py api -u https://target.com/v3/api-docs --json --quiet | jq -c 'select(.event=="api_spec")'

# 10e. Offline JWT audit (reads bh_out/<host>/secrets.json, --token or --file; no requests)
python bh.py jwt -d target.com
python bh.py jwt --token eyJhbGciOiJIUzI1NiJ9...
python bh.py jwt --file tokens.txt -w secret-candidates.txt
python bh.py jwt --token "$JWT" --json --quiet | jq -c 'select(.event=="finding")'

# 10f. Source map exposure audit (SourceMap header / sourceMappingURL / data: map / guessed .map)
python bh.py sourcemaps -u https://target.com/static/app.js
python bh.py sourcemaps -u https://target.com/static/app.js.map
python bh.py sourcemaps -d target.com --max-files 25
python bh.py sourcemaps -d target.com --max-files 25 --no-guess
python bh.py sourcemaps -d target.com --json --quiet | jq -c 'select(.event=="finding")'

# 10g. HTTP security header + cookie audit (read-only GET)
python bh.py headers -u https://target.com
python bh.py headers -d target.com --max-urls 10
python bh.py headers -d target.com --json --quiet | jq -c 'select(.event=="finding")'

# 10h. Redirect chain audit + open-redirect param probes (read-only GET, no auto-follow)
python bh.py redirects -u https://target.com/login
python bh.py redirects -d target.com --max-urls 10 --max-hops 10
python bh.py redirects -u "https://target.com/login?next=/home" --no-probe
python bh.py redirects -d target.com --json --quiet | jq -c 'select(.event=="finding")'

# 10i. Sensitive file & surface exposure (content-validated, read-only GET)
python bh.py exposure -u https://target.com
python bh.py exposure -d target.com --max-urls 10
python bh.py exposure -d target.com --json --quiet | jq -c 'select(.event=="finding")'

# 10j. Well-known & config file audit (robots/sitemap/security.txt/app-link manifests)
python bh.py wellknown -u https://target.com
python bh.py wellknown -d target.com --max-urls 10
python bh.py wellknown -d target.com --json --quiet | jq -c 'select(.event=="finding")'

# 10k. DNS record audit over DoH (SPF/DMARC/DKIM/CAA/MTA-STS, dangling NS/MX, wildcard)
python bh.py dns -d target.com
python bh.py dns -u https://target.com --selectors default,google
python bh.py dns -d target.com --json --quiet | jq -c 'select(.event=="finding")'

# 10l. OIDC discovery audit (openid-configuration + JWKS hygiene)
python bh.py oidc -u https://target.com
python bh.py oidc -d target.com --max-candidates 6
python bh.py oidc -u https://target.com --json --quiet | jq -c 'select(.event=="finding")'

# 10m. Triage queue (offline P1/P2/P3 work list from a previous run)
python bh.py triage --dir ./bh_out/target.com
python bh.py triage -d target.com --min-severity medium --only fuzz,cors,graphql
python bh.py triage -d target.com --top 25 --json --quiet | jq -c 'select(.event=="triage_item")'

# 10n. Live OpenAPI endpoint probe (needs api.json; unauth GET vs authorized GET, writes OPTIONS only)
python bh.py api-probe -d target.com
python bh.py api-probe -d target.com -H "Authorization: Bearer $TOKEN" --max-endpoints 25
python bh.py api-probe -d target.com --all-endpoints

# 10o. Cache poisoning + cache deception probes (cache-buster controlled)
python bh.py cache -u https://target.com/account
python bh.py cache -d target.com --max-urls 5
python bh.py cache -u https://target.com/account --no-deception

# 10p. Two-session authorization differential (BOLA/IDOR candidates)
python bh.py authz -u https://target.com/api/orders/1001 --auth-a @a.txt --auth-b @b.txt
python bh.py authz -d target.com --urls-file urls.txt --auth-a "Cookie: sid=A" --auth-b "Cookie: sid=B"

# 10q. CDN / origin discovery (DoH + Host-header probes; read-only GET)
python bh.py origin -d target.com
python bh.py origin -d target.com --probe-aux --max-ips 20
python bh.py origin -d target.com --no-probe

# 10r. Backup/source mutation scan (.bak/.old/~/.swp/.zip, content-validated)
python bh.py backups -u https://target.com/config.php
python bh.py backups -d target.com --max-urls 20 --max-candidates 250

# 10s. Bounded same-origin crawl (robots/sitemap/links -> urls.json)
python bh.py crawl -u https://target.com --max-pages 30 --max-depth 2
python bh.py crawl -d target.com --max-pages 30

# 11. NDJSON for jq / CI (logs stay on stderr)
python bh.py fuzz -d target.com --json --quiet | jq -c 'select(.severity=="high")'

# 12. Authenticated testing (Bearer token / cookie / custom UA)
python bh.py fuzz -d target.com -H "Authorization: Bearer $TOKEN"
python bh.py cors  -u https://target.com/api/me -b "session=$SESSION"
python bh.py dirs  -u https://target.com -H "Authorization: Bearer $TOKEN" \
  -H "X-Custom: value" --user-agent "MyAgent/1.0"

# 13. One-shot pipeline: recon + urls + secrets + offline jwt; --active adds active checks
python bh.py all -d target.com --active --max-urls 15 --max-params 8

# 13b. Opt-in POST body fuzzing (explicitly targets one endpoint with -u)
python bh.py fuzz -u https://target.com/api/search --post-json '{"q":"test","id":1}'
python bh.py fuzz -u https://target.com/api/search --post-json @body.json
python bh.py fuzz -u https://target.com/login --post-form "user=a&pass=b"

# 13c. Config file + profiles
python bh.py config --init                       # write ~/.bh/config.json example
python bh.py config --show --profile bugcrowd    # preview with secrets redacted
python bh.py recon -d target.com --profile bugcrowd
python bh.py fuzz -d target.com --config ./my.json --profile authorized

# 13d. Retest diff: compare a re-run against the baseline
python bh.py all -d target.com -o ./out_before
python bh.py all -d target.com -o ./out_after
python bh.py diff --old ./out_before --new ./out_after
python bh.py diff --old ./out_before --new ./out_after --only fuzz,cors,graphql,api --fail-on-new
python bh.py diff --old ./out_before --new ./out_after --json --quiet | jq -c 'select(.change=="new")'

# 13e. Multi-run history / trend (dirs in chronological order)
python bh.py history --root ./bh_runs
python bh.py history --runs ./run1 ./run2 ./run3 --only fuzz,params,graphql
python bh.py history --root ./bh_runs --json --quiet | jq -c 'select(.event=="history_summary")'
python bh.py history --root ./bh_runs --only fuzz,params,graphql

# 13f. Continuous monitoring / scheduled regression cycles
python bh.py watch -d target.com --root ./bh_runs                 # one full cycle
python bh.py watch -d target.com --root ./bh_runs --params        # full cycle + hidden params
python bh.py watch -d target.com --root ./bh_runs --modules takeover,cors,fuzz,graphql,api,sourcemaps,headers,redirects,params,exposure,wellknown,dns,oidc
python bh.py watch -d target.com --root ./bh_runs --iterations 6 --interval 3600
python bh.py watch -u https://target.com/api/me --root ./bh_runs --modules params,fuzz,cors,graphql,api,exposure,wellknown,dns,oidc
python bh.py watch -d target.com --root ./bh_runs --fail-on-new   # exit 2 on new med/high
python bh.py watch -d target.com --root ./bh_runs --webhook https://discord.com/api/webhooks/123/abc

# 13g. Export a run dir to HTML/PDF/checklist/CSV/SARIF
python bh.py export --dir ./bh_out/target.com
python bh.py export -d target.com --min-severity medium --format html,pdf
python bh.py export --dir ./bh_out/target.com --format sarif          # SARIF 2.1.0 for code scanning
python bh.py export --dir ./bh_runs/run-20261220-060000 --only fuzz,cors,graphql,api --title "Retest report"
python bh.py export --dir ./bh_out/target.com --format csv --json --quiet | jq -c 'select(.event=="export_summary")'

# 13h. Import nuclei/httpx output into a run dir (offline)
python bh.py ingest --dir ./bh_out/target.com --nuclei hits.jsonl
python bh.py ingest -d target.com --nuclei hits.json --httpx pro.json
python bh.py ingest --dir ./bh_out/target.com --nuclei hits.jsonl --json --quiet | jq -c 'select(.event=="ingest_summary")'

# 14. Through Burp / mitmproxy
python bh.py recon -d target.com --proxy http://127.0.0.1:8080

# 15. Tuning
python bh.py recon -d target.com --threads 40 --timeout 8
python bh.py recon -d target.com --retries 2     # retry transport failures (reset/timeout/DNS) twice

# 16. Color control
python bh.py recon -d target.com --color always   # force ANSI even when piped
python bh.py recon -d target.com --color never    # plain text, no escapes

# 17. Scope & rate limiting (global flags, every command)
python bh.py headers -d target.com --scope scope.txt
python bh.py fuzz -d target.com --exclude 'logout|wp-admin' --rps 5
python bh.py dirs -u https://target.com --max-requests 500 --rps 10
```

## Authenticated testing

Every command accepts:

- **`-H "Name: value"`** — extra request header, repeatable (`Authorization`, `X-API-Key`,
  custom cookies, etc.). `Name=value` also parses. Invalid names / CR-LF values are rejected.
- **`-b "cookie=value"`** — Cookie value; multiple `-H "Cookie: ..."` and `-b` are merged into
  one `Cookie` header with `; `.
- **`--user-agent "..."`** — override the User-Agent for target requests.

Safety properties:

- Credentials are attached **only** to requests whose host is in scope: the `-d` domain and
  its subdomains, or the exact host of `-u`. Third-party calls (crt.sh, Wayback, CommonCrawl,
  OTX, urlscan, Cloudflare/Google DoH) never receive them.
- Header/cookie values are **never** printed (only a count + yes/no summary) and never written
  into `report.md` or `*.json`.
- Explicit per-request headers used internally (e.g. CORS `Origin`, host-header probes) still
  override defaults where needed.

## Config and profiles

Config lives at `~/.bh/config.json` (Windows: `C:\Users\<you>\.bh\config.json`). Override
with `--config PATH` or `BH_CONFIG=/path/to/file.json`.

```json
{
  "defaults": {
    "threads": 10,
    "delay": 0.2,
    "color": "auto"
  },
  "profiles": {
    "bugcrowd": {
      "headers": ["Authorization: Bearer YOUR_TOKEN"],
      "cookie": "session=YOUR_SESSION",
      "threads": 5,
      "delay": 0.5,
      "max_urls": 15,
      "max_params": 8
    }
  }
}
```

```bash
python bh.py config --init                     # write example config
python bh.py config --show                     # resolved defaults (secrets redacted)
python bh.py config --show --profile bugcrowd  # preview a profile
python bh.py config --path                     # print active config path
python bh.py recon -d target.com --profile bugcrowd
```

Resolution order: **CLI flags → selected profile → `defaults` → built-in fallback**
(threads 25, timeout 12, delay 0, color auto, max_urls 10, max_params 8). Headers from the
config and `-H` are concatenated (CLI later, so it wins on the same header name); `-b`,
`--user-agent`, `--proxy` from CLI override config values.

Supported keys: `threads`, `timeout`, `delay`, `color`, `proxy`, `headers`, `cookie`,
`user_agent`, `json`, `quiet`, `max_urls`, `max_params`. Unknown keys / wrong types produce a
warning and are ignored.

`config --show` and the startup log never print header/cookie/proxy secrets: sensitive
headers display as `Authorization: <redacted>`, non-secret headers as `Name: <value>`, and
proxy credentials as `http://<redacted>@host:port`. Note that the config **file itself**
stores tokens in plain text — keep its permissions private.

## GraphQL probing

```bash
python bh.py graphql -u https://target.com/graphql
python bh.py graphql -d target.com --max-urls 12 --max-probes 5
python bh.py graphql -u https://target.com/graphql -H "Authorization: Bearer $TOKEN"
```

- **Endpoint discovery** (`-d`): cached `urls.json` entries containing `graphql`/`graphiql`/`/gql`
  first, then common paths (`/graphql`, `/graphiql`, `/api/graphql`, `/v1/graphql`, `/query`,
  `/gql`, `/graphql/`, `/api/graphiql`) on `https://domain`, `https://www.domain` and live-discovered
  host bases, capped by `--max-urls` (default 10).
- **Confirm** — `POST {"query":"{__typename}"}`; a JSON `data`/`errors` envelope marks the
  endpoint as GraphQL.
- **IDE exposure** — `GET` with `Accept: text/html` is scanned for GraphiQL, GraphQL Playground,
  Apollo Sandbox and GraphQL Voyager markers.
- **Field suggestions** — invalid field probe; if the error contains `Did you mean`, the
  schema-shape leak is reported (`graphql-field-suggestions`, info).
- **GET execution** — `GET ?query={__typename}` (low; relevant for CSRF/cache issues).
- **Array batching** — sends two queries in one JSON array (info).
- **Introspection** — full `__schema` query via POST, with a GET fallback; when enabled the schema
  is saved to `graphql_schemas.json` and summarized into type/query/mutation/subscription counts.
  Mutations with sensitive-looking names (`delete*`, `*role*`, `transfer`, `reset*`, `*password*`,
  `export`, `dump`…) are flagged for manual review; mutations exposed without auth headers are
  reported as `graphql-mutations-exposed` (low).
- **Safe query probes** — when introspection works *and* no custom `-H`/`-b` headers are set,
  up to `--max-probes` root Query fields with **no required arguments** are called with a minimal
  read-only selection (`{ field }` or `{ field { __typename } }`); readable fields are reported as
  `graphql-query-unauthenticated` (info). `--no-query-probe` disables this step.
- **Never sends mutations.** Only the queries above are transmitted; the schema is read-only
  reconnaissance data for manual testing in Burp/GraphiQL.

Finding types: `graphql-endpoint` (info), `graphql-ide-exposed` (low),
`graphql-field-suggestions` (info), `graphql-get-query-enabled` (low),
`graphql-batch-enabled` (info), `graphql-introspection-enabled` (info),
`graphql-mutations-exposed` (low when unauthenticated), `graphql-query-unauthenticated` (info),
`graphql-verbose-errors` (info).

## OpenAPI / Swagger discovery (`api`)

```bash
python bh.py api -u https://target.com/openapi.json
python bh.py api -u https://target.com/swagger-ui.html
python bh.py api -d target.com --max-urls 16
python bh.py api -u https://target.com/v3/api-docs -H "Authorization: Bearer $TOKEN"
```

- **Candidates** (`-d`): cached `urls.json` entries that look like API specs (`openapi`, `swagger`,
  `api-docs`, `api-spec`, `/spec.json`, `/docs.yaml`…) first, then common spec/doc paths
  (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/v2/api-docs`, `/api-docs`,
  `/swagger/v1/swagger.json`, `/api/openapi.json`, `/api/swagger.json`, `/openapi.yaml`,
  `/swagger-ui.html`, `/swagger-ui/`, `/swagger-ui/index.html`, `/docs`, `/redoc`,
  `/api/v1/openapi.json`, `/api-docs/swagger.json`) round-robin across `https://domain`,
  `https://www.domain` and live-discovered host bases (up to 7 bases; capped by `--max-urls`,
  default 16). Static assets (`.js`, `.css`, images, fonts…) are skipped. `-u URL` probes the
  given URL first; if it is not spec-like (e.g. a docs UI page or app root), the common paths on
  its origin are tried next.
- **Detection** — JSON specs (`openapi` 3.x / `swagger` 2.x with a `paths` object), YAML specs
  parsed by a small built-in YAML reader (indentation-based maps/sequences, flow lists/maps,
  quoted scalars, comments, block scalars), and HTML API-docs UIs (Swagger UI, ReDoc, Rapidoc,
  OpenAPI Explorer, Scalar). Spec URLs referenced by a UI page (`url:`, `spec-url`,
  `configUrl`, `href/src`, quoted `.json`/`.yaml` paths) are queued ahead of remaining
  candidates (relative refs resolved, assets and `data:`/`javascript:` skipped) and still count
  against `--max-urls`.
- **Extraction** — per spec: title, spec version, resolved base URL (OpenAPI 3 `servers[]` with
  `variables` defaults, or Swagger 2 `host`/`basePath`/`schemes`, falling back to the spec
  origin), declared auth scheme names (`components.securitySchemes` / `securityDefinitions`),
  and every operation (`get/put/post/delete/options/head/patch/trace`) with `operationId`,
  summary, `deprecated`, effective auth (operation-level `security` overrides global;
  `security: []` means no auth declared) and merged path+operation parameters (name, `in`,
  `required`, type). Stored endpoints are capped at 500 per spec and parameters at 15 per
  operation.
- **Sensitive operations** — path / operationId / summary matching keywords such as `admin`,
  `internal`, `debug`, `export`, `backup`, `dump`, `secret`, `token`, `password`, `reset`,
  `transfer`, `impersonat`, `role`, `billing`, `payment`, `invoice`, `webhook`, `credential`,
  `privilege`, `permission`, `api_key`, `delete`, `disable`, `grant`, `revoke`, `private`,
  `config`.
- **Finding types** — `openapi-spec-exposed` (low, always, with version/title/counts/auth
  schemes), `openapi-sensitive-unauth-endpoint` (medium, sensitive operation with no auth
  declared), `openapi-sensitive-endpoint` (info, sensitive operation with auth declared).
  Endpoint findings are sorted unauthenticated first, then path/method, capped at 25 per spec
  (spec finding included).
- **Output** — `api.json` holds one record per spec/UI page keyed by URL; re-runs into the same
  `-o` merge by URL and drop records for probed URLs that no longer return a spec. `report.md`
  gets an OpenAPI / Swagger section (spec table, findings table, sensitive operations table),
  and NDJSON emits `event: "api_spec"` per spec with version/title/base/counts/auth schemes plus
  `event: "finding"` per finding. `export`, `diff`, `history` and `watch` all understand the
  `api` module (`api.json`).
- **Read-only** — only GET requests to spec/docs URLs; operations listed in the spec are
  **never** called. The spec is documentation, not live proof — verify auth and ownership on the
  live API manually with an authorized account.
- `api` defaults `--max-urls` to 16; config `max_urls` or an explicit `--max-urls` overrides it.

## JWT analysis (`jwt`)

```bash
# analyze JWTs already found by `secrets` for a domain (reads bh_out/<domain>/secrets.json)
python bh.py jwt -d target.com

# single token / several tokens / tokens embedded in a text file
python bh.py jwt --token "$JWT"
python bh.py jwt --token "$JWT1" --token "$JWT2" --no-crack
python bh.py jwt --file captured.txt

# explicit source dir, custom HMAC candidate list, machine-readable output
python bh.py jwt --dir ./bh_out/target.com -o ./jwt_report
python bh.py jwt --dir ./bh_out/target.com -w secret-candidates.txt
python bh.py jwt --token "$JWT" -o ./out --json --quiet | jq -c 'select(.event=="finding")'
```

`jwt` is a fully **offline** static audit — it never contacts the target. It reads cached tokens
from `secrets.json` (entries named `JWT` or values starting with `eyJ`; the JS file URL is kept as
`source_url`), repeatable `--token` flags, and/or JWT-shaped strings extracted from `--file` with
`-d`/`-u` resolving `bh_out/<host>` (or `--dir DIR`).

- **Decoding** — compact JWS only (three base64url parts; a leading `Bearer ` is stripped).
  Header and payload must decode to JSON objects; JWE (five parts), non-JSON or malformed
  candidates are skipped and counted. Claims are stored bounded: at most 100 top-level keys,
  strings truncated at 300 chars, nested values serialized/truncated at 600 chars.
- **Finding types** — sorted by severity, then type:
  - `jwt-alg-none` (**high**) — `alg` is `none` or missing (signature empty or present);
  - `jwt-unsigned` (**medium**) — non-`none` `alg` with an empty signature;
  - `jwt-weak-secret` (**critical**) — HS256/HS384/HS512 signature matches a weak secret from the
    built-in dictionary (~220 common values) or your `-w/--wordlist` (checked with
    `hmac.compare_digest`; `--no-crack` disables it);
  - `jwt-missing-exp` (**low**) — no `exp` claim (tokens never expire);
  - `jwt-expired` (**info**) — `exp` is in the past;
  - `jwt-long-lived` (**low**) — `exp` is more than 30 days from now;
  - `jwt-not-yet-valid` (**info**) — `nbf` is more than 60 seconds in the future;
  - `jwt-kid-header` (**low**) — `kid` header present (key-lookup injection lead);
  - `jwt-remote-key-header` (**low**) — `jku`, `x5u` or `jwk` header present;
  - `jwt-privileged-claims` (**info**) — readable authorization-style claims (`admin`, `role`,
    `roles`, `scope`, `permissions`, `tenant`, `plan`, …) with compact value previews;
  - `jwt-pii-claims` (**low**) — PII-like claim **key names** (`email`, `phone`, `address`,
    `ssn`, `dob`, …) without echoing their values.
- **No raw token leakage** — each token gets an id `jwt-<sha256(token)[:12]>` and a short hint
  (first 14 chars + `...`); the raw token is never written to `jwt.json`, `report.md`, NDJSON or
  logs. Cumulative reports written by `jwt` also redact JWT values in the JS-secrets section
  (`<hint> (redacted)`); raw tokens remain only in `secrets.json` (needed as `jwt` input).
  Decoded claims and a cracked secret in finding evidence are stored locally, so treat outputs
  as sensitive.
- **Output** — `jwt.json` holds one record per token (`id`, `token_hint`, `alg`, `typ`, `kid`,
  `has_signature`, `weak_secret`, `source`, `source_url`, `url`, `exp`, `claims`, `findings`).
  Re-runs into the same dir merge by token id; when `secrets.json` is scanned, previously
  secrets-sourced records that are no longer found are dropped, while `--token`/`--file` records
  survive. If there is no `secrets.json`, no direct token/file and no previous `jwt.json`, nothing
  is written (the `jwt` module stays absent for `diff`/`history`/`watch`). `report.md` gets a
  JWT Analysis section (token table + findings table) and summary rows; NDJSON emits
  `event: "jwt_token"` per token and `event: "finding"` per finding. `export`, `diff`, `history`,
  `watch` and `all` all understand the `jwt` module (`jwt.json`).
- **Caps** — `--max-tokens` (default 100; extra decoded tokens are ignored with a warning);
  duplicate tokens are analyzed once.
- **Verification discipline** — findings are leads, not proof of server-side impact. Confirm
  `alg=none`/unsigned/`kid`/remote-key behavior only with your own authorized test account, never
  forge tokens for other users, and recommend immediate key rotation + session invalidation for
  any cracked signing secret.

## Source map exposure (`sourcemaps`)

```bash
# single JS bundle (finds the map via SourceMap/X-SourceMap headers, sourceMappingURL or <js>.map)
python bh.py sourcemaps -u https://target.com/static/app.js

# direct .map URL (no JS fetch)
python bh.py sourcemaps -u https://target.com/static/app.js.map

# domain mode: cached urls.json JS/map URLs + live HTML JS discovery
python bh.py sourcemaps -d target.com --max-files 25
python bh.py sourcemaps -d target.com --max-files 25 --no-guess

# NDJSON findings
python bh.py sourcemaps -u https://target.com/static/app.js --json --quiet | jq -c 'select(.event=="finding")'
```

`sourcemaps` is a read-only GET audit of publicly reachable JavaScript source maps and the
original source / secrets they embed.

- **Candidates** (`-d`): in-scope JS URLs (`.js`, `.mjs`, `.cjs`) and direct `.map` URLs from
  cached `urls.json` (`js_files`, `urls`, `file_urls`, `kw_urls`, `param_urls`), plus JS found by
  live HTML discovery; out-of-scope hosts are dropped. Capped by `--max-files` (default 25) and
  emitted in the canonical order cached JS → live JS → direct `.map`. `-u URL` audits exactly one
  JS or `.map` URL.
- **Source map lookup** — for a JS response the first match wins:
  1. `SourceMap` then `X-SourceMap` response header (relative refs resolved against the JS URL);
  2. a `//# sourceMappingURL=` line directive (or `/*# sourceMappingURL=... */` block comment);
     the last directive wins;
  3. an inline `data:` URI source map (base64 with `;charset=...`, URL-safe base64 and unpadded
     base64 tolerated, or URL-encoded JSON) decoded in memory;
  4. `<js path>.map` on the same origin when no reference was declared (skipped for non-JS
     content and disabled with `--no-guess`).
  A direct `.map` URL is fetched and parsed as-is.
- **Parsing** — only HTTP 200 JSON objects with `sources` or `sections` lists are accepted
  (challenge/interstitial bodies and invalid JSON are ignored). Version-3 maps are flattened,
  including index maps with `sections` (nested up to 4 levels); `sourceRoot` is joined to relative
  source paths, duplicates are collapsed, and stored source paths are capped at 300 per map
  (`sources_truncated`). Stored `sourcesContent` entries are counted and sized.
- **Secret scan** — every embedded `sourcesContent` string runs through the same 26 secret
  regexes as `secrets` (`AIza…`, `sk_live_…`, GitHub/Slack tokens, JWT, private key blocks,
  generic `api_key = "..."`, …), deduplicated per `(pattern, value digest, source path)` and
  capped at 50 hits. **JWT values are redacted** as `<hint> (redacted)`; other secret values are
  stored raw locally in `sourcemaps.json` only (evidence in `report.md` shows the matched value,
  so treat outputs as sensitive).
- **Finding types** — sorted by severity, then type:
  - `sourcemap-secret` (**high**) — secret pattern inside embedded `sourcesContent`; evidence is
    `<pattern> = <value-or-redacted-hint> in <source path>` and `ref` is `<pattern>:<sha1[:12]>`;
  - `sourcemap-sources-content` (**medium**) — the map embeds original source
    (`sourcesContent`); evidence lists count, bytes and sample source paths;
  - `sourcemap-exposed` (**low**) — a reachable external source map (status, size, source count,
    how it was found: `sourcemap`/`x-sourcemap` header, `comment` directive, `guess` or `direct`);
  - `sourcemap-inline` (**low**) — a `data:` URI source map embedded in the public JS bundle.
- **Output** — `sourcemaps.json` holds one record per exposed map keyed by map URL (or JS URL
  for inline maps): `url`, `js_url`, `map_url`, `inline`, `via`, `map_status`, `map_size`,
  `file`, `source_root`, `sources_count`, `sources`, `sources_truncated`,
  `sources_content_count`, `sources_content_bytes`, `secrets`, `findings`. Re-runs into the same
  `-o` merge by URL; records for assets that were re-probed and no longer expose a map are
  dropped. `report.md` gets a Source Map Exposure section (map table, findings table, sample
  exposed source paths) plus summary rows; NDJSON emits `event: "sourcemap"` per map and
  `event: "finding"` per finding. `export`, `diff`, `history`, `watch` and `all --active`
  understand the `sourcemaps` module (`sourcemaps.json`).
- **Read-only** — only GET requests to JS/`.map` URLs. An exposed map is source disclosure, not
  proof of account takeover: confirm it is intentionally public (not a showcase/open-source
  bundle), summarize what it reveals, verify any leaked secret read-only within scope and
  recommend rotation. Do not use leaked credentials against other systems.

## HTTP header & cookie audit (`headers`)

```bash
# single URL (read-only GET, follows redirects and audits the final response)
python bh.py headers -u https://target.com

# domain mode: live hosts from hosts.json + live discovery (fallback domain / www)
python bh.py headers -d target.com --max-urls 10

# NDJSON findings for jq / CI
python bh.py headers -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

`headers` is a read-only GET audit of HTTP security headers, CSP/HSTS policy quality and
cookie attributes. It never sends POST/DELETE or any state-changing request.

- **Candidates** (`-d domain`): live hosts from cached `hosts.json` (`url`, or
  `https://<host>` when no URL is stored) first, then base URLs (`scheme://host/`) found by
  live HTML discovery; out-of-scope hosts are dropped. When nothing is found it falls back to
  `https://<domain>/` and `https://www.<domain>/`. The list is capped by `--max-urls`
  (default 10). `-u URL` audits exactly one URL.
- **Request handling** — each candidate is fetched sequentially with `--delay`. Redirects are
  followed and the audit uses the final URL/scheme (HSTS checks only apply to HTTPS
  responses); duplicate headers are joined with `, ` and every `Set-Cookie` line is collected
  separately. Challenge/interstitial responses (`cf-mitigated: challenge`,
  `x-vercel-mitigated: challenge`, body markers) and transport errors are skipped. Non-2xx
  responses (e.g. 500) are still audited.
- **CSP analysis** — all comma-separated/duplicate enforced policies are parsed; the script
  source comes from `script-src-elem` → `script-src` → `default-src`. Because browsers
  enforce every CSP header, `unsafe-inline`/`unsafe-eval` are only flagged when **every**
  policy allows them; a nonce, hash or `'strict-dynamic'` neutralizes `'unsafe-inline'` for
  that policy. `frame-ancestors` with a restrictive value suppresses the XFO finding.
- **Cache analysis** — `Cache-Control` directives, `Age`, `X-Cache`, `CF-Cache-Status` and
  `Vary` are parsed into a `cache` block on every record (`directives`, `age`, `hit`,
  `sensitive_path`, `cookies_set`). A URL path is sensitive when it contains `/account`,
  `/profile`, `/dashboard`, `/checkout`, `/cart`, `/order`, `/admin`, `/settings`, `/billing`,
  `/invoice`, `/wallet`, `/session`, `/api/`, `/me` or `/user`. Findings (all evidence-gated —
  a normal response stays silent):
  - `cache-auth-shared` (**high**) — sensitive path served from a shared cache (`Age > 0` or
    a `HIT` in `X-Cache`/`CF-Cache-Status`/`X-Cache-Hits`) **and** the response sets cookies;
  - `cache-hit-sensitive` (**medium**) — same cache hit on a sensitive path without cookies;
  - `cache-no-store-missing` (**low**) — `Set-Cookie` on a sensitive path with a cacheable
    status and no `no-store`/`private` directive;
  - `cache-shared-private` (**medium**) — `cache-control: public` together with `Set-Cookie`
    on a non-sensitive path.
- **Cookie analysis** — parsed into attributes only: `name`, `secure`, `httponly`,
  `samesite`, `path`, `domain`, `max_age`, `expires`, `session`, `sensitive`, `prefix`.
  **The cookie value is discarded at parse time** and never written to JSON, report, NDJSON
  or logs. Names matching `sess|sid|token|auth|jwt|login|remember|access|refresh|csrf|xsrf|
  secret|passw|pwd|account|user|key` are marked sensitive and bump missing `Secure`/
  `HttpOnly` to **medium**. More than 50 cookies per response are truncated.
- **Finding types** — sorted by severity, then type, then ref (max 80 per URL,
  `findings_truncated` set when clipped). `ref` is `header:<name>` or
  `cookie:<name>#<index>:<attr>` so duplicate cookie names stay distinct:
  - `header-csp-unsafe-inline` (**medium**) — script source allows `'unsafe-inline'` without
    nonce/hash/strict-dynamic;
  - `header-csp-missing` (**low**), `header-csp-unsafe-eval` (**low**),
    `header-csp-wildcard` (**low**, wildcard scheme/host `* http: https: data: blob:` or no
    script/default source at all);
  - `header-csp-report-only` (**info**) — only `Content-Security-Policy-Report-Only` present
    (CSP present but not enforced);
  - `header-hsts-missing` (**low**, HTTPS only), `header-hsts-short` (**low**, max-age <
    15552000 / 180 days), `header-hsts-no-subdomains` (**info**);
  - `header-xfo-missing` (**low**, no `X-Frame-Options` and no restrictive CSP
    `frame-ancestors`), `header-xcto-missing` (**low**),
    `header-referrer-policy-missing` (**info**), `header-permissions-policy-missing` (**info**);
  - `header-server-disclosure` (**info**) — version-like `Server` (contains a digit) or any
    `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator` (one finding per
    header, ref `header:<header>`);
  - `cookie-missing-secure` (**low** / **medium** sensitive name),
    `cookie-missing-httponly` (**low** / **medium** sensitive name),
    `cookie-samesite-missing` (**low**), `cookie-samesite-none` (**info**);
  - `cookie-prefix-misconfig` (**low**) — `__Host-` cookie without `Secure`, with a `Domain`
    or with `Path` other than `/`; `__Secure-` cookie without `Secure`.
- **Output** — `headers.json` holds one record per audited URL: `url`, `final_url`, `status`,
  `scheme`, `headers` (bounded subset of stored response headers: CSP, CSP-Report-Only, HSTS,
  XFO, XCTO, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, cache-control, age, x-cache,
  cf-cache-status, vary), `missing`, `csp`, `hsts`, `info_headers`, `cookies`, `cache`,
  `findings_truncated`, `findings`. Re-runs into the same `-o` merge
  by URL; records for URLs that were re-probed and no longer return a response are dropped.
  `report.md` gets an HTTP Header & Cookie Audit section (per-URL table, findings table,
  cookie attribute table without values) plus summary rows; NDJSON emits `event:
  "header_audit"` per URL and `event: "finding"` per finding. `export`, `diff`, `history`,
  `watch` and `all --active` understand the `headers` module (`headers.json`).
- **Read-only + verification** — a missing header is defense-in-depth, not a vulnerability by
  itself. Only escalate with a demonstrated exploit chain (confirmed XSS for CSP/HttpOnly,
  clickjacking framing for XFO, cookie capture for `Secure`) using your own authorized test
  session — never other users' cookies. See the built-in finding hints.

## Redirect chain audit (`redirects`)

```bash
# single URL (read-only GET, hops followed manually without auto-redirect)
python bh.py redirects -u https://target.com/login

# domain mode: cached urls.json -> hosts.json -> live discovery (fallback domain / www)
python bh.py redirects -d target.com --max-urls 10 --max-hops 10

# passive chain trace only (skip open-redirect parameter probes)
python bh.py redirects -u "https://target.com/login?next=/home" --no-probe

# NDJSON findings for jq / CI
python bh.py redirects -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

`redirects` audits redirect behaviour: it walks each redirect chain one hop at a time (requests
are sent with redirect-following disabled, every `Location` is resolved and recorded), inspects
the final HTML for meta-refresh / JS redirects, and probes redirect-ish query parameters for
open-redirect reflection. Only GET requests are sent.

- **Candidates** (`-d domain`): cached `urls.json` URLs (`param_urls`, `kw_urls`, `urls`), then
  live hosts from `hosts.json` (`url`, or `https://<host>/`), then base URLs from live HTML
  discovery when the list is still under the cap; when nothing is found it falls back to
  `https://<domain>/` and `https://www.<domain>/`. Out-of-scope hosts and static assets
  (`.js`, `.css`, images, fonts, archives…) are skipped. Capped by `--max-urls` (default 10).
  `-u URL` traces exactly one URL.
- **Scope** — with `-d domain` the scope is that domain and its subdomains; with `-u URL` it is
  the registrable base domain of the URL (exact host for IPs / `localhost` / single labels).
  A redirect hop whose resolved target leaves scope is recorded in the chain and flagged
  (`redirect-external`, info) but **never requested** — the trace stops with `stopped:
  "external"`. Likewise chains stop at loops (`stopped: "loop"`), `--max-hops` (default 10,
  `stopped: "max-hops"`, `truncated: true`), dangerous non-HTTP `Location` schemes
  (`javascript:`, `data:`, `vbscript:` → `stopped: "non-http"`), challenge pages
  (`stopped: "challenge"`) and transport errors (`stopped: "error"`). `mailto:`/`tel:`-style
  `Location` values are not followed and not flagged.
- **Trace details** — only `301/302/303/307/308` with a `Location` header continue the chain;
  relative targets are resolved with `urljoin`. Each hop stored in `chain` is
  `{url, status, location, resolved}` (URLs truncated at 500 chars, raw `Location` at 300). A
  challenge/interstitial on the first hop skips the URL entirely (no record); a challenge on a
  later hop is recorded and stops the walk. Non-2xx final responses (404/500) are still recorded.
- **Final-page checks** — only when the chain ended normally on an HTTP 200: the final body
  (64 KB cap) is scanned for `<meta http-equiv="refresh" content="...url=...">` (any target →
  `redirect-meta-refresh`, low) and for absolute / protocol-relative JS redirects
  (`location = "..."`, `location.href = "..."`, `location.replace/assign("...")`); a JS redirect
  to an out-of-scope host becomes `redirect-js-redirect` (low), same-scope/relative ones are
  ignored.
- **Open-redirect probes** — for up to 5 query parameters on the candidate URL whose name looks
  redirect-ish (`redirect`, `redirect_uri`, `redirect_url`, `redir`, `return`, `return_to`,
  `return_url`, `next`, `url`, `uri`, `goto`, `go`, `target`, `dest`, `destination`, `continue`,
  `callback`, `back`, `forward`, `link`, `to`, `out`, `r`, `u`, `location`, `view`) or whose
  value starts with `http://`, `https://`, `/` or `//`, the parameter value is replaced with
  `https://bhro<6 hex>.example/` (reserved `.example` TLD — **never requested**; the probe GET
  does not follow redirects). The param is open when the `Location` header targets the probe
  host, or the response body (status < 400) contains the probe host inside a meta-refresh or JS
  redirect target. `--no-probe` disables all parameter probes. Every request honors `--delay`.
- **Finding types** — sorted by severity (critical → info), then type, then `ref`; capped at 40
  per URL (`findings_truncated` set when clipped):
  - `redirect-open-param` (**high**, ref `redirect:param:<name>`) — the probe payload was
    reflected into `Location` / meta-refresh / JS redirect;
  - `redirect-downgrade` (**medium**, ref `redirect:hop:<idx>:downgrade`) — an HTTPS hop points
    to `http://`;
  - `redirect-external` (**info**, ref `redirect:hop:<idx>:external`) — a hop leaves the target
    scope (often benign: SSO, CDN, payment pages);
  - `redirect-to-non-http` (**low**, ref `redirect:hop:<idx>:non-http`) — `Location` uses
    `javascript:`, `data:` or `vbscript:`;
  - `redirect-loop` (**low**, ref `redirect:chain:loop`) — a resolved target was already visited;
  - `redirect-chain-long` (**low**, ref `redirect:chain:long`) — more than 5 redirect hops;
  - `redirect-chain-truncated` (**low**, ref `redirect:chain:truncated`) — still redirecting
    when `--max-hops` was reached;
  - `redirect-meta-refresh` (**low**, ref `redirect:meta-refresh`) — final HTML has a meta
    refresh (evidence shows its target);
  - `redirect-js-redirect` (**low**, ref `redirect:js-redirect`) — final HTML redirects via
    client-side JS to an out-of-scope host.
- **Output** — `redirects.json` holds one record per traced URL: `url`, `final_url`,
  `final_status`, `hops`, `redirected`, `loop`, `truncated`, `stopped`, `chain`, `probes`
  (`param`, `payload`, `status`, `location`, `open`, `evidence`), `meta_refresh`, `js_redirect`,
  `findings_truncated`, `findings`. Re-runs into the same `-o` merge by URL; records for URLs
  that were re-probed and returned no trace (challenge/transport error) are dropped. `report.md`
  gets a Redirect Chain Audit section (per-URL table, hop table capped at 100 rows, findings
  table) and `Redirect audits` / `Redirect findings` summary rows; NDJSON emits
  `event: "redirect_audit"` per URL (final URL/status, hops, loop, truncated, stopped, probe and
  finding counts) and `event: "finding"` per finding. `export`, `diff`, `history`, `watch` and
  `all --active` understand the `redirects` module (`redirects.json`).
- **Read-only + verification** — all requests are GETs; the `.example` probe payload resolves
  nowhere and is never contacted. An open redirect is only worth reporting with proven impact
  chain (OAuth code/token theft, SSO bypass, phishing, cache poisoning): confirm it manually
  with a neutral domain **you control** (never a real attacker site), capture the `302` +
  `Location`, and check `redirect-downgrade` / `redirect-external` hops with `curl -sI`.
  External hops, meta-refresh and long chains are usually benign/hygiene issues — see the
  built-in finding hints.

## Sensitive file exposure (`exposure`)

```bash
# single origin (read-only GET, content-validated)
python bh.py exposure -u https://target.com

# domain mode: base origins from hosts.json + live discovery (fallback domain / www)
python bh.py exposure -d target.com --max-urls 10

# NDJSON findings for jq / CI
python bh.py exposure -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

`exposure` probes **base origins** (`scheme://host/`, not every harvested URL): with `-u URL`
the URL's origin, with `-d domain` the live hosts from `hosts.json` plus live HTML discovery
(fallback `https://<domain>/` + `https://www.<domain>/`, capped by `--max-urls`), up to
24 sensitive paths per origin. Every hit is **content-validated** — a status-200 soft-404
catch-all page never becomes a finding:

- **Strong validators** (content alone decides): `.env` / `.env.local` / `.env.production`
  (several `KEY=value` lines), `.git/HEAD` (`ref: refs/…` or a 40-hex SHA), `.git/config`
  (`[core]` / `[remote …]`), `.svn/entries` (SVN XML or version+`dir` header),
  `package.json` / `composer.json` (parses as JSON with expected keys), `phpinfo.php` /
  `info.php` (`phpinfo()` markers), `actuator` + `/actuator/health|env|mappings`
  (Spring-JSON keys: `_links`, `propertySources`, `activeProfiles`…), `server-status`
  (Apache status page), `server-info` (Tomcat), `metrics` (`# HELP`/`# TYPE` lines),
  `debug/pprof/` (`goroutine profile:`).
- **Weak validators** (need a soft-404 baseline mismatch): `index.php.bak` / `index.bak`
  (backup source text ≥ 40 bytes), `backup.sql` / `dump.sql` (SQL DDL/DML markers),
  `www.zip` / `site.zip` (PK magic or `application/zip`). The baseline is fetched once per
  origin (random-path probe), and a hit is only kept when status/length differ from it.
- **Severity** — the path's base severity (`high`: env/git-repo/backup/actuator-env,
  `medium`: package/composer/phpinfo/actuator/pprof, `low`: server-status/metrics), escalated
  to **critical** when a `.env` contains secret-looking keys (`SECRET|TOKEN|PASSWORD|API_KEY|
  PRIVATE_KEY|CREDENTIAL|ACCESS_KEY`). Only status < 400 counts; 401/403 are not findings;
  bot-challenge pages mark the origin `blocked` and skip it.
- **Output** — `exposure.json` (one record per origin: `base`, `checked`, `blocked`, `hits`
  with `path/url/status/len/ctype/severity/type/snippet`, `findings` with `type/severity/
  ref/evidence`), a **Sensitive File Exposure** report section + `Exposed sensitive paths`
  summary row, NDJSON `event: "exposure"` per hit and `event: "finding"` per finding, and
  full integration with `export`, `diff`, `history`, `watch` (URL-mode capable) and
  `all --active`.

## Well-known & config files (`wellknown`)

```bash
# single origin (read-only GET, content-validated)
python bh.py wellknown -u https://target.com

# domain mode: base origins from hosts.json + live discovery
python bh.py wellknown -d target.com --max-urls 10

# NDJSON findings for jq / CI
python bh.py wellknown -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

`wellknown` fetches 9 well-known/config targets per base origin and **analyzes** the content
(dual-path targets like `apple-app-site-association` are deduplicated per origin; a target is
only reported when its validator matches and the soft-404 baseline differs):

- `robots.txt` — counts `Disallow`/`Sitemap` rules; `Disallow` paths naming sensitive areas
  (`admin`, `backup`, `internal`, `staging`, `.git`, `.env`, `wp-admin`, `actuator`,
  `phpmyadmin`… → `wellknown-robots-sensitive-path`, low) and `Disallow: /` alone
  (`wellknown-robots-all-disallow`, info).
- `sitemap.xml` — extracts `<loc>` URLs; flags plain-`http` entries (`wellknown-sitemap-http`,
  low) and off-host references (`wellknown-sitemap-external`, info).
- `.well-known/security.txt` — presence (`wellknown-security-txt`, info), missing `Contact:`
  (low), expired `Expires:` (low).
- `.well-known/change-password` — reachable password-change endpoint
  (`wellknown-change-password`, info).
- `host-meta` — WebFinger/XRD document inventory (info).
- `.well-known/assetlinks.json` — Android app-link statements + package names (info).
- `apple-app-site-association` (root or `.well-known/`) — iOS app-link mappings (info).
- `manifest.json` — web-app manifest name/start_url inventory (info).
- **Output** — `wellknown.json` (per origin: `found` with `path/url/status/len/ctype/kind/
  detail` + `findings`), a **Well-Known Files & Configuration** report section +
  `Well-known files found` summary row, NDJSON `event: "wellknown"` per file and
  `event: "finding"` per finding; integrated with `export`, `diff`, `history`, `watch`
  (URL-mode capable) and `all --active`.

## DNS record audit (`dns`)

```bash
python bh.py dns -d target.com
python bh.py dns -u https://target.com/login --selectors default,google,selector1
python bh.py dns -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

Queries the apex for `A`, `AAAA`, `NS`, `MX`, `TXT`, `CNAME`, `SOA`, `CAA` and `DS`, plus
`_dmarc.<domain>`, `_mta-sts.<domain>`, `_smtp._tls.<domain>` TXTs and a configurable set of
common DKIM selectors (`--selectors a,b,c` or `default,google,custom`), all over public **DoH**
(Cloudflare/Google, automatic failover — no raw-DNS dependency, works offline-safe). It also
probes a random label (`<hex>.<domain>`) for **wildcard DNS** and resolves every NS/MX target
through DoH to catch **dangling delegations** (nameservers or mail hosts that no longer resolve).

Findings (each with an evidence line):

- `dns-spf-missing` (medium) — no TXT starting `v=spf1` on the apex; `dns-spf-all` — `+all`
  (medium) or `?all` (low) in the policy; more than one SPF record is reported too.
- `dns-dmarc-missing` (medium) / `dns-dmarc-none` (low) — no `_dmarc` TXT, or `p=none`.
- `dns-dkim-not-found` (low) — none of the tried selectors published a key.
- `dns-caa-missing` (low), `dns-mta-sts-missing` (low), `dns-tls-rpt-missing` (low).
- `dns-ns-single` (medium) — exactly one nameserver; `dns-ns-dangling` / `dns-mx-dangling`
  (medium) — a delegated NS/MX target that no longer resolves (ref = the hostname).
- `dns-wildcard` (info) — the random-label probe resolved.

Transport failures (DoH endpoint down) suppress the corresponding "record missing" verdicts
instead of fabricating them, so a flaky resolver never invents findings.

## OIDC discovery audit (`oidc`)

```bash
python bh.py oidc -u https://target.com
python bh.py oidc -d target.com --max-candidates 6
python bh.py oidc -u https://target.com --json --quiet | jq -c 'select(.event=="finding")'
```

Builds issuer candidates — from `-u`: the origin, then the origin plus the first and first-two
path segments (`/`, `/auth/`, `/auth/realms/`); from `-d`: `origin`, `www`, `auth`, `oauth`
(capped by `--max-candidates`, default 4) — fetches `/.well-known/openid-configuration` from
each and records the doc plus a full endpoint/feature inventory. Then it fetches `jwks_uri` and
audits the keys.

Findings: `oidc-doc-exposed` (info — discovery is normally public), `oidc-issuer-mismatch`
(medium — `issuer` ≠ candidate), `oidc-http-endpoint` (high — any endpoint on plain `http`,
except localhost), `oidc-no-pkce` (medium — no `S256`), `oidc-implicit-grant` (low —
`id_token`/`token` response types), `oidc-open-registration` (low — dynamic registration with
`auth_method: none`), and JWKS hygiene: `oidc-jwks-empty` (medium), `oidc-jwks-symmetric`
(high — `oct` keys), `oidc-jwks-alg-none` (high), `oidc-jwks-weak-key` (medium — RSA modulus
< 2048), `oidc-jwks-no-kid` (low), `oidc-jwks-unreachable` (low), plus `oidc-future` (info).

**Output** — `dns.json` (per domain: records, spf/dmarc/dkim/mta_sts/tls_rpt, dangling NS/MX,
wildcard, `failed` DoH lookups + `findings`) and `oidc.json` (per candidate: `found`, status,
issuer, endpoints, features, jwks summary + `findings`); report sections **DNS Record Audit**
and **OIDC Discovery Audit** with `DNS audit findings` / `OIDC docs found` summary rows,
NDJSON `event: "dns"` / `event: "oidc"` and `event: "finding"`; integrated with `export`,
`diff`, `history`, `watch` (URL-mode capable) and `all --active`.

## Live OpenAPI endpoint probe (`api-probe`)

```bash
python bh.py api-probe -d target.com
python bh.py api-probe -d target.com -H "Authorization: Bearer $TOKEN" --max-endpoints 25
python bh.py api-probe -d target.com --all-endpoints
python bh.py api-probe -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

Reads specs from `api.json` (run `api` first) and probes up to `--max-endpoints` (default 25)
sensitive endpoints (or all with `--all-endpoints`). **GET** endpoints get an unauthenticated
request with `no_custom=True` (global `-H`/`-b`/`--user-agent` headers are ignored) and, when
custom headers exist, a second request with only those headers as the authorized comparison.
Non-GET methods are **never called** — only `OPTIONS` is sent and recorded as `write-skipped`.
Path placeholders (`{id}` → `1`, other → `bhprobe`) and required query params are filled
safely, and redirects are not followed.

Verdicts: `unauth-accessible`, `auth-required-ok`, `auth-required`, `auth-redirect`,
`not-found`, `blocked` (challenge/WAF), `write-skipped`, `error`. A 2xx non-HTML response that
looks like real data (JSON/object/array/text) without credentials is `api-unauth-accessible`
— **high** when the spec declares auth or the path/operation matches a high-risk word
(`admin`, `internal`, `export`, `backup`, `token`, `secret`, `password`, `billing`, `debug`…),
otherwise **medium**. Response bodies are not stored — only status, length, digest,
content-type, top-level JSON keys and block class. Output `api_probe.json` merges by
(spec, method, path, url); `report.md` gets `## API Live Probe`; NDJSON events `api_probe`
and `finding`.

## Cache poisoning & deception (`cache`)

```bash
python bh.py cache -u https://target.com/account
python bh.py cache -d target.com --max-urls 5
python bh.py cache -u https://target.com/account --no-deception
python bh.py cache -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

For each URL (one with `-u`; up to `--max-urls` default 5 via cached `urls.json`/hosts/live
discovery with `-d`), it first fetches the URL without redirects and skips challenge/WAF
pages. For each of six unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`,
`X-Forwarded-Proto`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`) it requests a random
cache-buster baseline, then a poisoned request with a unique `bhcache<hex>` token on a second
buster, then a clean follow-up on the **same** buster:

- `cache-poisoning` — the token persists in the follow-up response (body or header) and was
  not in the baseline: **high** when it appears in `Location`, `Content-Security-Policy` or
  `Strict-Transport-Security`, otherwise **medium** (ref = header name).
- `cache-unkeyed-reflection` — the token is reflected only on the direct poisoned response
  (low; not a confirmed cache hit).

With deception enabled (default), path-confusion variants (`/path/<tok>.css`,
`/path;<tok>.js`) are compared with the original page and a random `.css` control: if a
sensitive path (`/account`, `/api/`, `/order`, `/me`, …) serves the same body (similarity
≥ 0.90) from the decoy while lacking `no-store`/`private` and the control differs, it reports
`cache-deception` (medium). A second follow-up records whether the decoy response looks
cached. `--no-deception` skips this. Output `cache.json` (per URL: base summary `status`,
`len`, `hash`, headers/cache summary, `probes`, `deception`, `findings`) — response bodies are
compared in memory only and not written. `report.md` gets `## Cache Poisoning / Deception Probe`;
NDJSON events `cache_probe` and `finding`.

## Two-session authorization differential (`authz`)

```bash
python bh.py authz -u https://target.com/api/orders/1001 --auth-a @a.txt --auth-b @b.txt
python bh.py authz -d target.com --urls-file urls.txt --auth-a "Cookie: sid=A" --auth-b "Cookie: sid=B"
python bh.py authz -u https://target.com/api/orders/1001 --json --quiet | jq -c 'select(.event=="finding")'
```

Requires both `--auth-a` and `--auth-b` (repeatable `Name: value`, or `@FILE` with one header
per line, `#` comments allowed; duplicate names are merged — cookies with `; `, others with
`, `). URLs come from `-u`, `--urls-file` (plain lines or a `urls.json`), or cached `urls.json`
with `-d`; destructive-looking URLs (logout/delete/remove) are skipped; `--max-urls` caps the
list (default 15). Each URL is fetched once with session A and once with session B using
`no_custom=True` and **no redirects**.

Both 2xx:
- URL carries an object ID (numeric path segment, UUID, long opaque token, or an ID-ish query
  param) → `authz-bola-candidate` (**medium** when bodies match ≥ 0.95/hash equal, **low**
  when they differ).
- No object ID and bodies differ (similarity < 0.80) → `authz-session-differential` (info;
  normal for `/me`-style endpoints).

One session 2xx and the other 401/403 → `authz-access-asymmetry` (low; the evidence notes
which side was allowed). Both denied → `authz-enforced` (no finding). Bodies and header
values are never stored: only status/length/hash, content-type, similarity, top-level JSON
keys and block class. Output `authz.json` merges by URL; `report.md` gets
`## Authorization Differential (Two-Session)`; NDJSON events `authz_probe` and `finding`.

## CDN / origin discovery (`origin`)

```bash
python bh.py origin -d target.com
python bh.py origin -d target.com --probe-aux --max-ips 20
python bh.py origin -d target.com --no-probe
python bh.py origin -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

Collects candidate IPs over **DoH** (apex `A`/`AAAA`, `CNAME`, `MX` target A records, SPF
`ip4:`/`ip6:` plus `include:`/`a:`/`mx:` host A/TXT records) and merges any IPs from cached
`hosts.json`. Detects the CDN/edge provider from response headers (`cf-ray`, `x-vercel-id`,
`x-amz-cf-id`, `x-fastly-*`, `x-akamai-*`, `x-azure-ref`, …) and CNAME suffixes
(`cloudfront.net`, `cloudflare.net`, `fastly.net`, `vercel-dns.com`, …), then fetches a
baseline from the public site (`-u URL` or `https://domain/`).

Unless `--no-probe`, primary public IPs (up to `--max-ips`, default 20) are probed with
`Host: <domain>` over HTTP then HTTPS (`no_custom`; redirects not followed). An IP is a
**direct origin** when it does not answer as a CDN edge itself and its response matches the
baseline via body-hash equality, body similarity ≥ 0.75, matching title, or a redirect back
to the domain — and only when the public baseline is behind a CDN. That becomes
`origin-direct-access` (medium, ref = IP). `--probe-aux` also probes SPF/MX-only (auxiliary)
candidates; `--no-probe` records DNS/CDN analysis only. Output `origin.json` (per domain:
dns summary, baseline summary, `candidates`, `aux_candidates`, `findings`); `report.md` gets
`## CDN / Origin Discovery`; NDJSON events `origin_probe` and `finding`.

## Backup mutation scan (`backups`)

```bash
python bh.py backups -u https://target.com/config.php
python bh.py backups -d target.com --max-urls 20 --max-candidates 250
python bh.py backups -d target.com --json --quiet | jq -c 'select(.event=="finding")'
```

Sources: with `-u` a file URL (a bare origin expands to `index.php`, `index.html`,
`config.php`, `app.js`); with `-d` up to `--max-urls` (default 20) URLs from cached
`urls.json`/`dirs.json` plus those seed paths on the first live origins. Each source is
mutated into classic backup names: append `.bak`, `.old`, `.orig`, `~`, `.save`, `.swp`,
`.tmp`, `.backup`; stem `.bak`, `.old`, `.zip`, `.tar.gz`; and vim `.<name>.swp`
(`--max-candidates`, default 250 total probes, GET only, no redirect follow).

Probes that are non-200/206, challenge pages, soft-404 responses (matching a random-path
baseline status+length/hash), or identical to the source body are dropped. Remaining bodies
must pass content validation: ZIP magic, SQL dump markers, `.env`-style `KEY=value` pairs,
`package.json`/`composer.json` JSON, source code markers (`<?php`, `function `, `import `…),
non-empty JSON, or secret-looking keys. Hits become `backup-file` findings: **critical** for
env with secret keys; **high** for env, SQL dump, ZIP, secrets-bearing content, or
code/config/JSON containing password/secret/api-key/token strings; **medium** otherwise.
Snippets in outputs are redacted and truncated. Output `backups.json` (per base origin:
`hits`, `findings`, `checked`, `blocked`); `report.md` gets `## Backup Mutation Scan`; NDJSON
events `backup` and `finding`.

## Same-origin crawl (`crawl`)

```bash
python bh.py crawl -u https://target.com --max-pages 30 --max-depth 2
python bh.py crawl -d target.com --max-pages 30
```

Bounded BFS crawl seeded from `-u URL`, or from `-d DOMAIN` (`https://domain/` + `http://domain/`
— the HTTPS root is dropped if it does not answer — plus up to 5 cached page URLs). It first
harvests `robots.txt` (Sitemap entries) and up to 4 `sitemap.xml` / sitemap-index documents per
start origin, then fetches HTML pages (up to `--max-pages` default 30, link depth up to
`--max-depth` default 2). Static assets (`.js`, `.css`, images, fonts, media, archives, docs,
`.map`, `.wasm`) and destructive-looking URLs (`logout`, `signout`, `delete`, `destroy`,
`unsubscribe`, `remove`) are never fetched as pages; off-domain links are ignored. Discovered
URLs (including assets and sitemap entries) are merged into `urls.json` and re-triaged into
`param_urls`/`file_urls`/`kw_urls`/`js_files` (capped at 5000 URLs) so `secrets`, `api`,
`api-probe`, `authz`, `cache` and `backups` can consume them. Challenge/blocked pages and
fetch errors are counted in `stats`; crawl itself produces no findings. Output `crawl.json`
(one record: `domain`, `start`, `pages`, `urls`, `stats`, `merged`, `findings[]`); `report.md`
gets `## Same-Origin Crawl`; NDJSON emits one `crawl` event per run.

## Retest / diff mode

```bash
python bh.py all -d target.com -o ./out_before
# ... time passes / target changes / you re-run ...
python bh.py all -d target.com -o ./out_after
python bh.py diff --old ./out_before --new ./out_after
```

`diff` reads the module JSON files from both directories (`hosts.json` → live hosts,
`secrets.json` → secrets with a value digest so key rotation registers as new, `dirs.json` →
paths with status, `fuzz.json` → fuzz findings + reflected host headers, `cors.json`,
`takeover.json` → confirmed/dangling/potential, `graphql.json`, `api.json`, `jwt.json` → offline
token findings, `sourcemaps.json` → source map exposure + embedded-source secrets,
`headers.json` → security header/CSP/HSTS/cookie-flag findings, `redirects.json` → redirect
chain + open-redirect findings, `params.json`, `exposure.json` → sensitive file/surface hits +
findings per origin, `wellknown.json` → well-known file inventory + analysis findings,
`dns.json` → DNS record audit findings, `oidc.json` → OIDC discovery + JWKS findings,
`api_probe.json` → live OpenAPI probe findings, `cache.json` → cache poisoning/deception
findings, `authz.json` → authorization differential findings, `origin.json` → direct-origin
findings, `backups.json` → validated backup-file hits, `crawl.json` → crawl findings) and
compares by stable keys, so wording/token
changes in evidence don't create false "new" findings.

- Outputs `diff.md` and `diff.json` into `-o DIR` (default `<new>/diff`).
- Each new/resolved item is printed and emitted as NDJSON (`event: "diff"`, `change: "new" |
  "resolved"`), followed by one `event: "diff_summary"` record.
- **Module awareness** — modules missing from the new run are ignored (not marked resolved);
  modules present only in the new run are treated as new (no baseline).
- `--only fuzz,cors,graphql` restricts comparison to selected modules.
- `--fail-on-new` exits with code **2** if any new medium/high/critical finding appears (useful
  for scheduled retest jobs); info/low-only additions still exit 0.
- Missing directories warn but don't crash; run against an empty baseline to seed.

## Hidden parameter discovery

```bash
python bh.py params -u https://target.com/search
python bh.py params -u https://target.com/search --probe --max-fuzz 8
python bh.py params -d target.com --max-urls 3 -w params.txt --max-words 120
```

- **Baseline vs control** — the target URL is fetched twice (baseline), then twice with a random
  query param `bhctl<hex>=bhxss<hex>` (control). Candidate names already present in the URL are
  skipped.
- **Candidates** — built-in list of ~180 common parameter names (`id`, `q`, `redirect`, `file`,
  `debug`, `callback`, `token`, `next`, `page`, `api_key`, …) or your own list via
  `-w/--wordlist` (one name per line, `#` comments ignored); `--max-words N` caps the list
  (default 0 = all).
- **Acceptance signals** — a param is accepted when any of these holds:
  - status differs from the control responses;
  - body length delta exceeds `max(40, 2 × control_spread + 10, 8% of median control length)`;
  - body hash differs while both control responses were identical (stable control);
  - the injected marker is reflected when neither control reflects it.
  Unstable/dynamic pages (random tokens, changing ads) don't trip the hash-only signal, and small
  length noise under the threshold is ignored.
- **Query-echo guard** — if the random control name or marker shows up in the control response
  body, the page echoes arbitrary query input, so every candidate body would differ from the
  control. In that case the hash-only signal is disabled, length deltas are adjusted by the
  candidate-vs-control name length, and `echo_target: true` is recorded in `params.json` (a
  notice is logged); status changes and unique marker reflection still surface real params.
- **Follow-up checks** — every accepted param gets a raw-XSS check (`"><bhxss…>`):
  `xss-reflected-raw` (high) when `<bhxss…>` survives unescaped, otherwise `reflection-encoded`
  (low) when the marker was reflected. With `--probe`, up to `--max-fuzz` accepted params per URL
  (default 5) also get the full `fuzz` probe set: `sql-error` (medium), `open-redirect` (medium
  on redirect-ish names), `path-traversal` (high on file-ish names).
- **Targets** — `-u URL` checks one URL. `-d domain` takes up to `--max-urls` (default 3) targets
  from cached `urls.json` (`param_urls`, `kw_urls`, `urls`, static assets skipped), falling back
  to live HTML discovery. `--threads` is capped at 10 for this command and `--delay` is honored.
- **Output** — `params.json` holds one record per URL: `url`, `tried`, `echo_target`,
  `baseline`/`control` (`status`, `len`, `stable`), `accepted` (`param`, `status`, `len`,
  `signals`, `evidence`) and `findings`. Re-runs on the same URL merge by URL, keeping earlier findings when `--probe` is
  omitted later. `report.md` gets a Hidden Parameter Discovery section; NDJSON emits
  `event: "param"` for accepted params and `event: "finding"` for the follow-up findings.
- `params` is **not** chained into `all --active` (it is request-heavy: 4 baseline/control
  requests + one per candidate name); run it explicitly on URLs that matter.

## Multi-run history

```bash
python bh.py history --root ./bh_runs
python bh.py history --runs ./run1 ./run2 ./run3 --only fuzz,params,graphql
python bh.py history --root ./bh_runs --json --quiet | jq -c 'select(.event=="history_summary")'
```

`history` reads existing run output directories — no target requests — and builds a trend
across them.

- **Run selection** — `--runs DIR [DIR...]` uses the directories in the order given. `--root DIR`
  takes every immediate subdirectory containing a known module JSON file (`hosts.json`,
  `secrets.json`, `dirs.json`, `fuzz.json`, `cors.json`, `takeover.json`, `graphql.json`,
  `api.json`, `jwt.json`, `sourcemaps.json`, `headers.json`, `redirects.json`, `params.json`,
  `exposure.json`, `wellknown.json`, `dns.json`, `oidc.json`, `api_probe.json`, `cache.json`,
  `authz.json`, `origin.json`, `backups.json`, `crawl.json`), sorted naturally (`run2` before `run10`); if the root itself is a run dir it is
  used directly.
- **Per-module state** — each module is compared against its latest known state, so a module
  that was skipped in an intermediate run is carried over (listed under `skipped_modules`) and is
  neither falsely reported as new nor as resolved. New-only modules count as new.
- **Timeline** — one row per run: `new`, `new_high_medium`, `resolved`, `unchanged`, `open`,
  `modules`, `skipped_modules`.
- **Open findings** — the currently open set across all known modules with `first_seen`,
  `first_seen_index`, `last_seen`, `age_runs`, `runs_present`. A finding that is resolved and later
  reappears is treated as new again. Sorted by severity.
- **Output** — `history.md` + `history.json` in `-o DIR` (default `bh_out/history`). NDJSON:
  `history_timeline` per run, `history_open` per open finding, one `history_summary`. `--only
  MOD1,MOD2` filters modules, `--json`/`--quiet`/`--color` behave like the other commands.
- `--runs`/`--root` is required; missing run dirs warn but don't crash (an empty run is counted
  with zero findings).

## Continuous monitoring (`watch`)

```bash
# one full cycle (recon → urls → secrets → jwt → takeover → cors → fuzz → graphql → api → sourcemaps → headers → redirects → exposure → wellknown → dns → oidc)
python bh.py watch -d target.com --root ./bh_runs

# include hidden-param discovery, then monitor hourly for 6 cycles
python bh.py watch -d target.com --root ./bh_runs --params --iterations 6 --interval 3600

# active-only cycle on cached runs (fast; needs a previous run or --seed)
python bh.py watch -d target.com --root ./bh_runs --modules takeover,cors,fuzz,graphql,api,sourcemaps,headers,redirects,params,exposure,wellknown,dns,oidc

# monitor one endpoint (URL mode: cors,fuzz,graphql,api,params,exposure,wellknown,dns,oidc,cache,authz,backups,crawl)
python bh.py watch -u https://target.com/api/me --root ./bh_runs --modules params,fuzz,cors,api

# CI / cron: exit 2 when a new medium/high/critical finding appears
python bh.py watch -d target.com --root ./bh_runs --fail-on-new --color never

# alert on new findings: generic JSON webhook (Slack/Teams-compatible endpoints, ntfy, …)
python bh.py watch -d target.com --root ./bh_runs --webhook https://hooks.example/notify

# Discord webhook gets Discord's content format automatically
python bh.py watch -d target.com --root ./bh_runs --webhook https://discord.com/api/webhooks/123/abc
```

`watch` is the automation layer on top of `diff` + `history`:

- **Cycles** — each cycle writes `ROOT/run-<timestamp>/` and runs the selected modules into it.
  `--iterations N` (default 1, `0` = until Ctrl+C) and `--interval SECONDS` control the loop.
- **Module selection** — `--modules recon,urls,secrets,jwt,takeover,cors,fuzz,graphql,api,api-probe,cache,authz,origin,backups,crawl,sourcemaps,headers,redirects,params,exposure,wellknown,dns,oidc`
  (canonical order is always used). Defaults: domain mode = full pipeline without `params`
  (add `--params`), i.e. `recon,urls,secrets,jwt,takeover,cors,fuzz,graphql,api,sourcemaps,headers,redirects,exposure,wellknown,dns,oidc`;
  URL mode (`-u`)
  = `cors,fuzz,graphql,params` (`api`, `exposure`, `wellknown`, `dns`, `oidc`, `cache`,
  `authz`, `backups` and `crawl` are URL-capable and allowed when selected explicitly).
  Domain-only modules (`recon`, `urls`, `secrets`, `jwt`, `takeover`, `api-probe`, `origin`,
  `sourcemaps`, `headers`, `redirects`) are rejected with `-u`. The v1.19 modules (`api-probe`,
  `cache`, `authz`, `origin`, `backups`, `crawl`) are **opt-in** via `--modules` so scheduled
  monitors keep their runtime; `authz` additionally needs `--auth-a`/`--auth-b` headers (run it
  directly, not through `watch`).
  `-w/--wordlist` is passed to `params` (param names) and to `jwt` (HMAC secret candidates);
  `--max-files` (default 25) and `--no-guess` are passed to `sourcemaps`; `--max-urls` is passed
  to `headers`, `redirects`, `exposure` and `wellknown` (domain mode); `--max-hops` (default 10)
  and `--no-probe` are passed to `redirects`; `--selectors` is passed to `dns` and
  `--max-candidates` (default 4) to `oidc`.
- **Cache seeding** — when a cycle skips `recon`/`urls`/`secrets`, `hosts.json`/`urls.json`/
  `secrets.json` are copied from `--seed DIR` or the newest previous run dir that has them, so
  active-only cycles (including `jwt`-only cycles) work across invocations. The seeded files
  also stay inside the cycle dir, so the next cycle can seed again.
- **Per-cycle diff** — the cycle's findings are compared against the accumulated open state of all
  previous runs (module-aware, same keys as `diff`/`history`). New/resolved items are logged and
  emitted as `event: "diff"` with a `cycle` field, followed by `event: "watch_cycle"`.
- **Baseline safety** — when `ROOT` has no previous runs, the first cycle only seeds the baseline:
  findings are recorded in the cycle/history but not treated as regressions, so a fresh CI cache
  never fails on its first run.
- **Regression stop** — with `--fail-on-new`, the loop stops at the first cycle that finds new
  medium/high/critical findings and exits **2** (CI-friendly). Info/low additions don't fail.
- **Webhook alerts** — `--webhook URL` POSTs a JSON payload on every cycle **with new findings**
  (`new`, `new_high_medium`, `resolved`, `open`, run dir, plus up to 25 findings capped at 300
  chars each). Discord webhook URLs (detected by host/path) are rewritten to Discord's
  `{"content": ...}` format with up to 10 findings. The POST deliberately bypasses `--scope`
  and the `--max-requests` budget (alerts must survive budget exhaustion), sends only
  `Content-Type`/`User-Agent` — never your custom target headers — and failures are logged
  without ever raising.
- **History** — after the loop, `ROOT/history/history.md` + `history.json` are written from all run
  dirs (`--no-history` skips this). The `history` command can read the same root later.
- **NDJSON** — `--json` streams module findings, per-cycle `diff` events, `watch_cycle`, and the
  history records on stdout; human logs go to stderr. `--quiet` keeps `[+]`/`[!]` lines only.

### Scheduled regression in GitHub Actions

`.github/workflows/regression.yml` runs one `watch` cycle on a schedule and persists the run
history between jobs with `actions/cache`:

1. Set repository variable `BH_TARGET_DOMAIN` (Settings → Secrets and variables → Actions →
   Variables) to a domain you are authorized to test. Optionally set `BH_TARGET_MODE` to
   `full` (default), `recon`, or `active`.
2. The workflow restores `bh_runs/`, runs the cycle with `--fail-on-new`, saves the cache and
   uploads `bh_runs/` as an artifact. New medium/high findings turn the job red.
3. Trigger manually with **Run workflow** (custom domain/mode/fail-on-new) or let the daily
   `06:00 UTC` schedule run. With no target configured, the job exits green with a notice.
   Add auth headers by extending the `Run monitor cycle` step (e.g. `-H "Authorization: ..."`
   from a repository secret) if the target requires a session.

## Export (`export`)

```bash
# default: HTML + PDF + checklist.md + findings.csv (+ export.json)
python bh.py export --dir ./bh_out/target.com

# -d / -u resolve the source dir to bh_out/<host>
python bh.py export -d target.com
python bh.py export -u https://target.com/api/me

# filter + custom title + output dir
python bh.py export --dir ./bh_out/target.com --min-severity medium --only fuzz,cors,graphql
python bh.py export --dir ./bh_runs/run-20261220-060000 --format html,pdf --title "Q4 retest" -o ./deliverable

# machine-readable stream
python bh.py export --dir ./bh_out/target.com --format csv --json --quiet | jq -c 'select(.event=="export_summary")'
```

`export` turns a previous run directory into a deliverable without making any network requests:

- **Source** — `--dir DIR` directly, or `-d DOMAIN` / `-u URL` to resolve `bh_out/<host>`.
  Missing source dirs warn but still produce a valid empty export.
- **Selectors** — `--min-severity info|low|medium|high|critical` (default `info`) and
  `--only fuzz,cors,...` narrow the set before IDs and summary are built.
- **Normalization** — findings are collected with the same module-aware normalizer as
  `diff`/`history`, deduplicated by key, severity clamped to the five known levels, sorted by
  severity → module → type → URL → param, and numbered `F-001`, `F-002`, ….
- **Finding hints** — each type gets a short manual-verification hint (e.g. raw XSS → confirm
  execution in a browser; `origin-reflect` → prove a credentialed cross-origin read; secret →
  verify liveness read-only and rotate). Every finding carries the same 5-step checklist:
  *In scope · Reproduced manually · Impact confirmed · Evidence captured (secrets/PII redacted) ·
  Reported*.
- **Outputs** (`-o DIR`, default `<source>/export/`):
  - `report.html` — single self-contained print-ready page: inline CSS/JS, severity summary
    cards (click to filter), text search, per-finding interactive checkboxes with a progress
    counter, Print / Save as PDF button, `@media print` + `@page` rules. All finding data is
    HTML-escaped; no external fonts, scripts or requests.
  - `report.pdf` — native PDF 1.4 written with stdlib only (Helvetica / Helvetica-Bold /
    Courier base-14 fonts), wrapped text, severity colors and a `Page N of M` footer. Text is
    ASCII/Latin-1; characters outside that range render as `?`.
  - `checklist.md` — Markdown checkbox checklist (5 `- [ ]` items per finding) with module
    counts and verification hints.
  - `findings.csv` — one row per finding (`id`, `severity`, `module`, `type`, `url`, `param`,
    `location`, `evidence`, `verify_hint`, `checklist_done`, `checklist_total`). Cells starting
    with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` to neutralize spreadsheet formula
    injection.
  - `export.json` — always written: generated timestamp, tool version, target, source dir,
    summary (by severity/module, checklist item count), checklist labels and full finding items.
  - `report.sarif` — SARIF 2.1.0 log (when `sarif` is selected): one rule per finding type
    (short/full description = module/severity + the verification hint), one result per finding
    with level mapping (critical/high → `error`, medium → `warning`, low/info → `note`),
    `partialFingerprints.bhFindingId` for stable dedup across runs, URL locations and severity/
    module/type properties — importable in GitHub code scanning, GitLab, VS Code SARIF viewers.
- **Formats** — `--format html,pdf,md,csv,sarif` (default `html,pdf,md,csv`); `export.json` is
  always emitted. `checklist` is accepted as an alias for `md` (produces `checklist.md`).
  Unknown format names are ignored with a warning.
- **NDJSON** — `--json` emits one `export_finding` per item plus one `export_summary` on stdout
  (logs on stderr). `--quiet`, `--color`, `--config`/`--profile` behave like other commands.
- **No new target requests** — export only reads local run JSON files.

## Triage queue (`triage`)

```bash
# build the queue from a previous run (offline, no requests)
python bh.py triage --dir ./bh_out/target.com

# -d / -u resolve the source dir to bh_out/<host>; -o moves the outputs elsewhere
python bh.py triage -d target.com
python bh.py triage -u https://target.com/api/me -o ./queue

# narrow + cap
python bh.py triage --dir ./bh_out/target.com --min-severity medium --only fuzz,cors,graphql
python bh.py triage -d target.com --top 25

# machine-readable stream
python bh.py triage --dir ./bh_out/target.com --json --quiet | jq -c 'select(.event=="triage_item")'
```

`triage` reads the same module JSON files as `export`/`diff`/`history` and turns them into a
prioritized work queue — what to fix or report first, without re-probing anything:

- **Scoring** — each finding gets a deterministic 0–100 score: severity weight
  (critical 100, high 80, medium 50, low 20, info 5) plus an exploitability boost matched
  against the finding type (best rule wins): confirmed `.env`/`.git` exposure or confirmed
  takeover **+20**, secrets / weak JWT / `alg=none` **+15**, SQL error / RCE / SSTI / traversal /
  IDOR / auth-bypass **+12**, reflected XSS / open redirect / host-header injection / CORS
  misconfig **+8**. The total is clamped to 100.
- **Priority** — score ≥ 75 → **P1** (fix now), ≥ 45 → **P2** (schedule), else **P3** (backlog).
- **Ordering** — items are sorted by score descending, then module/type/URL/param, and numbered
  `T-001`, `T-002`, … (stable within one queue).
- **Filters** — `--min-severity info|low|medium|high|critical` (default `info`) and
  `--only fuzz,cors,...` run before scoring; `--top N` caps the queue after scoring.
- **Outputs** (`-o DIR`, default = the source dir):
  - `triage.json` — generated timestamp, tool version, target, source dir, summary
    (`by_priority`, `by_severity`, `by_module`, filters) and the projected items
    (`id`, `priority`, `score`, `module`, `type`, `severity`, `url`, `param`, `location`,
    `evidence`, `hint`).
  - `triage.md` — checkbox queue grouped in `## P1 — Fix now`, `## P2 — Schedule`,
    `## P3 — Backlog` sections; each item lists severity, module/type, score, URL, param,
    evidence and the verification hint.
- **NDJSON** — `--json` emits one `triage_item` per item plus one `triage_summary` on stdout
  (logs on stderr). `--quiet` keeps `[+]`/`[!]` lines.
- **No new target requests** — `triage` is pure post-processing of local files.

## Scope filtering & rate limiting

Global flags available on every command:

- **`--scope FILE`** — allowlist, one entry per line (`#` comments, blanks skipped):
  - `example.com` or `*.example.com` — the host itself and all subdomains;
  - `https://api.example.com/v1` — URL prefix (`url.startswith`).
  Target requests to anything else are skipped before they leave the machine (one info line is
  logged). OSINT sources (crt.sh, Wayback, CommonCrawl, OTX, urlscan, certspotter, rapiddns) and
  DoH never match the gate — they talk to third-party providers, not the target — but they still
  count against the request budget. A missing file or an invalid `--exclude` pattern exits with
  an argparse error before any request is sent.
- **`--exclude REGEX`** — skip target URLs matching this regex (matched against the full URL).
  Combined with `--scope`, the exclude wins first.
- **`--rps N`** — global requests-per-second cap, enforced across all threads via a shared
  governor (default `0` = unlimited).
- **`--max-requests N`** — total request budget for the run; once spent, further target requests
  are skipped (logged once). Useful for staying inside a program's rate-limit rules.
- **`--retries N`** — extra attempts for transient **transport** failures only (connection
  reset, timeout, refused, DNS error) per request; default `0` (no retries). Backoff between
  attempts is `min(0.5 × 2^attempt, 4.0)` seconds. HTTP-level responses are never retried
  here — 429/503 are handled by the Retry-After rule below.
- **Retry-After** — HTTP 429/503 responses automatically honor the `Retry-After` header
  (delta-seconds or HTTP-date), capped at 60 seconds, in both `http()` and the header-audit
  request path.

```bash
# only probe what's listed, at 5 req/s, hard-capped at 200 requests
python bh.py all -d target.com --scope scope.txt --rps 5 --max-requests 200
```

## Terminal output

`bh.py` renders a colored header, boxed section banners, a live progress bar and a summary
box at the end of every command.

- **Auto by default** — ANSI is enabled only when stdout is a TTY. Redirecting to a file,
  piping into `tee`/`grep`, or running under CI produces plain text with no escape codes.
- **`NO_COLOR=1`** disables colors even in a terminal.
- **`--color auto|always|never`** overrides the detection per run.
- **Legacy consoles** — if the active code page cannot encode the box-drawing characters,
  they fall back to ASCII (`+ - |`) automatically instead of raising `UnicodeEncodeError`.
- **Progress bar** — drawn only on a TTY, so it never pollutes logs.
- **`--quiet`** — hides header, banners, summary box and `[*]` info lines; findings (`[+]` /
  `[!]`) are still printed.
- **`--json`** — every finding is emitted as one NDJSON object on stdout, and all human logs
  are redirected to stderr, so `bh.py ... --json | jq` stays parseable.
- **Machine output** — `*.json` and `report.md` never contain ANSI escapes.

## Sample output

```
  ────────────────────────────────────────────────────────────────
  ◆ bh.py v1.19  · Bug Hunter Lite  · zero-dep recon
  ────────────────────────────────────────────────────────────────

  ╭────────────────────────────────────────────────────────────────╮
  │ ▸ RECON: example.com                                           │
  ╰────────────────────────────────────────────────────────────────╯
  [*] enumerating passive sources...
  [+] crt.sh               6 hosts
  [+] certspotter          2 hosts
  [+] hackertarget         2 hosts
  [+] rapiddns             2 hosts
  [+] urlscan              2 hosts
  [*] total unique subdomains: 8
  [*] probing live hosts...
  [+] 200 example.com                                   Cloudflare
  [+] 200 www.example.com                               Cloudflare

  ╭────────────────────────────────────────────────────────────────╮
  │ ▸ RECON COMPLETE                                               │
  ├────────────────────────────────────────────────────────────────┤
  │ live hosts  2 / 8                                              │
  │ tech stack  Cloudflare                                         │
  │ sec headers 2 missing                                          │
  │ json        bh_out\example.com\hosts.json                      │
  │ report      bh_out\example.com\report.md                       │
  ╰────────────────────────────────────────────────────────────────╯

[*] elapsed: 5.0s
```

## Output

```
bh_out/<domain>/
├── hosts.json     # subdomain, IP, status, server, title, tech, missing headers
├── urls.json      # all URLs (archive + live) + param/file/keyword triage + js_files
├── secrets.json   # secret hits per JS file
├── dirs.json      # directory brute results (status, size, redirect target)
├── fuzz.json      # param-fuzz findings + host-header probes + CRLF/IDOR/method probes
├── cors.json      # per-URL CORS probes and findings
├── takeover.json  # per-host CNAME chain, provider, verdict, evidence
├── graphql.json   # per-endpoint GraphQL probe results + findings
├── graphql_schemas.json  # raw introspection schemas when enabled
├── api.json       # per-URL OpenAPI/Swagger specs: endpoints, auth schemes, sensitive ops, findings
├── jwt.json       # offline JWT audit: token metadata, bounded claims, weak-secret crack, findings
├── sourcemaps.json  # exposed source maps: sources, embedded-source counts, secrets, findings
├── headers.json   # per-URL security headers/CSP/HSTS summary, cookie attributes (no values), findings
├── redirects.json # per-URL redirect chain hops, final status, probes, meta/JS redirects, findings
├── params.json    # per-URL hidden-param discovery: baseline/control, accepted params, findings
├── exposure.json  # per-origin sensitive file/surface hits (content-validated) + findings
├── wellknown.json # per-origin well-known/config file inventory + analysis findings
├── dns.json       # DNS record audit over DoH: records, policy TXTs, dangling NS/MX, findings
├── oidc.json      # OIDC discovery candidates: endpoints, features, JWKS summary, findings
├── api_probe.json # OpenAPI live probes: verdict, unauth/auth summaries, findings
├── cache.json     # cache poisoning/deception probes per URL + findings
├── authz.json     # two-session differential per URL: status/hash/similarity, verdict, findings
├── origin.json    # CDN/origin discovery: dns, baseline, candidates, aux_candidates, findings
├── backups.json   # backup mutation hits per origin (content-validated, redacted snippets)
├── crawl.json     # same-origin crawl: pages, discovered URLs, stats, merge counts, findings
├── nuclei.json    # imported nuclei hits: template id, severity, matched URL, findings (written by `ingest`)
├── httpx.json     # imported httpx probe rows: tech/headers/status + findings (written by `ingest`)
├── triage.json    # triage queue: T-NNN ids, priority/score, summary (written by `triage`)
├── triage.md      # triage queue as P1/P2/P3 markdown checkboxes (written by `triage`)
└── report.md      # cumulative report
```

`diff` writes `diff.md` and `diff.json` to `-o DIR` (default `<new>/diff/`).
`history` writes `history.md` and `history.json` to `-o DIR` (default `bh_out/history/`).
`watch` writes each cycle to `ROOT/run-<timestamp>/` and the trend report to
`ROOT/history/history.md` + `history.json`.
`export` writes `report.html`, `report.pdf`, `checklist.md`, `findings.csv`, `export.json`
and (with `--format sarif`) `report.sarif` to `-o DIR` (default `<source>/export/`).
`ingest` merges nuclei/httpx files into `nuclei.json`/`httpx.json` in the run dir and
regenerates `report.md`.

`report.md` contains: summary table, live hosts table, missing security headers, resolving-
but-dead hosts, parameterized URLs, sensitive files, JS secrets/endpoints, directory brute
results (with redirect targets), parameter fuzzing, host-header/CRLF/IDOR/method probes, CORS
misconfiguration, takeover candidates, GraphQL endpoints/findings, OpenAPI/Swagger specs
(sensitive operations + declared auth), offline JWT analysis (token metadata, claims keys,
findings), source map exposure (map table, findings, sample source paths), HTTP header & cookie
audit (per-URL table, findings, cookie attributes without values), redirect chain audit
(per-URL final status/hops/stopped, hop table, findings), sensitive file exposure
(per-origin hits with severity/evidence), well-known files & configuration (inventory +
analysis findings), DNS record audit (records, policy checks, dangling targets), OIDC
discovery audit (candidates, endpoints, JWKS hygiene), API live probe, cache poisoning/
deception probes, authorization differential, CDN/origin discovery, backup mutation scan,
same-origin crawl, hidden parameter discovery (accepted params + follow-up findings), imported
nuclei/httpx sections
(`## Imported Nuclei Findings` with template/severity/URL and `## Imported httpx Probes`
with tech/status rows), and a next-steps checklist.

## How detection works

**Wildcard DNS** — resolve `<random>.domain`. If it answers, every host resolving only to
that IP set is dropped.

**Soft-404** — request a random path first, record status and body length. Any later path
with the same status and a body length within 60 bytes is treated as "not found".

**Challenge / WAF handling** — challenge interstitials are detected from body markers and
`x-vercel-mitigated` / `cf-mitigated` headers. WAF deny pages (`deny`) are ignored instead of
being reported as paths. If ≥25% of a dir pass is challenged, `dirs` pauses, lowers
concurrency and retries only the blocked paths once (with at least 0.25s spacing).

**Redirects in `dirs`** — requests are sent without auto-following redirects, so a 301/302/
307/308 is recorded with its `Location` target instead of being misreported as a 200 page.

**Live HTML discovery** — fetches the live homepage and `robots.txt`, extracts same-domain
`<script src>`, `<link href>` and `<a href>` URLs, follows up to 5 concrete `Disallow` paths
(skipping wildcards) and picks up `Sitemap:` URLs. A `localhost`/`127.0.0.1` sitemap in
`robots.txt` is logged as a note. This runs even when Wayback returns 429 or has no history.

**Security headers** — every live host is audited for `Content-Security-Policy`,
`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`,
`Strict-Transport-Security` and `Permissions-Policy`; missing ones are listed per host in
`report.md`.

**Tech fingerprint** — 36 signatures over headers + first 60 KB of body (CDN, server,
framework, CMS, analytics, captcha).

**Secret patterns** — 26 regexes covering cloud keys, payment keys, VCS tokens, chat
webhooks, JWTs, private key blocks, DB URLs with inline credentials, and generic
`api_key = "..."` assignments.

**URL triage** — three buckets: has query string, matches sensitive extension
(`.env`, `.git`, `.bak`, `.sql`, `.zip`, `.pem`...), or matches keyword
(`redirect=`, `file=`, `id=`, `next=`, `callback=`...) — i.e. IDOR/SSRF/open-redirect
candidates.

**Parameter fuzzing** (`fuzz`) — read-only GET probes against query parameters:
- `xss-reflected-raw` (high): injects a unique `bhxss<hex>` marker, then `"><bhxss<hex>>`;
  reported only when the raw `<bhxss…>` tag survives unescaped in the response.
- `reflection-encoded` (info): marker reflected but angle brackets are encoded.
- `sql-error` (medium): injects `'` and matches DB error signatures (MySQL, PostgreSQL,
  MSSQL, Oracle, SQLite, Sequelize); skipped if the baseline page already errors.
- `open-redirect` (medium): only for redirect-ish params (`next`, `redirect`, `url`, `return`,
  `callback`...); injects `https://example.com/bh-<hex>` and checks `Location` or body.
- `path-traversal` (high): only for file-ish params; injects `../../../../../../etc/passwd`
  and looks for `root:x:0:0:`.
- Host header probes: sends `Host: bh<hex>.example.com` and the same via `X-Forwarded-Host`
  without following redirects; reports reflection in `Location` or body.
- CRLF/header-injection probe (`--no-crlf` to skip): sends `x%0d%0aX-Bh-Crlf: <hex>` per
  param; a decoded split that lands in a response header shows up as its own parsed header
  and becomes a high `crlf-injection`.
- IDOR mutation probe (`--no-idor` to skip): for ID-like param names (`id`, `uid`, `order_id`,
  `account`…, never `page`/`limit`/`sort`/`lang`) with numeric, 32-hex or UUID values, the
  value is mutated (n→n+1 / random same-shape) and a 200 whose body changes — without an
  error-page marker — becomes a medium `idor-suspect` (heuristic: confirm ownership with a
  second authorized account).
- HTTP method probes (`--no-methods` to skip): `OPTIONS` `Allow`/`Public` is parsed and
  advertised state-changing verbs (`PUT`, `DELETE`, `PATCH`, `PROPFIND`…) become a low
  `method-unsafe-allowed`; a `TRACE` request carrying `X-Bh-Trace: <hex>` that echoes the
  header back is a medium `trace-xst` (cross-site tracing).
- Requests are capped by `--max-urls` (default 10) and `--max-params` (default 8) and honor
  `--delay`.

**Body fuzzing (opt-in)** — `--post-json TEMPLATE` (raw JSON or `@file.json`) and
`--post-form "a=1&b=2"` require `-u URL` and only run when the flag is given. For JSON, every
scalar leaf (including array items, reported as dotted paths like `user.name` or `items.1.q`)
is replaced with the same probes — marker / raw-XSS, `'` SQL error, redirect payload on
redirect-ish keys, `/etc/passwd` payload on file-ish keys — and the endpoint is called with
`POST` + matching `Content-Type` for each probe. Findings are tagged `location: json` or
`location: form` in `fuzz.json`, the NDJSON stream and the report table.

**CORS** (`cors`) — sends GET with two arbitrary origins plus `Origin: null`, then an OPTIONS
preflight with `Access-Control-Request-Method: GET`. Reports:
- `origin-reflect` — high when `Allow-Credentials: true` and at least two arbitrary origins
  are reflected; medium otherwise.
- `null-origin` — high with credentials, medium otherwise.
- `wildcard` — `ACAO: *` (info; not exploitable with credentialed requests by spec).
- `preflight-reflect-credentials` — OPTIONS reflects the origin with credentials (high).

**Takeover** (`takeover`) — resolves the CNAME chain via DNS-over-HTTPS (Cloudflare, fallback
Google), matches the target against known provider suffixes (GitHub Pages, Heroku, S3, Azure,
Shopify, Netlify, Vercel, Fastly, Zendesk, etc.) and looks for the provider's dangling
fingerprint in the response body. Verdicts: `confirmed` (fingerprint match), `dangling-dns`
(CNAME target has no A/AAAA), `potential` (provider CNAME still responding), `safe`,
`no-cname`.

**GraphQL** (`graphql`) — confirms endpoints with `POST {__typename}` (JSON `data` or `errors`
envelope), then separately checks the HTML landing page for GraphiQL/Playground/Apollo Sandbox
markers, invalid-field errors for `Did you mean` suggestions and stack traces, `GET ?query=`
execution, array batching, and full introspection (POST, GET fallback). Introspection is
summarized into types/queries/mutations/subscriptions; mutation names matching a sensitive
pattern are listed for review. Root query fields without required arguments are probed with
minimal read-only selections (bounded by `--max-probes`, only when no custom auth headers are
set). Mutations are never executed. Raw schema is saved to `graphql_schemas.json`.

**OpenAPI / Swagger** (`api`) — sends GET requests only to candidate spec/doc URLs: JSON specs
(`openapi`/`swagger` + `paths`), YAML specs (small indentation-based reader) and HTML API-docs
pages (Swagger UI / ReDoc / Rapidoc / Scalar; referenced spec URLs are extracted and tried
first). For each spec it resolves the base URL (OpenAPI 3 `servers` with variable defaults,
Swagger 2 `host`/`basePath`/`schemes`, else spec origin), collects declared auth scheme names
and every operation with its effective auth (`security: []` overrides global to "no auth
declared") and merged parameters, then flags sensitive-looking operations matching keywords
(`admin`, `internal`, `token`, `password`, `export`, `delete`, `grant`…). Sensitive ops with no
declared auth become medium findings; declared-auth ones become info. Stored endpoints are
capped at 500/spec, findings at 25/spec, params at 15/op. API operations are never called.

**JWT** (`jwt`) — fully offline; never contacts the target. Compact tokens come from
`secrets.json` (entries named `JWT` or values starting with `eyJ`), repeatable `--token`, or
JWT-shaped strings extracted from `--file`. Header and payload are base64url-decoded (leading
`Bearer ` stripped, JSON-object payload required; JWE/invalid compact strings skipped), then
HS256/384/512 signatures are checked with `hmac.compare_digest` against ~220 built-in weak
secrets plus an optional `-w` wordlist. `alg`, `exp`, `nbf`, `kid`, `jku`/`x5u`/`jwk` and
privileged/PII claim names are evaluated into severity-sorted findings. Stored claims are
bounded (100 top-level keys, strings ≤300 chars, nested values ≤600 chars); raw tokens are never
written — only `jwt-<sha256[:12]>`, a 14-char hint and decoded metadata.

**Source maps** (`sourcemaps`) — GETs JS bundles and `.map` URLs only. For a JS response the map
reference comes from the `SourceMap`/`X-SourceMap` header, a `//# sourceMappingURL=` line or
`/*# sourceMappingURL= */` block directive (last one wins), an inline `data:` URI (base64 or
URL-encoded JSON, decoded in memory) or, when nothing is declared, the guessed `<js path>.map`
on the same origin (`--no-guess` turns guessing off, non-JS content is never guessed). Maps must
be HTTP 200 JSON objects with `sources` or `sections`; index-map `sections` are flattened up to 4
levels, `sourceRoot` is joined to relative paths, duplicates are collapsed and paths are capped
at 300 per map. Each embedded `sourcesContent` string is scanned with the 26 secret regexes
(deduped by pattern + value digest + source path, capped at 50 hits); JWT matches are redacted
as `<hint> (redacted)`. Findings: `sourcemap-secret` (high, embedded secret),
`sourcemap-sources-content` (medium, original source embedded), `sourcemap-exposed` (low,
reachable external map) and `sourcemap-inline` (low, inline `data:` map).

**Headers** (`headers`) — read-only GET per candidate URL (redirects followed, final
URL/scheme used). Every `Set-Cookie` line and duplicate CSP header is captured; challenge
responses are skipped. CSP policies are parsed per directive (`script-src-elem` →
`script-src` → `default-src`), and because browsers enforce every policy, `unsafe-inline` /
`unsafe-eval` are reported only when all enforced policies allow them (a nonce, hash or
`'strict-dynamic'` neutralizes `'unsafe-inline'`). HSTS `max-age`/`includeSubDomains`/`preload`
are parsed and only evaluated on HTTPS responses. Cookies are reduced to name + attributes at
parse time — the value is never kept. Findings: `header-csp-unsafe-inline` (medium),
`cookie-missing-secure`/`cookie-missing-httponly` (low, medium for sensitive names),
`header-csp-missing`, `header-csp-unsafe-eval`, `header-csp-wildcard`, `header-hsts-missing`,
`header-hsts-short`, `header-xfo-missing`, `header-xcto-missing`,
`cookie-samesite-missing`, `cookie-prefix-misconfig` (low), plus info-level report-only CSP,
HSTS subdomain, Referrer-Policy, Permissions-Policy, SameSite=None and server-disclosure
findings. Cache policy is analyzed from `Cache-Control`/`Age`/`X-Cache`/`CF-Cache-Status`:
`cache-auth-shared` (high, shared-cache hit + `Set-Cookie` on a sensitive path),
`cache-hit-sensitive` (medium), `cache-no-store-missing` (low) and `cache-shared-private`
(public + cookies) — all evidence-gated so ordinary responses stay silent.

**Redirects** (`redirects`) — requests candidates without redirect-following and walks each
chain hop-by-hop: only `301/302/303/307/308` with a `Location` header continue, targets are
resolved with `urljoin`, and the walk stops before ever requesting a hop that leaves the scope
(registrable base domain for `-u`, the `-d` domain for domain mode), at a revisited URL (loop),
at `--max-hops` (default 10), at `javascript:`/`data:`/`vbscript:` `Location` values, at challenge
pages or on transport errors. An HTTPS→HTTP hop is a medium downgrade finding; off-scope hops
(info), dangerous schemes, loops, chains over 5 hops and truncation are lower-severity findings.
A final HTTP 200 body is scanned for meta-refresh and absolute/protocol-relative JS
`location` redirects (external JS targets only are flagged). Redirect-ish or URL-valued query
params (max 5) are probed with `https://bhro<hex>.example/` (reserved TLD, never fetched);
reflection of the probe host in `Location`, a meta-refresh or a JS redirect is a high
`redirect-open-param` finding. Findings are sorted by severity and capped at 40 per URL.

**Exposure** (`exposure`) — GETs each sensitive path on every base origin with a per-origin
soft-404 baseline (random path) and a content validator per path type: `.env` needs ≥2
`KEY=value` lines among the body lines, `.git/HEAD` a `ref: refs/…` line or 40-hex SHA,
`.git/config` an INI section, `.svn/entries` SVN XML/version+`dir`, `package.json`/
`composer.json` parsed JSON with expected keys, `phpinfo.php` phpinfo markers, Actuator
Spring-JSON keys, Apache/Tomcat status markers, Prometheus `# HELP`/`# TYPE` lines, pprof
`goroutine profile:`. Weak validators (backup source text, SQL dumps, ZIP magic) additionally
require the status/length to differ from the baseline, so catch-all 200 pages never match.
401/403 are ignored; challenge pages mark the origin blocked. Secret-looking keys inside a
`.env` escalate the finding to critical.

**Well-known** (`wellknown`) — GETs 9 config/manifest files per origin (same baseline +
validator discipline), then analyzes content: robots `Disallow` paths against a sensitive-path
keyword list, sitemap `<loc>` schemes and host scope, security.txt `Contact:`/`Expires:`
(fields parsed with a bounded date parse), change-password form markers, WebFinger XRD tags,
assetlinks/AASA JSON app-link keys, manifest name/icons/start_url keys. Dual-path targets are
deduplicated per origin; findings are analysis results, not raw fetches.

**DNS** (`dns`) — queries the apex and policy names over public DoH with automatic endpoint
failover (no raw-DNS dependency), parses SPF/DMARC/MTA-STS/TLS-RPT TXTs and DKIM selector
inventory, probes a random label for wildcard DNS, then resolves every NS/MX target through
DoH to detect dangling delegations. Missing-record verdicts are suppressed when the
corresponding lookup failed, so a dead resolver never fabricates findings.

**OIDC** (`oidc`) — derives issuer candidates from the URL path (origin + first segments) or
common domain prefixes, fetches `/.well-known/openid-configuration` from each, then audits the
document (issuer match, plain-http endpoints, PKCE/S256, implicit/hybrid response types,
unauthenticated dynamic registration) and the JWKS (empty, symmetric `oct` keys, `alg=none`,
RSA modulus < 2048, missing `kid`, unreachable `jwks_uri`). Discovery responses are public by
design — the findings are configuration weaknesses, not "the doc is exposed".

**API live probe** (`api-probe`) — builds probe URLs from `api.json` endpoints (path
placeholders and required query params filled with harmless `1`/`bhprobe` values), sends each
GET endpoint once with no custom headers and once with the configured custom headers, and
never calls non-GET methods (only `OPTIONS` to record `write-skipped`). A reading is
`accessible` only for a 2xx non-HTML response with a non-empty body (JSON, object/array or
plain text); challenge/WAF pages and redirects are classified separately. A finding requires
an accessible unauthenticated response; severity is high when the spec declares auth or the
path/operation matches a high-risk keyword, else medium.

**Cache probes** (`cache`) — every request uses a cache-buster query param (`bhcb=<hex>`) so
probe pairs never touch the same cache key as the base page. For each unkeyed header the
poison request injects a unique `bhcache<hex>` token on buster B; the verify request repeats
buster B clean. If the token appears in the verify response (headers or body) and not in a
clean baseline on buster A, the response is treated as cached and poisoned (high when the
reflected header is `Location`/CSP/HSTS, else medium). Reflection that does not survive to the
verify request is only low. Deception compares a sensitive page with `/path/<tok>.css` and
`/path;<tok>.js` decoy URLs against a random `.css` control and requires high body similarity
with no `no-store`/`private` on the original.

**Authorization differential** (`authz`) — identical URLs are replayed with the two header sets
and never store bodies: the comparison uses status, length, body hash, a similarity ratio of
the two bodies (computed in memory), top-level JSON keys and block class. An object-ID URL
(numeric segment, UUID, long opaque ID, or an `id`/`order_id`-style query parameter) readable
by both sessions is a BOLA candidate (medium if bodies match, low otherwise); non-ID pages
that differ by session are informational; one-sided 2xx vs 401/403 is low asymmetry.

**Origin discovery** (`origin`) — gathers candidate IPs from DoH (apex A/AAAA, MX hosts,
SPF ip4/ip6 and include/a/mx host lookups) plus cached host IPs, identifies the edge provider
from response headers and CNAME suffixes, fetches a baseline from the public site, then sends
`Host: <domain>` requests directly to candidate public IPs over HTTP and HTTPS. An IP counts
as a direct origin only when the baseline itself is behind a CDN, the candidate response is
not an edge/challenge/WAF page, and its body hash/similarity, title or redirect matches the
baseline. SPF/MX-only IPs are probed only with `--probe-aux`.

**Backup scan** (`backups`) — derives mutated paths per source URL (suffix appends, stem
replacements, vim swap names), probes with plain GET without following redirects, drops
non-200/206, challenges, soft-404 matches (random-path baseline status + length/hash) and
responses identical to the source, then validates the remaining body as zip/sql/env/config/
code/json/secrets markers. Severity depends on kind and whether secret-looking values are
present; snippets are redacted before being stored.

**Crawl** (`crawl`) — fetches robots.txt and up to 4 sitemap/index documents per start origin,
then a FIFO BFS over same-domain links (anchors/scripts/links) bounded by page count and
depth. Destructive-looking URLs and static asset extensions are never fetched as pages;
off-domain URLs are discarded and discovered assets remain in the URL list. URLs merge into
`urls.json` with fresh param/file/keyword/JS triage.

**Triage** (`triage`) — pure offline post-processing: collects findings with the same
normalizer as `export`, then scores each one = severity weight + exploitability boost
(substring rules on the finding type: confirmed `.env`/`.git`/takeover +20, secrets/JWT +15,
SQLi/RCE/SSTI/traversal/IDOR/auth-bypass +12, XSS/redirect/host-header/CORS +8, clamped to 100)
and buckets it into P1/P2/P3. The score is deterministic — the same run directory always
produces the same queue — so re-runs are comparable and the markdown checkboxes double as a
manual verification workflow.

**Diff** (`diff`) — loads module files from the baseline and current directories, normalizes
each finding to a stable key (module, type, URL, param, location, plus status/digest where it
matters: dirs status, secret value hash, host name), and compares. Modules absent from the new
run are ignored; new-only modules count as new. Outputs new/resolved/unchanged counts,
severity-sorted tables and NDJSON events.

**Hidden params** (`params`) — sends two baseline and two random-control GET requests to a URL,
then one GET per candidate param name carrying a unique `bhxss<hex>` marker. A candidate is
accepted on status change, length delta beyond `max(40, 2×spread+10, 8%×median)`, body-hash
change against a stable control, or unique marker reflection. When the controls echo arbitrary
query input (control name/marker appears in the control body), the hash-only signal is
suppressed and length deltas are adjusted by the candidate-vs-control name length, so URL echo
does not flag every candidate (`echo_target: true` in `params.json`). Accepted params get a
raw-XSS follow-up; `--probe` also runs the SQL-error, open-redirect and path-traversal probes on
the first `--max-fuzz` accepted names. Dynamic pages whose control responses differ are
protected from hash-only false positives. GET only, read-only.

**History** (`history`) — walks the given run directories, reads their module JSON files via
the same normalization used by `diff`, and tracks each module's latest known state. For each
run it records new/resolved/unchanged/open counts and which modules were skipped; skipped
modules keep their prior state. Currently open findings carry `first_seen`, `last_seen`,
`age_runs` and `runs_present`. No requests are made to the target.

**Watch** (`watch`) — runs the selected module pipeline into a new timestamped run directory,
seeds `hosts.json`/`urls.json`/`secrets.json` from `--seed` or the newest previous run when those modules are
skipped, then compares the cycle's findings against the accumulated open state with the same
module-aware key logic as `diff`/`history`. The first cycle on an empty root seeds the baseline
and is not counted as a regression. `--fail-on-new` stops the loop and exits 2 on new
medium/high/critical findings. After the loop, the history report is regenerated from all run
dirs. No extra requests beyond the selected modules' normal behavior.

**Export** (`export`) — collects the same normalized findings as `diff`/`history` from a local
run directory (no network requests), deduplicates by key, clamps severities, sorts by severity
and assigns `F-NNN` IDs. Each item gets a verification hint matched from its type (145 specific
patterns plus a generic fallback) and a fixed 5-step checklist. The HTML report is generated
from escaped strings with inline CSS/JS only; the PDF is assembled directly (PDF 1.4 objects,
Helvetica/Bold/Courier base-14 fonts, simple word wrapping using the standard AFM widths, xref
table and trailer); CSV cells are passed through formula-injection neutralization. With
`--format sarif` a `report.sarif` (SARIF 2.1.0) is written instead: one rule per finding type
carrying the hint as `fullDescription`, one result per finding with level mapping
(critical/high → `error`, medium → `warning`, low/info → `note`), URL `locations`, and
`partialFingerprints.bhFindingId` so re-uploads dedup in GitHub code scanning.

**Ingest** (`ingest`) — imports external scanner output into a run dir, fully offline. nuclei
`-json`/`-jsonl` lines are parsed into rows with `findings[]` (template id, severity, matched
at URL, matcher name) and httpx `-json` rows into tech/probe records; both merge **by key**
into any existing `nuclei.json`/`httpx.json` (re-importing the same file is idempotent), then
`report.md` is regenerated with summary rows plus `## Imported Nuclei Findings` /
`## Imported httpx Probes` sections. Because the files live in the run dir, imported hits are
picked up by `diff`/`history`/`watch`, get `F-NNN` IDs and hints (`nuclei-*`/`httpx-*` types)
in `export`, and score in `triage` like any native finding.

## Notes and limits

- TLS verification is disabled on purpose (recon targets often have broken certs). Never
  use this for anything transactional.
- Passive archive sources are combined with a small live HTML crawl (homepage, robots.txt,
  a few disallowed pages). No DNS brute forcing — pair it with `puredns`/`shuffledns` if you
  want active enumeration.
- Built-in wordlist is 94 paths — a starter, not a replacement for SecLists.
- Rate limiting the target is your responsibility. Lower `--threads`, raise `--delay`, or
  keep the default `auto` color mode off when logging.
- `fuzz`, `cors` and `takeover` send active probes (markers, `'`, `../../etc/passwd`,
  arbitrary `Origin`/`Host` headers). They are read-only GET/OPTIONS requests, but only run
  them on assets inside your written scope.
- `fuzz` findings are indicators, not final verdicts: confirm raw-XSS reflection, SQL errors
  and open redirects manually (e.g. Burp Repeater) before reporting.
- CORS `wildcard` and preflight-only hits are informational; a finding needs a
  credentialed cross-origin read to be high impact.
- `takeover` only checks CNAME-based candidates; NS/MX delegation and wildcard DNS
  takeovers are out of scope.
- `--active` on `all` chains `crawl` → `takeover` → `cors` → `fuzz` → `graphql` → `api` → `api-probe` → `cache` → `backups` → `origin` → `sourcemaps` → `headers` → `redirects` → `exposure` → `wellknown` → `dns` → `oidc`
  after `recon`/`urls`/`secrets`; it sends active probes (including cache-buster header probes
  and `Host:` origin probes), so use it only on assets inside your written scope. `authz` and
  `params` are intentionally not part of `all --active` (authz needs two sessions; params is
  request-heavy) — run them separately on URLs worth the extra requests.
- `api-probe` findings are leads from live read-only requests: a 200 JSON response may be a
  public/health/sample endpoint, so replay the unauth request manually and confirm the data is
  sensitive production data before reporting. Only GET is sent (plus OPTIONS for non-GET
  methods — never POST/PUT/PATCH/DELETE); the unauth probe ignores your `-H`/`-b` headers on
  purpose and the auth comparison sends only those custom headers. Response bodies are not
  stored (status/len/hash/content-type/top-level JSON keys only); `api_probe.json` merges by
  spec/method/path/url.
- `cache` treats a persisted token as a probable cached/poisoned response, not proof of a
  shared cache: re-test with fresh cache-busters, check `Age`/`X-Cache`/`CF-Cache-Status` and
  confirm a second client sees the poisoned response (CDN purges or uncacheable responses can
  hide it). Each URL triggers 3 requests per header (baseline, poison, verify) plus deception
  probes, and domain mode probes up to `--max-urls` (default 5) URLs without following
  redirects. Challenge/WAF pages mark the URL blocked and skip remaining probes.
- `authz` proves only that two sessions got different (or matching) responses — a BOLA
  candidate must be confirmed with two accounts you own (does session B really not own the
  object?). Values of auth headers are never written to `authz.json` or `report.md` (only
  counts/booleans), but response JSON key names and statuses are; `--auth-a`/`--auth-b`
  accept repeatable `Name: value` or `@FILE`. Only GET is sent, redirects are not followed,
  and destructive-looking URLs (logout/delete/remove) are skipped; `--max-urls` default 15.
- `origin-direct-access` is a lead: confirm the IP belongs to the target (certificate,
  WHOIS/cloud console) and is still serving the site directly, and remember that bypassing a
  WAF/CDN may be out of scope without approval. Probing sends `Host: <domain>` to public
  candidate IPs only (`--max-ips` default 20; loopback/private/reserved skipped); SPF/MX
  auxiliary IPs are not probed unless `--probe-aux`; `--no-probe` does DNS/CDN analysis only.
  Baseline uses `-u URL` or `https://<domain>/`.
- `backup-file` hits must be re-downloaded manually without credentials to confirm they are
  live production artifacts; snippets are redacted/truncated in outputs but treat
  `backups.json` as sensitive and rotate any exposed credentials. Mutations are limited to
  `--max-urls` sources (default 20) and `--max-candidates` probes (default 250, GET only, no
  redirect following); soft-404/source-identical responses and challenges are discarded.
  Domain mode sources come from cached `urls.json`/`dirs.json` plus 4 seed paths on live
  origins; a bare `-u` origin expands to those seed paths.
- `crawl` is an inventory step (no findings): it fetches robots.txt, up to 4 sitemaps and HTML
  pages only (up to `--max-pages` default 30, `--max-depth` default 2), never fetches
  logout/delete/remove/unsubscribe-looking URLs or static assets as pages, and drops
  off-domain links. Discovered URLs are capped at 5000 when merged into `urls.json`; redirects
  are followed for page fetches, so the recorded `url` may not be the final URL on redirect.
- `graphql` sends POST queries (introspection + minimal root-query probes) but never mutations;
  treat exposed schema/mutation names as recon leads and verify each manually. Domain mode
  probes up to `--max-urls` candidates (default 10) — keep `--delay` sane on production targets.
- `graphql-introspection-enabled` is informational by itself; `graphql-mutations-exposed` only
  proves the names are visible without auth headers, not that they can be executed.
- `api` findings come from the exposed spec, which may be stale or describe another environment:
  `openapi-spec-exposed` is always low/informational, and `openapi-sensitive-unauth-endpoint`
  only means "no auth scheme is declared in the spec" — confirm the live endpoint actually
  accepts unauthenticated requests before reporting. The YAML reader is a conservative subset
  (no anchors/aliases or schema resolution); endpoints are capped at 500 per spec and findings
  at 25. Specs loaded at runtime from a separate config JS may not be discovered from a docs UI
  page — pass the spec URL directly with `-u`.
- `jwt` is an offline static audit of local data (`secrets.json` / `--token` / `--file`); it sends
  no requests and does not prove server-side enforcement by itself. Weak-secret cracking is
  dictionary-only (~220 built-in candidates + optional `-w` list), so a miss does not mean the key
  is strong. `alg=none`, unsigned, `kid` and remote-key findings are leads — verify them only with
  your own authorized test account and never forge tokens for other users. Raw tokens are not
  re-written to `jwt.json`/`report.md` (JWT values in the cumulative report's JS-secrets section
  are redacted as `<hint> (redacted)` and stay only in `secrets.json`), but decoded claims and
  any cracked secret in evidence are
  stored locally, so treat those outputs as sensitive. When `secrets.json` is scanned, records
  previously sourced from it are dropped if no longer found; `--token`/`--file` records merge by
  id and survive re-runs. Without `secrets.json`, direct input or a previous `jwt.json`,
  `jwt -d/-u/--dir` writes no `jwt.json` (the module stays absent for `diff`/`history`/`watch`).
- `sourcemaps` findings are exposure leads, not proof of impact: a reachable map may be an
  intentional public/open-source bundle, `sourcemap-exposed` is low by itself, and
  `sourcemap-sources-content` only proves original source is embedded. Secrets inside
  `sourcesContent` are stored raw in `sourcemaps.json` (JWT values are redacted) and shown in
  `report.md` evidence — treat outputs as sensitive; verify credentials read-only within scope
  and recommend rotation. Only `.js`/`.mjs`/`.cjs` candidates are collected in domain mode
  (inline maps on HTML or non-JS assets are not discovered automatically — pass `-u`), `.map`
  guessing only applies to JS-looking responses, maps larger than 5 MB and JS responses larger
  than 8 MB are truncated/rejected, and challenge pages count as "no map".
- `headers` findings are hardening leads, not vulnerabilities by themselves: `header-csp-missing`,
  missing HSTS/XFO/XCTO and cookie-flag gaps are low/info unless chained with a confirmed exploit
  using your own authorized test session. Cookie values are never stored — only names and
  attributes — but cookie names, CSP/HSTS values and server banners are written to
  `headers.json`/`report.md`. Audit is GET-only on the page URL (path normalized to `/` in domain
  mode, `--max-urls` default 10, `-d` falls back to `https://domain/` + `https://www.domain/`
  when no hosts/URLs are cached); at most 50 cookies per response are parsed and at most 80
  findings per URL are stored (`findings_truncated`), challenge/transport failures are skipped.
- `redirects` findings are leads: `redirect-open-param` is the only high-severity one and must
  be confirmed manually with a neutral domain you control (never a live attacker site) and a
  real impact chain before reporting; `redirect-external`, `redirect-meta-refresh`,
  `redirect-chain-long` and `redirect-loop` are usually benign or hygiene issues. The trace
  never requests an off-scope redirect target, and the `.example` probe payload is never
  fetched, but the probe GETs themselves hit the target URL once per probed parameter
  (max 5, `--no-probe` disables them); chains are capped at `--max-hops` (default 10) and at
  most 40 findings are kept per URL.
- `diff` compares only the files present in both output directories; modules missing in the
  new run are ignored rather than marked fixed. Evidence wording changes don't count as new
  findings (keys are structural), except secret values whose digest changed (rotation).
- `params` is a discovery aid, not proof of a vulnerability: `param-found` is informational and
  means the response changed when the parameter was added (it may simply be an ignored-but-logged
  or reflected parameter). Dynamic pages can still produce noise — confirm accepted names and
  any XSS/SQL/redirect/traversal hits manually before reporting. Use `-w` with a short custom
  list on slow or rate-limited targets, and watch `--delay`/`--threads`.
- `history` trusts the JSON files in the run directories; deleting a finding from a module file
  counts as resolved. A finding resolved and later re-introduced is counted as new again with a
  fresh `first_seen`.
- `watch` runs real active checks each cycle — schedule it only for assets inside your written
  scope, and keep `--interval`/`--max-urls` sane on production targets. `--fail-on-new` is
  designed for cron/CI; the baseline-seeding cycle is exempt so a fresh cache doesn't go red.
  Domain-mode active-only cycles need a previous run or `--seed` (otherwise modules fall back to
  live discovery, which is slower and noisier).
- `export` reads only local run JSON files — no requests to the target. `report.html` escapes
  all finding data and makes no external requests (safe to open offline / attach to a report);
  `report.pdf` is a minimal native PDF (no images, Arabic/CJK/other non-Latin-1 characters
  become `?` — use the HTML report's Print → Save as PDF for full Unicode). The checklist tick
  state in `report.html` is browser-side only and is not persisted back to disk; `checklist_done`
  in CSV/JSON is `0` at export time. `findings.csv` neutralizes leading `= + - @`, tab and CR
  with a `'` prefix, but always review exported evidence before sharing: secrets in evidence are
  truncated/digested by the normalizer, yet PII can still appear — redact before reporting.
- Body fuzzing (`--post-json` / `--post-form`) sends state-changing `POST` requests. It is
  opt-in and requires an explicit `-u` endpoint — only use it on endpoints within scope and
  never against production write paths (e.g. create/delete/transfer) unless authorized.
- Config profiles store headers/cookies in plain text on disk; protect `~/.bh/config.json`.
- ANSI colors are opt-in via a TTY or `--color always`; piped output stays plain and safe
  to log.

## Roadmap

- [x] Live HTML asset discovery (script/link/robots) — v1.2
- [x] Security header audit + WAF deny filtering + adaptive dir retry — v1.2
- [x] Parameter fuzzer (auto-payload on triaged param URLs) — v1.3
- [x] Open-redirect / host-header checks — v1.3
- [x] CORS check — v1.3
- [x] Subdomain takeover detector (dangling CNAME fingerprints) — v1.3
- [x] `--json` NDJSON output for piping — v1.3
- [x] `--quiet` mode — v1.3
- [x] Custom headers / cookies / user-agent + `all --active` — v1.3
- [x] Persistent config file / profiles — v1.4
- [x] POST/JSON body fuzzing with explicit opt-in — v1.4
- [x] GraphQL endpoint fuzzing (introspection + safe query probes, no mutations) — v1.5
- [x] Retest/diff mode (compare two runs and highlight new/resolved findings) — v1.5
- [x] Hidden parameter discovery (baseline vs random control) — v1.6
- [x] Multi-run trend tracking / history — v1.6
- [x] Continuous `watch` monitor + scheduled regression workflow — v1.7
- [x] Report export (self-contained HTML, native PDF, checklist.md, formula-safe CSV) + per-finding hints — v1.8
- [x] OpenAPI/Swagger spec discovery + sensitive endpoint extraction (`api`) — v1.9
- [x] Offline JWT audit + weak HMAC secret cracking (`jwt`) — v1.10
- [x] JS source map exposure audit + embedded-source secret scan (`sourcemaps`) — v1.11
- [x] HTTP security header / CSP / HSTS / cookie-flag audit (`headers`) — v1.12
- [x] Redirect chain audit + open-redirect param probes (`redirects`) — v1.13
- [x] Sensitive file exposure + well-known/config file audit (`exposure`, `wellknown`) + `dirs --preset` — v1.14
- [x] DNS record audit over DoH + OIDC discovery audit (`dns`, `oidc`) — v1.15
- [x] Triage queue (`triage`) + `--scope`/`--exclude` + `--rps`/`--max-requests` rate caps — v1.16
- [x] Cache audit + HTTP methods probe (`OPTIONS`/`TRACE`) + IDOR checks + CRLF probe in `fuzz` — v1.17
- [x] SARIF export + watch webhook + nuclei/httpx ingest + Python 3.13/3.14 CI + `--retries` — v1.18
- [x] `export --format checklist` alias for `md` + timezone-aware JWT timestamp formatting (no Python 3.12 deprecation warning) — v1.18.1
- [x] `params` query-echo guard: suppress hash/len false positives when the target reflects arbitrary query input (`echo_target`) — v1.18.2
- [x] Live OpenAPI endpoint probe (`api-probe`) + cache poisoning/deception (`cache`) + two-session authorization differential (`authz`) — v1.19
- [x] CDN/origin discovery (`origin`) + backup mutation scan (`backups`) + bounded same-origin crawl (`crawl`) + `http(no_custom=...)` — v1.19

## Legal

Use only against systems you own or have **explicit written authorization** to test.
Passive sources are queried publicly, but probing hosts and brute forcing directories is
active testing — unauthorized use is illegal in most jurisdictions. You are responsible for
staying inside your scope.

## License

MIT — see [LICENSE](LICENSE).
