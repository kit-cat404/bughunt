# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [SemVer](https://semver.org/).

## [1.19.0] - 2026-12-28

### Added
- **`api-probe`** — live read-only probe of the sensitive endpoints listed in `api.json`:
  GET operations are called unauthenticated (`no_custom` — `-H`/`-b` are deliberately
  ignored) and, when custom headers are configured, again with them; write methods are
  never called (only `OPTIONS`, `write-skipped`). An unauthenticated 2xx non-HTML/JSON
  response becomes `api-unauth-accessible` (high when the spec declares auth or the
  path/operation looks high-risk, else medium); results merge into `api_probe.json`.
- **`cache`** — cache poisoning (six unkeyed headers: `X-Forwarded-Host`,
  `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Host`, `X-Original-URL`,
  `X-Rewrite-URL`) and web cache deception probes with cache-buster URLs:
  `cache-poisoning` (high when it lands in `Location`/CSP/HSTS), `cache-unkeyed-reflection`,
  `cache-deception`; `--no-deception` skips the path-confusion variants.
- **`authz`** — two-session authorization differential (`--auth-a` / `--auth-b`):
  `authz-bola-candidate` (object-ID URLs readable by both sessions),
  `authz-session-differential`, `authz-access-asymmetry`; bodies and header values are
  never stored.
- **`origin`** — CDN / origin discovery over DoH (apex A/AAAA, CNAME, MX hosts, SPF
  ip4/ip6/include hosts, cached `hosts.json` IPs) plus `Host:` header probes compared
  with the CDN baseline → `origin-direct-access`; `--no-probe`, `--probe-aux`,
  `--max-ips`.
- **`backups`** — backup/source mutation scan (`.bak`, `.old`, `.orig`, `~`, `.save`,
  `.swp`, `.tmp`, `.backup`, stem `.bak/.old/.zip/.tar.gz`, vim `.name.swp`) with content
  validation → `backup-file` (critical env with secret keys, high for env/sql/zip,
  medium otherwise) with redacted snippets; `--max-urls`, `--max-candidates`.
- **`crawl`** — bounded same-origin BFS (robots.txt + up to 4 sitemaps + HTML pages,
  default `--max-pages 30`, `--max-depth 2`) that merges discovered URLs into `urls.json`
  (re-triaged) for `secrets`/`api`/`api-probe`/`authz`/`backups`; static assets and
  destructive-looking URLs are never fetched as pages.
- New modules are wired into `all --active` (`crawl`, `api-probe`, `cache`, `backups`,
  `origin`; `authz` stays explicit because it needs two sessions) and are available in
  `watch` via `--modules`.

### Docs
- README: per-module documentation for the six new modules.
- CHANGELOG.md and CONTRIBUTING.md added to the repository.

### CI
- `ci.yml` extended to cover the six new modules.

## [1.18.0] - 2026-12-24

### Added
- **SARIF 2.1.0 export** — `export --format sarif` (new fifth format, default unchanged)
  writes `report.sarif` via `write_export_sarif()`:
  - one **rule per finding type**: `shortDescription` = type (module/severity),
    `fullDescription` = the verification hint, `defaultConfiguration.level` from the new
    `SARIF_LEVEL` map (critical/high → `error`, medium → `warning`, low/info → `note`);
  - one **result per finding**: `ruleId`/`ruleIndex`, mapped `level`, evidence message
    (param prefixed, capped 1500 chars), `partialFingerprints.bhFindingId` = the `F-NNN` id
    (stable dedup across uploads), `locations[].physicalLocation.artifact.uri` = the URL,
    and `properties` (id, severity, module, type, param, location);
  - run metadata: `automationDetails.id = bh.py/<target>`, driver name/version/
    informationUri, and a `properties` block with target/title/generated/source/summary —
    importable in GitHub code scanning, GitLab, DefectDojo and SARIF viewers.
- **`ingest` subcommand** (offline) — import external scanner output into a run dir:
  - `--nuclei FILE` parses `nuclei -json`/`-jsonl` lines (`parse_nuclei_file`) into rows with
    `findings[]` (template id, severity, matched URL, matcher); `--httpx FILE` parses
    `httpx -json` rows (`parse_httpx_file`) into tech/probe records with findings;
  - rows **merge by key** (`_ingest_row_key`) into any existing `nuclei.json`/`httpx.json`
    (re-importing the same file is idempotent), then `report.md` is regenerated with two new
    summary rows and `## Imported Nuclei Findings` / `## Imported httpx Probes` sections;
  - imported files live in the run dir, so hits flow into `diff`/`history`/`watch`, get
    `F-NNN` IDs + hints in `export`, and score in `triage` like native findings;
    `--json` emits `ingest_summary` NDJSON.
- **Watch webhook** — `--webhook URL` on `watch` posts an alert on cycles **with new
  findings**:
  - `_watch_webhook_payload()` builds JSON (`tool`/`version`/`event`/`target`/`cycle`/`run`/
    `new`/`new_high_medium`/`resolved`/`open` + up to 25 findings capped at 300 chars);
    `_is_discord_webhook()` rewrites Discord webhook URLs to `{"content": ...}` with up to
    10 findings (2000-char cap);
  - `_webhook_post()` deliberately **bypasses the scope gate and request budget** (alerts
    survive budget exhaustion) and sends only `Content-Type` + `User-Agent` — custom target
    headers are never forwarded to the webhook host; `_watch_notify()` is best-effort and
    never raises.
- **`--retries N`** — global CLI-only flag: extra attempts for transient **transport**
  failures only (connection reset, timeout, refused, DNS) per request, default `0`;
  backoff `min(0.5 × 2^attempt, 4.0)` seconds (`RETRY_CFG`, `retries_configured()`,
  `_retry_backoff()`). `http()` now wraps `_http_attempt()` and `_headers_get()` wraps
  `_headers_get_attempt()` (config restored in `finally`); HTTP-level responses are never
  retried — 429/503 keep honoring `Retry-After`.
- 2 new finding hints (132 → **134**): `^nuclei-.*$` (reproduce with the original template,
  confirm matcher is a true positive) and `httpx-legacy-tech` (verify banner, check vendor
  EOL status).
- CI matrix extended to **Python 3.9–3.14** (adds 3.13 and 3.14).

### Changed
- `report.md` summary gains `| Imported Nuclei findings |` and `| Imported httpx probes |`
  rows when imported data is present.
- `export` `--format` help/epilog, module epilog and docstring now document `sarif`,
  `ingest`, `--webhook` and `--retries`.

### Docs
- README: pipeline diagram (webhook alerts, SARIF, ingest), feature bullets (monitoring
  webhook, export SARIF, nuclei/httpx ingest, `--retries` in scope controls), commands-table
  rows (`watch`, `export`, new `ingest`), usage examples (webhook, `--format sarif`,
  13h ingest, `--retries`), watch section (webhook example + bullet), scope section
  (`--retries` bullet), export outputs/formats (`report.sarif`), output tree
  (`nuclei.json`/`httpx.json`), report contents, detection-notes **Ingest** paragraph +
  Export SARIF paragraph, roadmap v1.18 flipped to `[x]`, banner v1.18, hint count 132 → 134.

### CI
- VERSION asserts → 1.18, hint-count asserts → 134, `RUN_MODULE_FILES` → 19 /
  `WATCH_MODULES` → 17, `triage.json` version assert → 1.18, matrix → 3.9–3.14;
  `[-8:]` fixture list → `[-10:]` ending `..., "oidc.json", "nuclei.json", "httpx.json"`;
  api/jwt index asserts → `[7]`/`[8]`; two stale source asserts repointed from
  `getsource(bh._headers_get)` to `bh._headers_get_attempt` (retry refactor).
- New offline logic block: retry unit tests (monkeypatched transport failure, backoff cap,
  `finally` config restore), SARIF writer units (rule/result structure, level mapping,
  fingerprints, param message), nuclei/httpx parse units (JSON + JSONL, merge-by-key
  idempotency), webhook units (payload caps, Discord rewrite, scope/budget bypass),
  parser wiring (`--retries`, `--webhook`, `ingest`, `--format sarif`), in-process
  `cmd_ingest`, and CLI smoke tests for `ingest` / `export --format sarif`.

## [1.17.0] - 2026-12-24

### Added
- **Cache audit in `headers`** — response cache policy is now analyzed on every audited URL:
  - New `_headers_cache_analysis()` parses `Cache-Control` directives, `Age`, `X-Cache`,
    `CF-Cache-Status`, `X-Cache-Hits` and `Vary` into a `cache` block on each record
    (`directives`, `age`, `hit`, `sensitive_path`, `cookies_set`); `cache-control`, `age`,
    `x-cache`, `cf-cache-status` and `vary` were added to `HEADERS_STORED`.
  - Sensitive-path detection: `/account`, `/profile`, `/dashboard`, `/checkout`, `/cart`,
    `/order`, `/admin`, `/settings`, `/billing`, `/invoice`, `/wallet`, `/session`, `/api/`,
    `/me`, `/user`.
  - Four new evidence-gated findings (a normal response stays silent):
    `cache-auth-shared` (**high**, shared-cache hit + `Set-Cookie` on a sensitive path),
    `cache-hit-sensitive` (**medium**, cache hit on a sensitive path),
    `cache-no-store-missing` (**low**, cookies on a sensitive cacheable response without
    `no-store`/`private`), `cache-shared-private` (**medium**, `public` + `Set-Cookie` on a
    non-sensitive path).
- **CRLF/header-injection probe in `fuzz`** (`probe_crlf`, `--no-crlf` to skip) — sends
  `x%0d%0aX-Bh-Crlf: <hex>` per query param; if the server decodes the CRLF and writes it
  into a response header, the injected header appears as its own parsed entry and becomes a
  high `crlf-injection` finding (strict header-name match, no body-reflection false positives).
- **IDOR mutation probe in `fuzz`** (`probe_idor`/`_idor_mutation`, `--no-idor` to skip) —
  for ID-like param names (`id`, `uid`, `order_id`, `account`…, excluding
  `page`/`limit`/`sort`/`lang`/`format`/`callback`…) with numeric, 32-hex or UUID-shaped
  values: mutates n→n+1 or random same-shape and flags a 200 whose body changes (length
  ratio 0.4–2.5, not an error-page) as medium `idor-suspect` — heuristic only, the hint
  requires a second authorized account to prove cross-object access.
- **HTTP method probes in `fuzz`** (`probe_http_methods`, `--no-methods` to skip) —
  parses the `OPTIONS` `Allow`/`Public` header and reports advertised state-changing verbs
  (`PUT`, `DELETE`, `PATCH`, `PROPFIND`, `PROPPATCH`, `MKCOL`, `MOVE`, `COPY`) as low
  `method-unsafe-allowed`; sends `TRACE` with `X-Bh-Trace: <hex>` and reports an echo as
  medium `trace-xst` (cross-site tracing). Read-only: no state-changing method is ever sent.
- New fuzz flags `--no-crlf`, `--no-idor`, `--no-methods` on both `fuzz` and `watch`
  (default: all three probe groups enabled; cloned-args namespaces in `all --active` and
  `_watch_cycle_args` carry the new flags).
- 8 new finding hints (124 → **132**): `cache-auth-shared`, `cache-hit-sensitive`,
  `cache-no-store-missing`, `cache-shared-private`, `crlf-injection`, `idor-suspect`,
  `trace-xst`, `method-unsafe-allowed`.

### Changed
- `fuzz_url()` gained `crlf=`/`idor=` parameters; `cmd_fuzz` runs the methods probe once per
  target (after the host-header probes) and reports a `methods` row in the summary box.
- Docstring/epilog and the `fuzz` subparser help now describe the new probe groups.

### Docs
- README: flow line + feature bullets (active checks, header/cache audit), commands-table
  rows (`headers`, `fuzz`), usage example 8c, `headers` section cache-analysis bullet +
  output record fields, detection-notes **Headers** cache paragraph and **Parameter
  fuzzing** probe list, output tree (`fuzz.json`), report contents, roadmap v1.17 flipped
  to `[x]`, banner v1.17, hint count 124 → 132.

### CI
- VERSION asserts → 1.17, hint-count asserts → 132, `triage.json` version assert → 1.17;
  new offline logic block across Python 3.9–3.12: cache-analysis units (all four findings +
  suppression cases), `_headers_build_record` integration, IDOR mutation units, hint
  resolution, parser wiring (fuzz/watch flags, `cmd_fuzz`/`_watch_cycle_args` sources), and
  local-HTTP E2E: CRLF injection, IDOR mutation, TRACE echo + OPTIONS Allow, `fuzz_url`
  on/off flags, CLI fuzz with all four new finding types present then absent under the
  `--no-*` flags, CLI headers cache E2E (`cache-auth-shared`, `cache-shared-private`,
  clean-response silence).

## [1.16.0] - 2026-12-24

### Added
- New `triage` command — offline P1/P2/P3 prioritized work queue from a previous run
  (no network requests, wraps the export normalizer):
  - **Scoring** — deterministic 0–100 = severity weight (crit 100 / high 80 / med 50 /
    low 20 / info 5) + exploitability boost matched as substrings on the finding type
    (best rule wins): `exposure-env`/`exposure-git`/`takeover-confirmed` +20,
    `secret`/`jwt-weak`/`jwt-alg-none` +15, `sql`/`rce`/`ssti`/`traversal`/`idor`/
    `auth-bypass` +12, `xss`/`redirect-open`/`host-header`/`cors-` +8; clamped 0–100.
  - **Priority** — score ≥ 75 → P1 (fix now), ≥ 45 → P2 (schedule), else P3 (backlog);
    items sorted by score desc, numbered `T-001`….
  - **Filters** — `--min-severity`, `--only`, `--top N` (cap after scoring).
  - **Outputs** — `triage.json` (summary `by_priority`/`by_severity`/`by_module` +
    projected items) + `triage.md` (checkbox sections `## P1 — Fix now` /
    `## P2 — Schedule` / `## P3 — Backlog` with evidence + verify hint); NDJSON
    `event: "triage_item"` / `event: "triage_summary"`.
  - Source resolved via `--dir`, `-d` or `-u` (`bh_out/<host>`); `-o` moves outputs
    (default: source dir); missing target exits 2 with guidance.
- Global scope & rate controls (all commands):
  - `--scope FILE` — allowlist, one host/domain/`*.domain`/URL-prefix per line, `#`
    comments. Gate runs **before** the request leaves the machine; target requests to
    out-of-scope URLs are skipped (logged once). OSINT sources (crt.sh, Wayback,
    CommonCrawl, OTX, urlscan, certspotter, rapiddns) and DoH are marked `passive=True`
    and bypass the gate (they never talk to the target) but still count against the
    budget. Missing file / bad `--exclude` regex → argparse exit 2 before any request.
  - `--exclude REGEX` — skip target URLs matching the regex (full-URL match, checked
    before the allowlist).
  - `--rps N` — global requests-per-second cap across all threads via a thread-safe
    `_RateGovernor` (spacing sleeps between slots).
  - `--max-requests N` — total request budget; once spent, further requests return the
    "budget exhausted" stub (logged once).
  - **Retry-After honored** — HTTP 429/503 responses sleep for the `Retry-After` value
    (delta-seconds or HTTP-date via `parsedate_to_datetime`), capped at 60s, in both
    `http()` and `_headers_get()`.
- CLI-only config defaults `rps` (0.0) and `max_requests` (0) — intentionally **not**
  added to `CONFIG_KEYS` (config file stays untouched).

### Fixed
- `_headers_get()` (header audit) issued its request directly via `OPENER.open`,
  bypassing the `http()` scope/budget gate and Retry-After handling — one unblocked
  request could leave the machine under `--scope`/`--exclude`, and 429s were never
  backed off. It now reserves a governor slot, applies the URL gate and calls
  `_honor_retry_after()` like every other request path.

### Changed
- `http()` gained `passive=False`; `get_json()` gained `passive` and forwards it.
- main() logs one line each for an active URL gate, rate limit and request budget
  after the header banner.

### Docs
- README: `triage` + `Scope filtering & rate limiting` sections, feature bullets,
  commands table row, usage examples (10m/17), output tree (`triage.json`/`triage.md`),
  detection-notes **Triage** paragraph, roadmap v1.16 flipped to `[x]`, banner v1.16.

### CI
- Smoke test `triage -h`; VERSION asserts → 1.16; new offline logic block: scope-file
  parse/allow/reject/errors, rate governor budget + rps spacing, Retry-After parsing
  (delta + HTTP-date), triage scoring/priority units, parser wiring, local-HTTP E2E
  (scope block, passive bypass, `_headers_get` gate, budget, 429 sleep ≥ 0.9s, triage
  CLI json/md/NDJSON/--top/--min-severity/no-args exit 2, missing-scope/bad-regex
  exit 2, scope-allow, budget ≤ 2 hits, CLI Retry-After sleep) across Python 3.9–3.12.

## [1.15.0] - 2026-12-24

### Added
- New `dns` command — DNS record audit over public **DoH** (Cloudflare/Google, automatic
  failover; no raw-DNS dependency, zero new dependencies):
  - Queries: apex `A`, `AAAA`, `NS`, `MX`, `TXT`, `CNAME`, `SOA`, `CAA`, `DS` plus policy
    TXTs `_dmarc.<domain>`, `_mta-sts.<domain>`, `_smtp._tls.<domain>` and common DKIM
    selectors (`--selectors a,b,c` or `default,google,custom`), a random-label
    `<hex>.<domain>` wildcard probe, and DoH resolution of every NS/MX target to catch
    **dangling delegations**.
  - Findings: `dns-spf-missing`/`dns-spf-all` (`+all` medium, `?all` low, multi-SPF),
    `dns-dmarc-missing`/`dns-dmarc-none`, `dns-dkim-not-found`, `dns-caa-missing`,
    `dns-mta-sts-missing`, `dns-tls-rpt-missing`, `dns-ns-single`, `dns-ns-dangling`/
    `dns-mx-dangling` (ref = hostname), `dns-wildcard` (info).
  - **Transport-failure guard**: when a DoH lookup fails it is recorded in `failed` and the
    corresponding "record missing" verdicts are suppressed — a dead resolver never
    fabricates findings.
  - Output: `dns.json` (records, spf/dmarc/dkim/mta_sts/tls_rpt, dangling NS/MX, wildcard,
    `failed`, `findings`), a **DNS Record Audit** report section + `DNS audit findings`
    summary row, NDJSON `event: "dns"` per domain + `event: "finding"`; integrated with
    `export`, `diff`, `history`, `watch` (URL-mode capable) and `all --active`.
- New `oidc` command — OIDC discovery & JWKS audit:
  - Issuer candidates from `-u`: origin + first path segment + first two segments
    (`/`, `/auth/`, `/auth/realms/` style); from `-d`: `origin`, `www`, `auth`, `oauth`;
    capped by `--max-candidates` (default 4). Fetches
    `/.well-known/openid-configuration` from each candidate.
  - Document findings: `oidc-doc-exposed` (info), `oidc-issuer-mismatch` (medium),
    `oidc-http-endpoint` (high; plain `http`, localhost exempt), `oidc-no-pkce` (medium,
    no `S256`), `oidc-implicit-grant` (low), `oidc-open-registration` (low, dynamic
    registration with `auth_method: none`), `oidc-future` (info).
  - JWKS findings: `oidc-jwks-empty` (medium), `oidc-jwks-symmetric` (high, `oct` keys),
    `oidc-jwks-alg-none` (high), `oidc-jwks-weak-key` (medium, RSA modulus < 2048),
    `oidc-jwks-no-kid` (low), `oidc-jwks-unreachable` (low).
  - Output: `oidc.json` (per candidate: `found`, status, issuer, endpoints, features, jwks
    summary, `findings`), an **OIDC Discovery Audit** report section + `OIDC docs found`
    summary row, NDJSON `event: "oidc"` + `event: "finding"`; integrated with `export`,
    `diff`, `history`, `watch` (URL-mode capable) and `all --active`.
- 28 new finding hints (total **124**): 14 `dns-*` + 14 `oidc-*`.
- Report next-steps: new item **14. For DNS/OIDC findings** (retest guidance), retest
  renumbered to 15.
- CI: smoke tests `dns -h`/`oidc -h`; offline logic block for both modules (pure analysis,
  patched-DoH `audit_dns`, JWKS/RSA-modulus checks, local-HTTP OIDC E2E, offline-safe
  `dns -d invalid.invalid` run); wiring asserts for 17 module files / 17 watch modules /
  domain default 16 (+`params` 17).
- README: new `DNS record audit` and `OIDC discovery audit` sections, feature/command/
  example/watch/report-tree/detection notes updated, roadmap entries for v1.15–v1.18.

### Fixed
- `_oidc_candidates` path-segment join dropped the leading slash
  (`http://host` + `auth` → `http://hostauth`); candidates now join as
  `origin + "/" + seg[0] + "/" + seg[1] + "/"`.

## [1.14.0] - 2026-12-24

### Added
- New `exposure` command — sensitive public file & surface audit (read-only GET,
  **content-validated** so soft-404 catch-alls never become findings):
  - Inputs: `-u URL` probes that URL's origin (`scheme://host/`); `-d DOMAIN` collects base
    origins from live hosts in `hosts.json` + live HTML discovery (fallback
    `https://<domain>/` + `https://www.<domain>/`), capped by `--max-urls` (default 10).
    24 sensitive paths per origin: `.env`/`.env.local`/`.env.production`, `.git/HEAD`,
    `.git/config`, `.svn/entries`, `package.json`, `composer.json`, `phpinfo.php`, `info.php`,
    `actuator` + `/actuator/health|env|mappings`, `server-status`, `server-info`, `metrics`,
    `debug/pprof/`, `index.php.bak`, `index.bak`, `backup.sql`, `dump.sql`, `www.zip`, `site.zip`.
  - Validation: strong validators decide on content alone (env `KEY=value` density,
    `ref: refs/…`/40-hex SHA, INI sections, SVN XML/version+`dir`, JSON with expected keys,
    phpinfo markers, Spring-JSON keys, Apache/Tomcat status markers, Prometheus
    `# HELP`/`# TYPE`, pprof `goroutine profile:`); weak validators (backup source text,
    SQL DDL/DML, ZIP magic) additionally require a per-origin soft-404 baseline mismatch
    (status/length). Only status < 400 counts (401/403 are not findings); bot-challenge
    pages mark the origin `blocked` and skip it.
  - Severity: per-path base severity (high/medium/low), escalated to **critical** when a
    `.env` contains secret-looking keys (`SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|
    CREDENTIAL|ACCESS_KEY`). Evidence snippets are whitespace-collapsed and capped.
  - Output: `exposure.json` (per-origin `base/checked/blocked/hits/findings`), a **Sensitive
    File Exposure** report section + `Exposed sensitive paths` summary row, NDJSON
    `event: "exposure"` per hit + `event: "finding"` per finding; integrated with `export`,
    `diff`, `history`, `watch` (URL-mode capable) and `all --active`. Threaded probes with
    `--delay` throttling (shared helper `_run_probe_tasks`).
- New `wellknown` command — well-known & config file audit (read-only GET, content-validated):
  - 9 targets per origin: `robots.txt`, `sitemap.xml`, `.well-known/security.txt`,
    `.well-known/change-password`, `host-meta`, `.well-known/assetlinks.json`,
    `apple-app-site-association` (root + `.well-known/`, deduplicated per origin),
    `manifest.json`.
  - Analysis findings: robots sensitive `Disallow` paths + `Disallow: /`, sitemap plain-`http`
    and off-host `<loc>` entries, security.txt presence / missing `Contact:` / expired
    `Expires:`, reachable change-password endpoint, WebFinger/XRD inventory, Android app-link
    statements (with package names), iOS app-link mappings, web-manifest inventory.
  - Output: `wellknown.json` (per-origin `found` + `findings`), a **Well-Known Files &
    Configuration** report section + `Well-known files found` summary row, NDJSON
    `event: "wellknown"` + `event: "finding"`; integrated with `export`, `diff`, `history`,
    `watch` (URL-mode capable) and `all --active`.
- `dirs --preset NAME` — append a curated wordlist: `backup`, `config`, `cms`, `api`, `dev`.
- `dirs --ext` preset packs — `backup` (bak,old,orig,save,swp,bkp,copy,zip,tar,gz,sql,dump),
  `web` (html,htm,txt,bak,old), `src` (php,asp,aspx,jsp,js,ts,py,rb,java,go) alongside the
  existing comma-extension lists.

### Changed
- `RUN_MODULE_FILES` / `WATCH_MODULES` now include `exposure.json` / `wellknown.json`
  (15 module files, 15 watch modules; domain watch default 14, `+params` = 15; URL-mode
  defaults unchanged). `watch --modules` help, `all --active` help and the CLI epilog list
  the new modules/commands.
- `all --active` chains `exposure` + `wellknown` after `redirects`; its summary gains an
  `active exposure` row.
- Report Next Steps: new step 13 (validate exposed files without credentials, redact
  secrets, recommend removal + rotation); the retest step is now 14.
- `FINDING_HINTS` 77 → 96 (10 `exposure-*` + 9 `wellknown-*` specific hints plus their
  generic fallbacks).
- README: features, commands table, usage examples (10i/10j, dirs presets), full
  `exposure`/`wellknown` sections, diff/history/watch/output-tree mentions, detection
  notes and roadmap updated.

### Notes
- All requests are read-only GETs against base origins; no POST/PUT/DELETE, no path
  bruteforce beyond the fixed 24/9 target lists.

## [1.13.0] - 2026-12-21

### Added
- New `redirects` command — redirect chain audit + open-redirect query-parameter probes (read-only
  GET only, hop-by-hop with no auto-follow):
  - Inputs: `-u URL` traces one URL; `-d DOMAIN` collects in-scope candidates from cached
    `urls.json` (`param_urls`, `kw_urls`, `urls`), then live hosts from `hosts.json` (`url` or
    `https://<host>/`), then `live_discover` base URLs when still under the cap, falling back to
    `https://<domain>/` + `https://www.<domain>/` (static assets and out-of-scope hosts skipped);
    capped by `--max-urls` (default 10). Sequential GETs honor `--delay`.
  - Trace: `http(..., follow_redirects=False)`; only `301/302/303/307/308` with a `Location`
    header continue, relative targets resolved with `urljoin`; each hop stored as
    `{url, status, location, resolved}`. Scope is the `-d` domain or the URL's registrable base
    domain (exact host for IPs/localhost/single labels); a hop leaving scope is recorded and
    flagged but **never requested** (`stopped: "external"`). Also stops at loops (`loop`),
    `--max-hops` (default 10, `truncated`), dangerous non-HTTP schemes (`javascript:`/`data:`/
    `vbscript:` → `non-http`), challenge pages (`challenge`) and transport errors (`error`).
    First-hop challenge/transport error skips the URL; non-2xx finals are recorded.
  - Final-page checks (only when the chain ends normally on HTTP 200): `<meta http-equiv=refresh
    content="...url=...">` → `redirect-meta-refresh` (any target); absolute/protocol-relative JS
    `location` assignments/replace/assign → `redirect-js-redirect` when the resolved target is
    out of scope.
  - Open-redirect probes: up to 5 query params whose name is redirect-ish (`redirect`,
    `redirect_uri`, `redirect_url`, `redir`, `return`, `return_to`, `return_url`, `next`, `url`,
    `uri`, `goto`, `go`, `target`, `dest`, `destination`, `continue`, `callback`, `back`,
    `forward`, `link`, `to`, `out`, `r`, `u`, `location`, `view`) or whose value starts with
    `http://`, `https://`, `/` or `//`; the value is replaced with `https://bhro<6 hex>.example/`
    (reserved `.example` TLD, never fetched; no-follow GET). Open when the `Location` targets the
    probe host, or the body (status < 400) reflects it inside a meta-refresh or JS redirect.
    `--no-probe` disables the probes.
  - 9 finding types (sorted severity → type → ref, capped at 40 per URL with
    `findings_truncated`): `redirect-open-param` (high, `redirect:param:<name>`),
    `redirect-downgrade` (medium, `redirect:hop:<idx>:downgrade`), `redirect-external` (info,
    `redirect:hop:<idx>:external`), `redirect-to-non-http`, `redirect-loop`,
    `redirect-chain-long` (>5 hops), `redirect-chain-truncated`, `redirect-meta-refresh`,
    `redirect-js-redirect` (low; `redirect:hop:<idx>:non-http`, `redirect:chain:loop`,
    `redirect:chain:long`, `redirect:chain:truncated`, `redirect:meta-refresh`,
    `redirect:js-redirect`).
  - Output: `redirects.json` (one record per URL: `url`, `final_url`, `final_status`, `hops`,
    `redirected`, `loop`, `truncated`, `stopped`, `chain`, `probes`, `meta_refresh`,
    `js_redirect`, `findings_truncated`, `findings`); re-runs into the same `-o` merge by URL and
    drop records for re-probed URLs that returned no trace; `report.md` summary rows
    (`Redirect audits`, `Redirect findings`) + Redirect Chain Audit section (per-URL table, hop
    table capped at 100 rows, findings table); console findings; NDJSON
    `event: "redirect_audit"` and `event: "finding"` plus a `REDIRECT CHAIN COMPLETE` summary box.
- Integration with the rest of the toolkit:
  - `export`: `redirects` module picked up from `redirects.json` (findings keyed by `ref` so
    multiple open params / hops stay distinct); new verification hints for all 9 finding types
    plus a `redirect-` prefix (77 hint patterns total).
  - `report.md`: Next Steps item 12 for redirect findings (confirm manually with a neutral domain
    you control), re-run reminder moved to 13.
  - `diff` / `history` / `watch`: `redirects.json` is a known module file; domain-mode default
    watch pipeline now runs `redirects` after `headers`
    (`recon,urls,secrets,jwt,takeover,cors,fuzz,graphql,api,sourcemaps,headers,redirects`, plus
    `params` with `--params`, 13 modules); `redirects` is domain-only (`watch -u` rejects it);
    watch passes `--max-urls`, `--max-hops` and `--no-probe` to the module.
  - `all`: `--active` chain runs `redirects` after `headers`; new summary row
    `active redirects` (`redirects N`).
- CI: smoke test for `redirects -h`; updated v1.7/v1.9/v1.10/v1.11/v1.12 assertions for the
  13-module list, `RUN_MODULE_FILES`, hint count (77) and Next Steps numbering; new v1.13 tests
  for scope/meta/JS/param helpers, record building + finding caps, local HTTP end-to-end (clean
  chain, 6-hop long chain, loop, `--max-hops` truncation, `javascript:` Location, meta refresh,
  external/relative JS redirects, open-param Location + meta-refresh reflection, external hops
  never followed, challenge skip/stop, 404/500, transport error), candidate collection/fallback/
  cap, CLI JSON/quiet modes, domain-mode stale removal, diff/history, watch cycle and
  parser/`cmd_all` wiring.

### Changed
- Version bumped to `1.13` (`bh.py --version`).
- README: new redirect chain audit section, command table row, usage examples, updated flow
  diagram, diff/history/watch/export module lists and hint count, output tree, detection notes,
  limits and roadmap.

## [1.12.0] - 2026-12-21

### Added
- New `headers` command — HTTP security header, CSP, HSTS and cookie-flag audit (read-only GET
  only, cookie values never stored):
  - Inputs: `-u URL` audits one URL; `-d DOMAIN` collects in-scope homepage candidates from cached
    `hosts.json` (live hosts first: stored `url` or `https://<host>`) plus `live_discover` base
    URLs, falling back to `https://<domain>/` and `https://www.<domain>/`; capped by `--max-urls`
    (default 10). Sequential GETs honor `--delay`; redirects are followed (final URL/scheme
    used); transport errors and challenge/interstitial responses are skipped; non-2xx responses
    are still audited.
  - Header capture: every `Set-Cookie` line collected separately (the helper bypasses `http()`,
    which keeps only the last duplicate); duplicate headers joined with `, `. Stored headers are
    bounded to a CSP/HSTS/XFO/XCTO/Referrer-Policy/Permissions-Policy/COOP/COEP/CORP subset
    (400 chars each).
  - CSP analysis: every comma-separated/duplicate enforced policy parsed; script source resolved
    `script-src-elem` → `script-src` → `default-src`; `unsafe-inline`/`unsafe-eval` only flagged
    when every enforced policy allows them; nonce/hash/`'strict-dynamic'` neutralizes
    `'unsafe-inline'`; `frame-ancestors` with a restrictive value suppresses the XFO finding.
  - HSTS analysis: `max-age`/`includeSubDomains`/`preload` parsed; HSTS findings only on HTTPS
    final responses.
  - Cookie analysis: names and attributes only (`name`, `secure`, `httponly`, `samesite`, `path`,
    `domain`, `max_age`, `expires`, `session`, `sensitive`, `prefix`) — the cookie value is
    discarded at parse time and never written to JSON, report, NDJSON or logs. Sensitive-sounding
    names (`sess|sid|token|auth|jwt|login|remember|access|refresh|csrf|xsrf|secret|passw|pwd|
    account|user|key`) bump missing `Secure`/`HttpOnly` to medium. Max 50 cookies per response.
  - 18 finding types (sorted severity → type → ref, capped at 80 per URL with
    `findings_truncated`; refs `header:<name>` / `cookie:<name>#<index>:<attr>`):
    `header-csp-unsafe-inline` (medium); `header-csp-missing`, `header-csp-unsafe-eval`,
    `header-csp-wildcard`, `header-hsts-missing`, `header-hsts-short`, `header-xfo-missing`,
    `header-xcto-missing`, `cookie-missing-secure`, `cookie-missing-httponly`,
    `cookie-samesite-missing`, `cookie-prefix-misconfig` (low; sensitive cookie Secure/HttpOnly =
    medium); `header-csp-report-only`, `header-hsts-no-subdomains`,
    `header-referrer-policy-missing`, `header-permissions-policy-missing`,
    `header-server-disclosure` (version-like `Server` or `X-Powered-By`/`X-AspNet*`/`X-Generator`),
    `cookie-samesite-none` (info).
  - Output: `headers.json` (one record per URL: `url`, `final_url`, `status`, `scheme`, `headers`,
    `missing`, `csp`, `hsts`, `info_headers`, `cookies`, `findings_truncated`, `findings`);
    re-runs into the same `-o` merge by URL and drop records for re-probed URLs that no longer
    return a response; `report.md` summary rows (`Header audits`, `Header audit findings`) + HTTP
    Header & Cookie Audit section (per-URL table, findings table, cookie attribute table without
    values); console findings; NDJSON `event: "header_audit"` and `event: "finding"` plus a
    `HEADER AUDIT COMPLETE` summary box.
- Integration with the rest of the toolkit:
  - `export`: `headers` module picked up from `headers.json` (findings keyed by `ref` so
    duplicate cookie names stay distinct); new verification hints for all 18 finding types plus
    `header-` / `cookie-` prefixes (67 hint patterns total).
  - `report.md`: Next Steps item 11 for header/cookie findings (own authorized session), re-run
    reminder moved to 12 (item 9 JWT restored after an accidental deletion).
  - `diff` / `history` / `watch`: `headers.json` is a known module file; domain-mode default watch
    pipeline now runs `headers` after `sourcemaps`
    (`recon,urls,secrets,jwt,takeover,cors,fuzz,graphql,api,sourcemaps,headers`, plus `params`
    with `--params`, 12 modules); `headers` is domain-only (`watch -u` rejects it); watch passes
    `--max-urls` to the module.
  - `all`: `--active` chain runs `headers` after `sourcemaps`; new summary row
    `active headers` (`headers N`).
- CI: smoke test for `headers -h`; updated v1.7/v1.9/v1.10 assertions for the 12-module list,
  `RUN_MODULE_FILES`, hint count (67) and Next Steps numbering; new v1.12 tests for CSP/HSTS/cookie
  parsing, all-policies CSP semantics, record building, local HTTP end-to-end (weak/strong target,
  report-only, duplicate CSP, redirects, 500s, challenge skip, 60-cookie cap/truncation/sorting),
  candidate collection/fallback/cap, CLI JSON/quiet modes, cookie values never stored, domain-mode
  stale removal, diff/history, watch cycle and parser/`cmd_all` wiring.

### Changed
- Version bumped to `1.12` (`bh.py --version`).
- README: new HTTP header & cookie audit section, command table row, usage examples, updated flow
  diagram, diff/history/watch/export module lists and hint count, output tree, detection notes,
  limits and roadmap.

## [1.11.0] - 2026-12-20

### Added
- New `sourcemaps` command — JavaScript source map exposure audit + embedded-source secret scan
  (read-only GET only):
  - Inputs: `-u URL` audits one JS bundle or a direct `.map`; `-d DOMAIN` collects in-scope JS
    (`.js`/`.mjs`/`.cjs`) and direct `.map` URLs from cached `urls.json` (`js_files`, `urls`,
    `file_urls`, `kw_urls`, `param_urls`) plus live HTML JS discovery (out-of-scope hosts
    dropped), capped by `--max-files` (default 25).
  - Map lookup for a JS response (first match wins): `SourceMap` then `X-SourceMap` response
    header; last `//# sourceMappingURL=` line or `/*# sourceMappingURL= */` block directive;
    inline `data:` URI source map (base64 with optional charset / URL-safe base64 / missing
    padding, or URL-encoded JSON, decoded in memory); guessed `<js path>.map` on the same origin
    when nothing was declared (JS-looking responses only, disabled with `--no-guess`). A direct
    `.map` URL is parsed as-is.
  - Parsing: HTTP 200 JSON objects with `sources` or `sections` only (challenge bodies and
    invalid JSON ignored); v3 maps including `sections` index maps flattened to depth 4;
    `sourceRoot` joined to relative paths; duplicates collapsed; stored source paths capped at
    300 per map (`sources_truncated`); `sourcesContent` counted/sized; maps > 5 MB and JS
    responses > 8 MB bounded.
  - Secret scan: every embedded `sourcesContent` entry runs through the 26 secret regexes
    (deduped per pattern + value digest + source path, capped at 50 hits). JWT matches are
    redacted as `<hint> (redacted)`; other secret values are stored locally in
    `sourcemaps.json` (and shown in report evidence) — treat outputs as sensitive.
  - Findings (severity-sorted, then type): `sourcemap-secret` (high; evidence
    `<pattern> = <value-or-redacted-hint> in <source path>`, `ref` `<pattern>:<sha1[:12]>`),
    `sourcemap-sources-content` (medium; original source embedded), `sourcemap-exposed` (low;
    reachable external map via header/comment/guess/direct), `sourcemap-inline` (low; inline
    `data:` map embedded in the JS bundle).
  - Output: `sourcemaps.json` (one record per map keyed by map URL, or JS URL for inline maps:
    `url`, `js_url`, `map_url`, `inline`, `via`, `map_status`, `map_size`, `file`,
    `source_root`, `sources_count`, `sources`, `sources_truncated`, `sources_content_count`,
    `sources_content_bytes`, `secrets`, `findings`); re-runs into the same `-o` merge by URL and
    drop records for re-probed assets that no longer expose a map; `report.md` summary rows
    (`Source maps found`, `Source map findings`) + Source Map Exposure section (map table,
    findings table, sample exposed source paths); console findings; NDJSON `event: "sourcemap"`
    and `event: "finding"` plus a `SOURCE MAP AUDIT COMPLETE` summary box.
- Integration with the rest of the toolkit:
  - `export`: `sourcemaps` module picked up from `sourcemaps.json` (secret findings keyed by
    `ref` so multiple secrets per map stay distinct); new verification hints for all four
    finding types plus the `sourcemap-` prefix (47 hint patterns total).
  - `diff` / `history` / `watch`: `sourcemaps.json` is a known module file; domain-mode default
    watch pipeline now runs `sourcemaps` after `api`
    (`recon,urls,secrets,jwt,takeover,cors,fuzz,graphql,api,sourcemaps`, plus `params` with
    `--params`, 11 modules); `sourcemaps` is domain-only (`watch -u` rejects it); watch passes
    `--max-files` (default 25) and `--no-guess` to the module.
  - `all`: `--active` chain runs `sourcemaps` after `api`; summary rows split into
    `active hits` (fuzz/cors/takeover) and `active specs` (graphql/api/sourcemaps).
- CI: smoke test for `sourcemaps -h`; updated v1.7/v1.9/v1.10 assertions for the 11-module list,
  `RUN_MODULE_FILES` and Next Steps numbering (47 hints); new v1.11 tests for flatten/parse/
  index maps/truncation, data-URI decoding, map-ref lookup, secret scan + JWT redaction, record
  building, local HTTP end-to-end (headers, comment, inline base64, guess, `--no-guess`,
  direct `.map`, broken/bad maps, out-of-scope filtering, stale-record removal), CLI JSON/quiet
  modes, collect/export/report/diff/history, watch cycle and parser/`cmd_all` wiring.

### Changed
- Version bumped to `1.11` (`bh.py --version`).
- README: new source map exposure section, command table row, usage examples, updated flow
  diagram, diff/history/watch/export module lists and hint count, output tree, detection notes,
  limits and roadmap.

## [1.10.0] - 2026-12-20

### Added
- New `jwt` command — fully offline JWT audit (no target requests; reads local/cached data only):
  - Inputs: `-d DOMAIN` / `-u URL` resolve `bh_out/<host>/secrets.json`; `--dir DIR` reads
    `secrets.json` from DIR (default output dir = source dir); repeatable `--token JWT`; `--file
    FILE` extracts JWT-shaped tokens from text. `--out DIR` redirects `jwt.json`/`report.md`.
    `secrets.json` entries named `JWT` or values starting with `eyJ` are considered (JS URL kept
    as `source_url`). Without `secrets.json`, direct input or a previous `jwt.json`, nothing is
    written (the module stays absent for `diff`/`history`/`watch`).
  - Decoding: compact JWS (three base64url parts), leading `Bearer ` stripped, header/payload
    must be JSON objects; JWE/invalid candidates are skipped and counted. Stored claims are
    bounded (100 top-level keys, strings ≤300 chars, nested values ≤600 chars); the raw token is
    never written — only `jwt-<sha256[:12]>` id, a 14-char hint, metadata and decoded claims.
  - Findings (severity-sorted, then type): `jwt-alg-none` (high; `alg` is `none`/missing, empty
    or present signature), `jwt-unsigned` (medium; non-`none` alg with empty signature),
    `jwt-weak-secret` (critical; offline dictionary check of HS256/HS384/HS512 signatures with
    `hmac.compare_digest` against 220 built-in weak secrets plus optional `-w/--wordlist`;
    `--no-crack` disables), `jwt-missing-exp` (low), `jwt-expired` (info), `jwt-long-lived`
    (low; `exp` > 30 days from now), `jwt-not-yet-valid` (info; `nbf` > now+60s),
    `jwt-kid-header` (low), `jwt-remote-key-header` (low; `jku`/`x5u`/`jwk`),
    `jwt-privileged-claims` (info; readable authorization-style claims),
    `jwt-pii-claims` (low; PII-like claim key names only, values not echoed).
  - Output: `jwt.json` (one record per token keyed by id; re-runs merge by id; scanning
    `secrets.json` drops stale secrets-sourced records while `--token`/`--file` records survive),
    `report.md` summary rows + JWT Analysis section (token table, findings table, cracked-secret
    warning, Next Steps item), console findings, NDJSON `event: "jwt_token"` and
    `event: "finding"`. `--max-tokens` (default 100) caps decoded tokens; duplicates analyzed once.
    Cumulative `report.md` written by `jwt` redacts JWT values in the JS-secrets section
    (`<hint> (redacted)`); raw tokens stay only in `secrets.json`.
- Integration with the rest of the toolkit:
  - `export`: `jwt` module picked up from `jwt.json`; new verification hints for all 11 JWT
    finding types plus the `jwt-` prefix (42 hint patterns total; manual checks limited to an
    authorized test account, never forging tokens for other users).
  - `diff` / `history` / `watch`: `jwt.json` is a known module file; domain-mode default watch
    pipeline now runs `jwt` after `secrets`
    (`recon,urls,secrets,jwt,takeover,cors,fuzz,graphql,api`, plus `params` with `--params`,
    10 modules); watch seeds `secrets.json` like `hosts.json`/`urls.json`; `jwt` is domain-only
    (`watch -u` rejects it); `-w` wordlist candidates are also passed to the `jwt` module.
  - `all`: runs offline `jwt` after `secrets` (even without `--active`); summary row
    `jwt findings N (M med/high)`.
- CI: smoke test for `jwt -h`; updated v1.7/v1.9 watch assertions for the 10-module list and
  `RUN_MODULE_FILES`; new v1.10 offline tests for decode/analyze/crack/extract, hints,
  collect/export/report/diff/history, CLI (token/file/dir/missing secrets/raw-token absence),
  watch seeding, parser wiring and `cmd_all` checks.

### Changed
- Version bumped to `1.10` (`bh.py --version`).
- README: new JWT analysis section, command table row, usage examples, updated flow diagram,
  diff/history/watch/export module lists, output tree, detection notes, limits and roadmap;
  corrected built-in secret pattern count (26).

## [1.9.0] - 2026-12-20

### Added
- New `api` command — OpenAPI/Swagger spec discovery + sensitive endpoint extraction (read-only GET):
  - Candidate discovery: `-u URL` probes the given URL first (and, when it is not spec-like, common
    paths on the same origin); `-d DOMAIN` prioritizes cached `urls.json` entries that look like
    API specs (`openapi`/`swagger`/`api-docs`/`api-spec`/`/spec.json` etc., static assets skipped),
    then round-robins 16 common spec/doc paths (`/openapi.json`, `/swagger.json`, `/v3/api-docs`,
    `/v2/api-docs`, `/api-docs`, `/swagger/v1/swagger.json`, `/api/openapi.json`,
    `/api/swagger.json`, `/openapi.yaml`, `/swagger-ui.html`, `/swagger-ui/`,
    `/swagger-ui/index.html`, `/docs`, `/redoc`, `/api/v1/openapi.json`,
    `/api-docs/swagger.json`) across `https://domain`, `https://www.domain` and live-discovered
    host bases (up to 7 bases). `--max-urls` default 16 (config `max_urls` or CLI overrides).
  - Detection: JSON specs (`openapi` 3.x / `swagger` 2.x with `paths`, float/int versions
    accepted), YAML specs via a built-in conservative YAML-lite reader (indentation maps/seqs,
    flow lists/maps, quoted scalars/escapes, comments, block scalars, `[{}]`), and HTML API-docs
    UIs (Swagger UI, ReDoc, Rapidoc, OpenAPI Explorer, Scalar) whose inline config references a
    spec URL (`url`, `spec-url`, `configUrl`, `href/src`, quoted `.json`/`.yaml` strings; relative
    refs resolved; assets/`data:`/`javascript:` skipped; max 20 refs). Extracted spec refs are
    queued at the front of the pending queue and still count against `--max-urls`.
  - Per-spec extraction: title, spec version, resolved base URL (OpenAPI 3 `servers[]` first
    entry with `variables` defaults; Swagger 2 `host`/`basePath`/`schemes`; fallback spec
    origin), declared auth scheme names (`components.securitySchemes` / `securityDefinitions`),
    operations for `get/put/post/delete/options/head/patch/trace` with `operationId`, summary,
    `deprecated`, effective auth (operation `security` overrides global; `security: []` = no auth
    declared) and merged path + operation parameters (name, `in`, `required`, type).
  - Caps: 500 stored endpoints per spec (`endpoints_truncated` flag), 15 params per operation,
    25 findings per spec (spec finding included), 3 MB max body.
  - Findings: `openapi-spec-exposed` (low, always), `openapi-sensitive-unauth-endpoint` (medium;
    sensitive-looking operation with no auth declared), `openapi-sensitive-endpoint` (info;
    sensitive with auth declared). Sensitive match on path/operationId/summary keywords (`admin`,
    `internal`, `debug`, `export`, `backup`, `dump`, `secret`, `token`, `password`, `reset`,
    `transfer`, `impersonat`, `role`, `billing`, `payment`, `invoice`, `webhook`, `credential`,
    `privilege`, `permission`, `api_key`, `delete`, `disable`, `grant`, `revoke`, `private`,
    `config`). Endpoint findings sorted unauth-first, then path/method.
  - Output: `api.json` (spec/UI records keyed by URL, merged across re-runs by URL; probed URLs
    that no longer return a spec have stale records removed; `[]` written when nothing found),
    `report.md` OpenAPI / Swagger section (summary rows, spec table, findings table, sensitive
    operations table up to 60 rows, Next Steps item), console logs, NDJSON `event: "api_spec"`
    and `event: "finding"`.
  - Requests: GET only, redirects followed, `--delay` honored; API operations from the spec are
    never called.
- Integration with the rest of the toolkit:
  - `export`: `api` module picked up from `api.json`; new verification hints for
    `openapi-spec-exposed`, `openapi-sensitive-unauth-endpoint`, `openapi-sensitive-endpoint`
    and the `openapi-` prefix (30 hint patterns total).
  - `diff` / `history` / `watch`: `api.json` is a known module file; `api` is URL-capable for
    `watch -u`; domain-mode default watch pipeline now includes `api`
    (`recon,urls,secrets,takeover,cors,fuzz,graphql,api`, plus `params` with `--params`); URL
    default unchanged (`cors,fuzz,graphql,params`).
  - `all --active`: now chains `takeover` → `cors` → `fuzz` → `graphql` → `api`; summary row
    shows `api N`.
- CI: smoke test for `api -h`; updated v1.7 watch assertions for the 9-module list; new v1.9
  offline tests for base-url resolution, OAS3/Swagger2 record extraction, caps, YAML-lite
  parsing, UI ref extraction, candidates, collect/export/report/diff/history integration, watch
  module normalization, parser wiring and `all --active` source checks.

### Changed
- Version bumped to `1.9` (`bh.py --version`).
- README: new OpenAPI / Swagger discovery section, command table row, usage examples, updated
  watch/diff/history module lists, output tree, detection notes, limits and roadmap.

## [1.8.0] - 2026-12-20

### Added
- New `export` command — turn any run/output directory into a deliverable without network requests:
  - Source: `--dir DIR`, or `-d DOMAIN` / `-u URL` resolving `bh_out/<host>`; `-o/--out`
    (default `<source>/export`); `--format` (default `html,pdf,md,csv`); `--title`.
  - Filters: `--min-severity info|low|medium|high|critical` (default `info`) and `--only` modules.
  - Normalized export items: same module-aware normalizer as `diff`/`history`, deduped by key,
    unknown severities clamped to `info`, sorted severity → module → type → URL → param,
    numbered `F-001`, `F-002`, ….
  - `finding_hint(type)` — 26 verification-hint patterns covering every finding type emitted by
    the modules (XSS, SQL error, open redirect, traversal, JSON errors, host header, CORS
    origin/null/wildcard/preflight, takeover, all GraphQL findings, hidden params, secrets,
    live hosts, paths) plus a generic manual-reproduction fallback.
  - Fixed 5-step checklist per finding: In scope · Reproduced manually · Impact confirmed ·
    Evidence captured (secrets/PII redacted) · Reported.
  - Outputs (default all): `report.html`, `report.pdf`, `checklist.md`, `findings.csv`, plus
    `export.json` always written.
  - `report.html` — single self-contained print-ready report: inline CSS/JS, clickable severity
    summary cards, text search, interactive per-finding checkboxes with progress counter,
    Print / Save as PDF button, `@media print` + `@page` rules; all finding data HTML-escaped;
    no external requests. Custom `--title` is escaped too.
  - `report.pdf` — native PDF 1.4 writer built on stdlib only (`_PdfWriter`/`_build_pdf_bytes`):
    base-14 Helvetica / Helvetica-Bold / Courier fonts with AFM width tables, word wrapping
    (long words split), severity colors, rules, page footer `Page N of M`, xref table + trailer,
    exact stream `/Length`. ASCII/Latin-1 text; other characters become `?`.
  - `checklist.md` — Markdown checklist with module counts, finding metadata, hints and 5
    `- [ ]` items per finding; backticks/newlines neutralized in inline code spans.
  - `findings.csv` — `id, severity, module, type, url, param, location, evidence, verify_hint,
    checklist_done, checklist_total`; values starting with `=`, `+`, `-`, `@`, tab or CR are
    prefixed with `'` to neutralize spreadsheet formula injection.
  - `export.json` — generated timestamp, tool version, target, title, source dir, summary
    (by severity/module, checklist item count, applied filters), checklist labels, full items.
  - NDJSON with `--json`: one `export_finding` per item and one `export_summary` on stdout;
    human logs on stderr; `--quiet`/`--color`/`--config`/`--profile` behave like other commands.
  - Missing source dir warns and still produces a valid empty export; exporting without
    `--dir/-d/-u` is a usage error (exit 2).
- CI: smoke test for `export -h`; offline tests for `finding_hint`, `_csv_safe`, `_md_code`,
  `build_export_items` (dedupe/severity clamp/filters/IDs), HTML escaping & self-containment,
  checklist checkbox count, CSV formula neutralization, PDF structure (header/xref/stream
  lengths/single + multi-page `/Count`/footer) and parser wiring.

### Changed
- Version bumped to `1.8`.
- Imports: `csv`, `html`.
- README: new Export section, command table row, usage examples, output paths, detection notes,
  roadmap marked complete.

## [1.7.0] - 2026-12-20

### Added
- New `watch` command — continuous/scheduled monitoring built on `diff` + `history`:
  - Each cycle runs a module pipeline into `ROOT/run-<timestamp>/`; `--iterations` (default 1,
    `0` = until interrupted) and `--interval` control the loop.
  - Module selection via `--modules recon,urls,secrets,takeover,cors,fuzz,graphql,params`
    (canonical order). Domain default: full pipeline without `params` (`--params` adds it);
    URL mode (`-u`): `cors,fuzz,graphql,params`. Domain-only modules are rejected with `-u`.
  - Cache seeding: when a cycle skips `recon`/`urls`, `hosts.json`/`urls.json` are copied from
    `--seed DIR` or the newest previous run dir that has them, enabling active-only cycles
    across invocations.
  - Per-cycle module-aware diff against the accumulated open state of all previous runs;
    new/resolved items logged and emitted as `event: "diff"` with a `cycle` field, plus one
    `event: "watch_cycle"` per cycle (new, new_high_medium, resolved, unchanged, open, baseline).
  - Baseline safety: the first cycle on an empty root seeds the baseline and is not counted as a
    regression; `--fail-on-new` therefore never fails a fresh CI cache on its first run.
  - `--fail-on-new` stops the loop at the first cycle with new medium/high/critical findings and
    exits 2 (CI-friendly); info/low additions do not fail.
  - After the loop, `ROOT/history/history.md` + `history.json` are regenerated from all run dirs
    (`--no-history` disables); the `history` command reads the same root.
- New scheduled workflow `.github/workflows/regression.yml`:
  - Daily `06:00 UTC` schedule + `workflow_dispatch` (domain, mode full/recon/active,
    fail-on-new toggle).
  - Target from repository variable `BH_TARGET_DOMAIN` (optional `BH_TARGET_MODE`); no target →
    green run with a notice.
  - Persists `bh_runs/` across jobs with `actions/cache/restore|save@v6`, runs one `watch` cycle
    with `--fail-on-new`, uploads `bh_runs/` as an artifact (`actions/upload-artifact@v7`).
- `.gitignore`: ignore `bh_runs/`.
- CI: smoke test for `watch -h`; offline tests for `normalize_watch_modules`,
  `_new_cycle_dir` and `_watch_cycle_args`.

### Changed
- Version bumped to `1.7`.
- README: new Continuous monitoring (`watch`) section, scheduled-regression setup, updated
  command table, output paths, detection notes and roadmap.

## [1.6.0] - 2026-12-20

### Added
- New `params` command — hidden query-parameter discovery (read-only GET):
  - Baseline fetched twice, then two random-parameter controls (`bhctl<hex>=bhxss<hex>`);
    candidate names already in the URL are skipped.
  - Builtin list of ~180 common parameter names or custom `-w/--wordlist` (comments and
    duplicates handled), capped by `--max-words` (default 0 = all).
  - Acceptance signals: status differs from control, length delta beyond
    `max(40, 2×spread+10, 8% of median)`, body hash differs against a stable control, or
    marker reflected when controls don't reflect it. Unstable controls suppress hash-only hits.
  - Accepted params get a raw-XSS follow-up (`xss-reflected-raw` high /
    `reflection-encoded` low) plus `param-found` (info).
  - `--probe` runs the full marker/SQL/redirect/traversal probe set on up to `--max-fuzz`
    accepted params per URL (default 5) → `sql-error`, `open-redirect`, `path-traversal`.
  - `-u URL` single target, or `-d domain` with up to `--max-urls` (default 3) targets from
    cached `urls.json` (`param_urls`/`kw_urls`/`urls`, static assets skipped) with live
    discovery fallback; threads capped at 10; `--delay` honored.
  - Results in `params.json` (`url`, `tried`, `baseline`/`control`, `accepted`, `findings`),
    merged per URL across runs (earlier probe findings kept when `--probe` is omitted later);
    console lines, NDJSON `param` + `finding` events, and a Hidden Parameter Discovery section
    in `report.md`.
- New `history` command — multi-run trend/timeline (no target requests):
  - `--runs DIR [DIR...]` explicit order, or `--root DIR` immediate subdirs containing known
    module JSON files, natural-sorted (`run2` before `run10`); root itself works if it is a run.
  - Per-module state tracking: skipped modules are carried over (`skipped_modules`) instead of
    being falsely counted as new/resolved; new-only modules count as new.
  - Timeline rows: `new`, `new_high_medium`, `resolved`, `unchanged`, `open`.
  - Open findings with `first_seen`, `first_seen_index`, `last_seen`, `age_runs`,
    `runs_present`, severity-sorted.
  - `--only`, `--json`, `--quiet`, `--color`, `-o/--out` (default `bh_out/history`); writes
    `history.md` + `history.json`; NDJSON `history_timeline`, `history_open`,
    `history_summary` events.
- `diff` now includes `params.json` findings (`module: "params"`, keyed by type + URL + param).
- `report.md`: new "Hidden params accepted" summary row and Hidden Parameter Discovery section.
- CI: offline tests for `evaluate_param_probe`, `load_param_words`, `STATIC_ASSET_RE`,
  params diff records, `_natural_key`, `discover_run_dirs`, `compute_history`; smoke tests for
  `params -h` and `history -h`.

### Changed
- Version bumped to `1.6`.
- `params` is not chained into `all --active` (request-heavy); run it explicitly.
- README: new sections for hidden parameter discovery and multi-run history; roadmap updated.

## [1.5.0] - 2026-12-20

### Added
- New `graphql` command (GraphQL endpoint discovery + read-only probes):
  - Endpoint candidates from cached `urls.json` entries containing `graphql`/`graphiql`/`/gql`
    plus common paths (`/graphql`, `/graphiql`, `/api/graphql`, `/v1/graphql`, `/query`, `/gql`,
    `/graphql/`, `/api/graphiql`) on apex, `www` and live-discovered bases; capped by
    `--max-urls`. Single endpoint via `-u`.
  - Confirmation with `POST {__typename}` (JSON `data`/`errors` envelope).
  - IDE detection (GraphiQL / GraphQL Playground / Apollo Sandbox / Voyager) via HTML GET.
  - Field-suggestion leak probe (`Did you mean`), verbose-error/stack-trace probe.
  - GET query execution probe (`graphql-get-query-enabled`), array batching probe
    (`graphql-batch-enabled`).
  - Introspection via POST with GET fallback; schema summarized into types, queries,
    mutations, subscriptions; sensitive-looking mutation names flagged
    (`graphql-mutations-exposed` low when unauthenticated); raw schema saved to
    `graphql_schemas.json`, results in `graphql.json` and the report's GraphQL section.
  - Safe root-query probes for no-required-arg Query fields (max `--max-probes`, default 5,
    `--no-query-probe` to disable) only when no custom auth headers are configured →
    `graphql-query-unauthenticated` (info).
  - Never sends mutations.
- New `diff` command (retest/diff mode):
  - Compares two output directories using stable keys across `hosts.json` (live hosts),
    `secrets.json` (value digest), `dirs.json` (status-aware), `fuzz.json` (query/json/form +
    reflected host headers), `cors.json`, `takeover.json` (confirmed/dangling/potential) and
    `graphql.json`.
  - Lists new/resolved findings, unchanged count, severity breakdown; writes `diff.md` and
    `diff.json` (`-o`, default `<new>/diff`).
  - Module awareness: modules missing from the new run are ignored (not marked resolved);
    new-only modules count as new. `--only MOD1,MOD2` filters.
  - `--json` emits NDJSON `diff` events + one `diff_summary`; `--fail-on-new` exits 2 when new
    medium/high/critical findings appear.
- `all --active` now chains `takeover` → `cors` → `fuzz` → `graphql`.
- CI: offline tests for `gql_schema_summary`, type unwrapping, `collect_outdir_findings`,
  `compute_diff`; smoke tests for `graphql -h` and `diff -h`.

### Fixed
- CI runner: `.github/workflows/ci.yml` pinned to `ubuntu-24.04` because `ubuntu-latest`
  (Ubuntu 26.04) has no prebuilt Python 3.9 in `actions/python-versions`; bumped
  `actions/checkout` to `v7` and `actions/setup-python` to `v7` (Node 24).

### Changed
- Version bumped to `1.5`.

## [1.4.0] - 2026-12-20

### Added
- Config file + profiles (`~/.bh/config.json`, `--config PATH`, `$BH_CONFIG`):
  - `defaults` and named `profiles` with `threads`, `timeout`, `delay`, `color`, `proxy`,
    `headers`, `cookie`, `user_agent`, `json`, `quiet`, `max_urls`, `max_params`.
  - Resolution order CLI → profile → defaults → built-in fallback; CLI always wins; config +
    CLI `-H` headers are concatenated.
  - New `config` command: `--init` (write example, refuses overwrite without `--force`),
    `--show` (resolved settings with secrets redacted), `--path`.
  - Secret redaction: sensitive header names → `Name: <redacted>`, non-secret → `<value>`,
    proxy credentials → `http://<redacted>@host:port`; values never logged at startup.
- Opt-in POST body fuzzing on `fuzz`:
  - `--post-json TEMPLATE` (raw JSON or `@file.json`) fuzzes every scalar leaf, including
    array items, reported as dotted paths; findings tagged `location: json`.
  - `--post-form "a=1&b=2"` fuzzes form-urlencoded fields; findings tagged `location: form`.
  - Both require `-u URL` and are mutually exclusive; the same marker/raw-XSS, SQL-error,
    open-redirect and path-traversal probes are reused.
  - Report table and NDJSON include the location suffix; findings merge into `fuzz.json`.
- Shared `_body_probe_findings` helper now backs query, JSON and form fuzzing.
- CI offline tests for config resolution, type warnings, redaction, proxy redaction and
  JSON leaf/set helpers.

### Changed
- Argparse tunable defaults (`threads`, `timeout`, `delay`, `color`, `json`, `quiet`,
  `max_urls`, `max_params`) are now unset until config resolution applies fallbacks.

## [1.3.0] - 2026-12-20

### Added
- `fuzz` command: read-only GET parameter fuzzer on triaged URLs (`urls.json`) or a single
  `-u` URL. Detects raw XSS reflection (`xss-reflected-raw`), encoded reflection (info),
  SQL error strings, open redirects on redirect-ish params, path traversal on file-ish params
  (via `/etc/passwd` signature), plus `Host` / `X-Forwarded-Host` injection probes.
  Flags: `--max-urls`, `--max-params`, `--no-host-header`, `--delay`.
- `cors` command: arbitrary-origin reflection (two origins), `null` origin, wildcard,
  credentials (`ACAO` + `ACAC`), and OPTIONS preflight evaluation.
- `takeover` command: DNS-over-HTTPS CNAME chain (Cloudflare with Google fallback) with
  dangling-provider fingerprints for GitHub Pages, Heroku, S3, Azure, Shopify, Netlify,
  Vercel, Fastly, Zendesk, WordPress, Tumblr, Pantheon, Bitbucket, Surge, ReadMe, Ghost,
  Ngrok, Fly.io, Render, Webflow and Unbounce. Verdicts: `confirmed`, `dangling-dns`,
  `potential`, `safe`, `no-cname`.
- `--json` global flag: NDJSON findings on stdout, logs routed to stderr — safe for
  `| jq`/CI piping.
- `--quiet` global flag: suppresses header, banners, summary boxes, progress and `[*]` info;
  keeps `[+]`/`[!]` findings.
- Authenticated testing on every command: `-H "Name: value"` (repeatable), `-b "cookie=..."`
  and `--user-agent`. Headers are scoped to the target host(s) (`-d` domain + subdomains or
  exact `-u` host) and are never sent to archive/DoH third parties; values are never logged
  or written to output files.
- `all --active`: chains `takeover` → `cors` → `fuzz` after `recon`/`urls`/`secrets`
  (`--max-urls`, `--max-params` tune the active pass).
- `load_previous`/`report.md` now include parameter fuzzing, host-header, CORS and takeover
  sections; new output files `fuzz.json`, `cors.json`, `takeover.json`.
- CI offline tests for fuzz helpers, CORS evaluation, takeover provider matching, header
  parsing and scope isolation.

## [1.2.0] - 2026-12-18

### Added
- Live HTML asset discovery (`live_discover`): crawls the live homepage, parses
  `<script src>`, `<link href>` and same-domain `<a href>`, reads `robots.txt`
  (`Disallow` paths, `Sitemap`), and extracts Next.js/SPA JS chunks even when archive
  sources return nothing.
- `urls` now merges live HTML URLs with Wayback/CommonCrawl/OTX/urlscan results.
- `secrets` falls back to live HTML discovery when `urls.json` has no JS files; empty scans
  now still render a summary box and report.
- Security header audit in `recon`: each live host lists missing `Content-Security-Policy`,
  `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`,
  `Strict-Transport-Security` and `Permissions-Policy` in `hosts.json` / `report.md`.
- `robots.txt` note when `Sitemap:` points to `localhost` / `127.0.0.1`.
- `dirs`: redirect targets recorded (`redirect` field + report column) instead of being
  silently followed; `--delay` flag for minimum seconds between requests.
- Adaptive `dirs` retry: when >=25% of a pass is bot-challenged, pause 6s, lower concurrency
  and retry only blocked paths once with extra spacing.
- CI offline tests for security headers, WAF/challenge helpers, HTML asset extraction and
  robots parsing.

### Fixed
- `dirs` no longer reports WAF deny pages (`x-vercel-mitigated: deny`, `cf-mitigated: deny`)
  as discovered paths.
- Challenge responses are detected from headers as well as body markers.
- `dirs` no longer prints a 200 for paths that redirect (e.g. `/dashboard -> /login`).
- Summary box value truncation now keeps a space before the right border.
- Report writer tolerates partial/legacy `js_hits` entries without `secrets`/`endpoints`.

## [1.1.0] - 2026-12-18

### Added
- Polished terminal UI: colored header with gradient wordmark, boxed section banners,
  live progress bar for host probing and directory brute forcing, and a summary box at
  the end of every command.
- `--color auto|always|never` flag. Default `auto` enables ANSI only when stdout is a TTY,
  so piped/redirected output stays plain and safe to log.
- `NO_COLOR` environment variable support.
- ASCII fallback for box-drawing characters on legacy code pages (cp1252/cp437), so the
  UI never raises `UnicodeEncodeError`.
- Status-code coloring for host probes and directory hits (2xx green, 3xx cyan,
  4xx yellow, 5xx red).
- README "Terminal output" section and updated sample output.

### Changed
- Section titles now use boxed banners instead of `====` rules.
- Final output for `recon`, `urls`, `secrets`, `dirs` and `all` uses a compact summary
  box instead of loose key/value lines.
- `log()` colorizes `[+]`, `[*]`, `[!]` and `[-]` tags only when colors are enabled.

### Fixed
- No raw ANSI escapes leak into piped output from the header.
- Progress bar is skipped automatically when stdout is not a TTY.

## [1.0.0] - 2026-12-18

### Added
- `recon` - passive subdomain enumeration from crt.sh, hackertarget, AlienVault OTX,
  certspotter, urlscan.io and rapiddns; DNS resolution; live host probing; 36-signature
  tech fingerprinting.
- `urls` - historical URL harvest from Wayback CDX (with retry/backoff), CommonCrawl,
  OTX url_list and urlscan; triage into parameterized URLs, sensitive files and
  keyword matches.
- `secrets` - JS bundle scanner with 28 secret patterns plus internal endpoint extraction.
- `dirs` - directory brute force with soft-404 baseline detection and optional
  extension expansion.
- `all` - combined pipeline writing a single cumulative report.
- Wildcard DNS detection and filtering.
- Cumulative `report.md` generation merged across runs.
- `--proxy`, `--threads`, `--timeout`, `-o/--out` flags.

### Fixed
- crt.sh query failed on `%25` format-string parsing.
- Wayback 429 responses now retried with backoff and covered by fallback sources.
- Reports from separate runs no longer overwrite each other.
- Dead hosts no longer render an empty IP list.
- WAF/anti-bot challenge pages (soft-403) are detected and no longer reported as
  discovered directories.
