# bh.py — Bug Hunter Lite Toolkit

> Zero-dependency recon pipeline for bug bounty and authorized pentest work.
> One file. Python 3.9+. No `pip install`, no config, no external wordlist required.

`bh.py` takes a domain from passive subdomain discovery to a structured Markdown report:

```
passive subdomain enum → DNS resolve → live probe → tech fingerprint
      → security header audit → URL harvest (archive + live HTML)
      → parameter/file triage → JS secret hunt → report
```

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
- **Cumulative report** — run `recon`, then `urls`, then `dirs` into the same output dir and
  every section lands in one `report.md`.
- **Readable terminal UI** — colored header, boxed section banners, TTY-only progress bar and
  a summary box per command; automatically plain text when piped or logged.

## Install

```bash
git clone https://github.com/Irsyad41/bughunt.git
cd bughunt
python bh.py --help
```

Requirements: Python 3.9+ and network access. That's it.

**Quick start (no clone):**

```bash
curl -O https://raw.githubusercontent.com/Irsyad41/bughunt/main/bh.py
python bh.py recon -d target.com
```

## Commands

| Command   | What it does |
|-----------|--------------|
| `recon`   | 6 passive sources → DNS resolve → live probe → tech fingerprint → missing security-header audit |
| `urls`    | Harvest from Wayback (retry/backoff), CommonCrawl, OTX url_list, urlscan **plus live HTML** (scripts/links/robots/sitemap) → triage params, sensitive files, keywords |
| `secrets` | Fetch JS bundles (from `urls.json`, live HTML discovery, or archive fallback) → 28 secret patterns + internal endpoint extraction |
| `dirs`    | Directory brute force with soft-404 detection, WAF/challenge filtering, redirect reporting, adaptive retry and `--delay` throttling |
| `all`     | `recon` + `urls` + `secrets` in one pass |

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

# 7. Full pipeline into one report
python bh.py all -d target.com -o ./out_target

# 8. Through Burp / mitmproxy
python bh.py recon -d target.com --proxy http://127.0.0.1:8080

# 9. Tuning
python bh.py recon -d target.com --threads 40 --timeout 8

# 10. Color control
python bh.py recon -d target.com --color always   # force ANSI even when piped
python bh.py recon -d target.com --color never    # plain text, no escapes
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
- **Machine output** — `*.json` and `report.md` never contain ANSI escapes.

## Sample output

```
  ────────────────────────────────────────────────────────────────
  ◆ bh.py v1.2  · Bug Hunter Lite  · zero-dep recon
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
└── report.md      # cumulative report
```

`report.md` contains: summary table, live hosts table, missing security headers, resolving-
but-dead hosts, parameterized URLs, sensitive files, JS secrets/endpoints, directory brute
results (with redirect targets), and a next-steps checklist.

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

**Secret patterns** — 28 regexes covering cloud keys, payment keys, VCS tokens, chat
webhooks, JWTs, private key blocks, DB URLs with inline credentials, and generic
`api_key = "..."` assignments.

**URL triage** — three buckets: has query string, matches sensitive extension
(`.env`, `.git`, `.bak`, `.sql`, `.zip`, `.pem`...), or matches keyword
(`redirect=`, `file=`, `id=`, `next=`, `callback=`...) — i.e. IDOR/SSRF/open-redirect
candidates.

## Notes and limits

- TLS verification is disabled on purpose (recon targets often have broken certs). Never
  use this for anything transactional.
- Passive archive sources are combined with a small live HTML crawl (homepage, robots.txt,
  a few disallowed pages). No DNS brute forcing — pair it with `puredns`/`shuffledns` if you
  want active enumeration.
- Built-in wordlist is 94 paths — a starter, not a replacement for SecLists.
- Rate limiting the target is your responsibility. Lower `--threads`, raise `--delay`, or
  keep the default `auto` color mode off when logging.
- ANSI colors are opt-in via a TTY or `--color always`; piped output stays plain and safe
  to log.

## Roadmap

- [x] Live HTML asset discovery (script/link/robots) — v1.2
- [x] Security header audit + WAF deny filtering + adaptive dir retry — v1.2
- [ ] Parameter fuzzer (auto-payload on triaged param URLs)
- [ ] CORS / open-redirect / host-header checks
- [ ] Subdomain takeover detector (dangling CNAME fingerprints)
- [ ] `--json` NDJSON output for piping
- [ ] `--quiet` mode

## Legal

Use only against systems you own or have **explicit written authorization** to test.
Passive sources are queried publicly, but probing hosts and brute forcing directories is
active testing — unauthorized use is illegal in most jurisdictions. You are responsible for
staying inside your scope.

## License

MIT — see [LICENSE](LICENSE).
