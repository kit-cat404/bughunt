# bh.py — Bug Hunter Lite Toolkit

> Zero-dependency recon pipeline for bug bounty and authorized pentest work.
> One file. Python 3.9+. No `pip install`, no config, no external wordlist required.

`bh.py` takes a domain from passive subdomain discovery to a structured Markdown report:

```
passive subdomain enum → DNS resolve → live probe → tech fingerprint
      → URL harvest → parameter/file triage → JS secret hunt → report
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
| `recon`   | 6 passive sources (crt.sh, hackertarget, OTX, certspotter, urlscan, rapiddns) → DNS resolve → live probe → tech fingerprint |
| `urls`    | Harvest from Wayback (retry/backoff), CommonCrawl, OTX url_list, urlscan → triage params, sensitive files, keywords |
| `secrets` | Fetch JS bundles → 28 secret patterns (AWS/GCP/Stripe/GitHub/Slack/JWT/private keys...) + internal endpoint extraction |
| `dirs`    | Directory brute force with soft-404 detection and optional extension expansion |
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
  ◆ bh.py v1.1  · Bug Hunter Lite  · zero-dep recon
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
  │ json        bh_out\example.com\hosts.json                      │
  │ report      bh_out\example.com\report.md                       │
  ╰────────────────────────────────────────────────────────────────╯

[*] elapsed: 5.0s
```

## Output

```
bh_out/<domain>/
├── hosts.json     # subdomain, IP, status, server, title, tech
├── urls.json      # all URLs + param/file/keyword triage
├── secrets.json   # secret hits per JS file
├── dirs.json      # directory brute results
└── report.md      # cumulative report
```

`report.md` contains: summary table, live hosts table, resolving-but-dead hosts,
parameterized URLs, sensitive files, JS secrets/endpoints, directory brute results,
and a next-steps checklist.

## How detection works

**Wildcard DNS** — resolve `<random>.domain`. If it answers, every host resolving only to
that IP set is dropped.

**Soft-404** — request a random path first, record status and body length. Any later path
with the same status and a body length within 60 bytes is treated as "not found".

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
- Passive-only discovery. No DNS brute forcing — pair it with `puredns`/`shuffledns` if you
  want active enumeration.
- Built-in wordlist is 94 paths — a starter, not a replacement for SecLists.
- Rate limiting the target is your responsibility. Lower `--threads` on sensitive targets.
- ANSI colors are opt-in via a TTY or `--color always`; piped output stays plain and safe
  to log.

## Roadmap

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
