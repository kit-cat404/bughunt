#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bh.py - Bug Hunter Lite Toolkit
================================
Zero-dependency (stdlib only) recon pipeline for bug bounty / pentest.

Modules:
  recon    : passive subdomain enum -> DNS resolve -> live host -> tech fingerprint
  urls     : wayback + commoncrawl + live HTML URL harvest -> param/extension/keyword triage
  secrets  : fetch JS bundles -> regex hunt API keys, tokens, endpoints
  jwt      : offline JWT audit (decode claims, alg=none, weak HMAC secret crack, risky headers/claims)
  sourcemaps: JavaScript source map exposure (sourceMappingURL/SourceMap/.map) + source secret audit
  headers  : security header / CSP / HSTS / cookie-flag + cache-policy audit (read-only GET)
  redirects: redirect chain audit (hop-by-hop, no auto-follow) + open-redirect param probes
  dirs     : directory brute force with soft-404 + WAF challenge handling
  fuzz     : parameter fuzzer (XSS reflect, SQL error, open redirect, traversal)
             + Host / X-Forwarded-Host injection probes
             + CRLF/header-injection + IDOR-mutation param probes
             + HTTP method probes (OPTIONS Allow, TRACE echo / XST)
             + opt-in POST JSON / form body fuzzing (--post-json / --post-form)
  cors     : CORS misconfiguration check (origin reflection, null origin, credentials)
  takeover : subdomain takeover detector (DoH CNAME chain + dangling fingerprints)
  graphql  : GraphQL endpoint discovery, introspection, IDE/suggestions/batch/query probes
  api      : OpenAPI/Swagger spec discovery (JSON/YAML), endpoint + sensitive-op extraction
  api-probe: live read-only probe of sensitive OpenAPI endpoints (unauth GET vs auth GET; writes OPTIONS-only)
  cache    : cache poisoning (unkeyed headers) + web cache deception probes (cache-buster controlled)
  authz    : two-session authorization diff (BOLA/IDOR candidates) with --auth-a/--auth-b
  origin   : CDN/origin discovery (DoH DNS + Host-header fingerprints), edge vs direct origin compare
  backups  : backup/source mutation scan (.bak/.old/~/.swp/.zip) with content validation
  crawl    : bounded same-origin crawl (robots/sitemap/links) -> merges discovered URLs into urls.json
  params   : hidden query-parameter discovery (baseline vs random control, optional probes)
  dns      : DNS record audit over DoH (SPF/DMARC/DKIM/CAA/MTA-STS/TLS-RPT, dangling NS/MX, wildcard)
  oidc     : OIDC discovery audit (openid-configuration inventory, issuer match, JWKS hygiene)
  triage   : offline P1/P2/P3 prioritized finding queue from a previous run (triage.json + triage.md)
  history  : multi-run trend/timeline of new/resolved findings + open findings first-seen
  watch    : monitor cycles into a run root, diff each cycle vs previous state, auto history
  export   : export findings to self-contained HTML, native PDF, checklist.md, CSV and SARIF 2.1.0
  ingest   : import nuclei/httpx JSON(ND) output into a run dir (offline normalize -> nuclei.json/httpx.json)
  diff     : retest mode — compare two output dirs, highlight new & resolved findings
  config   : show / init config file (defaults + profiles), secrets redacted
  all      : recon + urls + secrets in one shot -> report.md

Global controls (most commands):
  --scope FILE        only probe hosts/URL-prefixes listed in FILE (one per line, # comments)
  --exclude REGEX     skip target URLs matching REGEX (full-URL match)
  --rps N             max requests per second, global across threads
  --max-requests N    total request budget; further requests are skipped
  --retries N         retry transport failures (reset/timeout/DNS) per request (default 0)
  (HTTP 429/503 responses honor the Retry-After header, capped at 60s)

Usage:
  python bh.py recon    -d example.com
  python bh.py urls     -d example.com
  python bh.py secrets  -d example.com
  python bh.py jwt      -d example.com
  python bh.py jwt      --token eyJhbGciOiJIUzI1NiJ9...
  python bh.py sourcemaps -d example.com
  python bh.py sourcemaps -u https://example.com/app.js
  python bh.py headers  -u https://example.com
  python bh.py headers  -d example.com
  python bh.py redirects -u https://example.com/login
  python bh.py redirects -d example.com
  python bh.py dirs     -u https://example.com
  python bh.py fuzz     -d example.com --max-urls 20
  python bh.py fuzz     -u https://example.com/api --post-json '{"q":"x"}'
  python bh.py cors     -u https://example.com/api/me
  python bh.py takeover -d example.com
  python bh.py graphql  -u https://example.com/graphql
  python bh.py graphql  -d example.com
  python bh.py api      -u https://example.com/openapi.json
  python bh.py api      -d example.com --max-urls 16
  python bh.py api-probe -d example.com -H "Authorization: Bearer TOKEN"
  python bh.py cache    -u https://example.com/account
  python bh.py authz    -u https://example.com/api/orders/1001 --auth-a @a.txt --auth-b @b.txt
  python bh.py origin   -d example.com --probe-aux
  python bh.py backups  -u https://example.com/config.php
  python bh.py crawl    -d example.com --max-pages 30 --max-depth 2
  python bh.py params   -u https://example.com/search --probe
  python bh.py diff     --old ./bh_out_before --new ./bh_out_after
  python bh.py history  --root ./bh_runs
  python bh.py watch    -d example.com --root ./bh_runs --fail-on-new
  python bh.py export   --dir ./bh_out/example.com
  python bh.py export   --dir ./bh_out/example.com --format html,sarif
  python bh.py ingest   --dir ./bh_out/example.com --nuclei hits.jsonl --httpx hosts.json
  python bh.py triage   --dir ./bh_out/example.com --min-severity medium
  python bh.py watch    -d example.com --root ./bh_runs --webhook https://hooks.example/notify
  python bh.py config   --init
  python bh.py takeover -d example.com --profile bugcrowd
  python bh.py all      -d example.com --json --quiet | jq

Author: operator tooling. Use only on assets inside your scope.
"""

import argparse
import base64
import csv
import difflib
import hashlib
import hmac
import html
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

VERSION = "1.19"
MAXBODY = 3 * 1024 * 1024

# Runtime output mode (set from CLI before any command runs).
QUIET = False       # suppress banners/summary/info, keep findings
JSON_MODE = False   # emit NDJSON records on stdout, route logs to stderr

# ---------------------------------------------------------------- http layer

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
]

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

OPENER = None
OPENER_NOREDIRECT = None
PROXY = None

# Extra request headers (auth/cookie/UA). Applied ONLY to in-scope target hosts,
# never to third-party archive/DoH endpoints.
DEFAULT_HEADERS = {}
CUSTOM_UA = None
SCOPE = {"domain": "", "host": ""}

# URL targeting filter (--scope FILE / --exclude REGEX). Set once per run in main().
# Only non-"passive" requests are gated; OSINT sources and DoH bypass it.
URL_FILTER = {"enabled": False, "hosts": [], "prefixes": [], "exclude": None}


class _RateGovernor(object):
    """Global request governor: --rps spacing + --max-requests budget (thread-safe).

    wait() reserves the next request slot and returns:
      "ok"        - proceed with the request (after optional rps spacing sleep)
      "exhausted" - budget spent; caller should log this ONCE
      "skip"      - budget spent; silent (subsequent calls)
    """

    def __init__(self):
        self._lock = threading.Lock()
        self.interval = 0.0
        self.next_at = 0.0
        self.budget = 0
        self.used = 0
        self._exhausted = False

    def configure(self, rps=0.0, max_requests=0):
        with self._lock:
            try:
                rps = float(rps or 0)
            except (TypeError, ValueError):
                rps = 0.0
            try:
                max_requests = int(max_requests or 0)
            except (TypeError, ValueError):
                max_requests = 0
            self.interval = (1.0 / rps) if rps > 0 else 0.0
            self.budget = max_requests if max_requests > 0 else 0
            self.used = 0
            self.next_at = 0.0
            self._exhausted = False

    def wait(self):
        with self._lock:
            if self.budget and self.used >= self.budget:
                first = not self._exhausted
                self._exhausted = True
                return "exhausted" if first else "skip"
            delay = 0.0
            if self.interval > 0.0:
                now = time.monotonic()
                delay = max(0.0, self.next_at - now)
                self.next_at = max(now, self.next_at) + self.interval
            self.used += 1
        if delay > 0.0:
            time.sleep(delay)
        return "ok"


_rate = _RateGovernor()

# Global transport-retry count (CLI-only --retries, configured in main()).
RETRY_CFG = {"retries": 0}


def retries_configured():
    """Extra transport-failure attempts allowed by the global --retries flag."""
    try:
        return max(0, int(RETRY_CFG.get("retries") or 0))
    except (TypeError, ValueError):
        return 0


def _retry_backoff(attempt):
    """Seconds to sleep before retry #attempt+1 (0.5s, 1s, 2s, ... capped at 4s)."""
    return min(0.5 * (2 ** attempt), 4.0)


def parse_header_arg(raw):
    """Parse 'Name: value' (or 'Name=value') -> (name, value) or None if invalid."""
    raw = (raw or "").strip()
    if not raw:
        return None
    if ":" in raw:
        name, value = raw.split(":", 1)
    elif "=" in raw:
        name, value = raw.split("=", 1)
    else:
        return None
    name, value = name.strip(), value.strip()
    if not re.match(r"^[A-Za-z0-9\-_]+$", name):
        return None
    if "\r" in value or "\n" in value:
        return None
    return name, value


def set_custom_headers(header_args=None, cookie=None, user_agent=None):
    """Configure -H / -b / --user-agent. Returns number of invalid -H args."""
    global DEFAULT_HEADERS, CUSTOM_UA
    DEFAULT_HEADERS = {}
    CUSTOM_UA = (user_agent or "").strip() or None
    cookie_parts = []
    invalid = 0
    for raw in header_args or []:
        parsed = parse_header_arg(raw)
        if not parsed:
            invalid += 1
            continue
        name, value = parsed
        lname = name.lower()
        if lname == "user-agent":
            CUSTOM_UA = value or None
            continue
        if lname == "cookie":
            if value:
                cookie_parts.append(value.rstrip("; "))
            continue
        existing = next((k for k in DEFAULT_HEADERS if k.lower() == lname), None)
        if existing:
            DEFAULT_HEADERS[existing] = value
        else:
            DEFAULT_HEADERS[name] = value
    if cookie:
        cookie_parts.append(cookie.rstrip("; "))
    merged = "; ".join(p for p in cookie_parts if p)
    if merged:
        DEFAULT_HEADERS["Cookie"] = merged
    return invalid


def set_scope(domain=None, url=None):
    """Restrict custom headers/UA to target host(s); third-party APIs never see them."""
    SCOPE["domain"] = norm_host(domain) if domain else ""
    SCOPE["host"] = ""
    if url:
        try:
            SCOPE["host"] = (urllib.parse.urlparse(url).hostname or "").lower()
        except Exception:
            SCOPE["host"] = ""


def _headers_apply(url):
    if not (DEFAULT_HEADERS or CUSTOM_UA):
        return False
    if not SCOPE["domain"] and not SCOPE["host"]:
        return True
    try:
        h = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if SCOPE["domain"] and is_sub_of(h, SCOPE["domain"]):
        return True
    if SCOPE["host"] and h == SCOPE["host"]:
        return True
    return False


def parse_scope_file(path):
    """Read a scope file: one host/domain/URL-prefix per line, '#' comments, blanks skipped.

    Entry forms:
      example.com            host or any subdomain (also *.example.com)
      https://api.example.com/v1   URL prefix (url.startswith)
    """
    entries = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            entries.append(line)
    return entries


def set_url_filter(scope_path=None, exclude_regex=None):
    """Configure --scope/--exclude global URL gate.

    Raises FileNotFoundError when the scope file is missing and re.error for a
    bad --exclude pattern (main() turns both into argparse errors).
    """
    global URL_FILTER
    hosts, prefixes = [], []
    if scope_path:
        for entry in parse_scope_file(scope_path):
            if "://" in entry:
                prefixes.append(entry)
            else:
                h = entry.lower().strip()
                if h.startswith("*."):
                    h = h[2:]
                h = h.strip("/")
                if h:
                    hosts.append(h)
    exclude = re.compile(exclude_regex) if exclude_regex else None
    URL_FILTER = {"enabled": bool(hosts or prefixes or exclude),
                  "hosts": hosts, "prefixes": prefixes, "exclude": exclude}
    return URL_FILTER


def url_allowed(url):
    """True when url passes the --exclude regex and --scope host/prefix patterns."""
    flt = URL_FILTER
    if flt["exclude"] is not None and flt["exclude"].search(url):
        return False
    if not flt["hosts"] and not flt["prefixes"]:
        return True
    for pfx in flt["prefixes"]:
        if url.startswith(pfx):
            return True
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    for h in flt["hosts"]:
        if host == h or host.endswith("." + h):
            return True
    return False


_SCOPE_BLOCK_LOGGED = {"done": False}


def _log_scope_block():
    if not _SCOPE_BLOCK_LOGGED["done"]:
        _SCOPE_BLOCK_LOGGED["done"] = True
        log("  [*] --scope/--exclude: out-of-scope target request(s) skipped")


def _retry_after_seconds(value):
    """Parse a Retry-After header value (delta-seconds or HTTP-date) -> seconds (0 = none)."""
    value = (value or "").strip()
    if not value:
        return 0
    try:
        return max(0, int(value))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(value)
        if dt is None:
            return 0
        return max(0, int(dt.timestamp() - time.time()))
    except Exception:
        return 0


def _honor_retry_after(status, hdrs):
    """Sleep for a 429/503 Retry-After (capped at 60s) so polite runs back off."""
    if status not in (429, 503):
        return 0
    secs = _retry_after_seconds(hdrs.get("retry-after") if hdrs else None)
    if secs <= 0:
        return 0
    capped = min(secs, 60)
    log("  [!] HTTP %d rate limited: honoring Retry-After %ds%s"
        % (status, secs, " (capped 60s)" if capped != secs else ""))
    time.sleep(capped)
    return capped


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(proxy, no_redirect=False):
    handlers = [urllib.request.HTTPSHandler(context=CTX)]
    if no_redirect:
        handlers.append(_NoRedirect())
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener(*handlers)


def set_proxy(proxy):
    """proxy: http://user:pass@host:port or socks5://host:port (socks needs extra lib)"""
    global OPENER, OPENER_NOREDIRECT, PROXY
    PROXY = proxy
    OPENER = _build_opener(proxy, False)
    OPENER_NOREDIRECT = _build_opener(proxy, True)


set_proxy(None)


def http(url, method="GET", timeout=15, headers=None, data=None, maxbody=MAXBODY,
         follow_redirects=True, passive=False, no_custom=False):
    """Return (status, headers_dict, body_text). Never raises for HTTP errors.

    With follow_redirects=False a 3xx is returned as-is (Location in headers),
    which lets callers report redirect targets instead of silently following them.

    passive=True marks OSINT/DoH requests: they bypass the --scope/--exclude gate
    (they talk to third-party providers, never the target). All requests count
    against --rps spacing and the --max-requests budget.

    no_custom=True ignores -H/-b/--user-agent (used for unauthenticated baselines
    and per-session auth comparisons); only the explicit `headers` argument applies.

    With --retries N, transport failures (connection reset, timeout, refused/DNS
    errors) are retried up to N extra times with capped exponential backoff.
    Scope-blocked and budget-exhausted requests are never retried, and HTTP
    responses (any status, incl. 429/503 which already honor Retry-After) are
    final.
    """
    attempts = 1 + retries_configured()
    last_body = ""
    for attempt in range(attempts):
        st, hdrs, body, retryable = _http_attempt(
            url, method=method, timeout=timeout, headers=headers, data=data,
            maxbody=maxbody, follow_redirects=follow_redirects, passive=passive,
            no_custom=no_custom)
        if st > 0 or not retryable:
            return st, hdrs, body
        last_body = body
        if attempt < attempts - 1:
            time.sleep(_retry_backoff(attempt))
    return 0, {}, last_body


def _http_attempt(url, method="GET", timeout=15, headers=None, data=None,
                  maxbody=MAXBODY, follow_redirects=True, passive=False,
                  no_custom=False):
    """One request attempt -> (status, headers_dict, body_text, retryable)."""
    slot = _rate.wait()
    if slot != "ok":
        return 0, {}, "bh: request budget exhausted (--max-requests)", False
    if URL_FILTER["enabled"] and not passive and not url_allowed(url):
        _log_scope_block()
        return 0, {}, "bh: blocked by --scope/--exclude", False
    opener = OPENER if follow_redirects else OPENER_NOREDIRECT
    req = urllib.request.Request(url, method=method, data=data)
    custom = False if no_custom else _headers_apply(url)
    ua = CUSTOM_UA if (custom and CUSTOM_UA) else random.choice(UA_POOL)
    req.add_header("User-Agent", ua)
    req.add_header("Accept", "*/*")
    req.add_header("Accept-Encoding", "identity")
    req.add_header("Connection", "close")
    if custom:
        for k, v in DEFAULT_HEADERS.items():
            req.add_header(k, v)
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with opener.open(req, timeout=timeout) as r:
            raw = r.read(maxbody)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            _honor_retry_after(r.status, hdrs)
            return r.status, hdrs, decode(raw), False
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(maxbody)
        except Exception:
            raw = b""
        hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        _honor_retry_after(e.code, hdrs)
        return e.code, hdrs, decode(raw), False
    except Exception as e:
        return 0, {}, "%s: %s" % (type(e).__name__, e), True


def decode(raw):
    if not raw:
        return ""
    try:
        return raw.decode("utf-8", "replace")
    except Exception:
        return raw.decode("latin-1", "replace")


def get_json(url, timeout=25, passive=False):
    st, _, body = http(url, timeout=timeout, passive=passive)
    if st != 200 or not body:
        return None
    try:
        return json.loads(body)
    except Exception:
        return None


# ------------------------------------------------------------ dns / host ops

def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        return sorted({i[4][0] for i in infos})
    except Exception:
        return []


def detect_wildcard(domain):
    """Random label that resolves => wildcard DNS. Returns set of wildcard IPs."""
    rnd = "bh%s.%s" % (''.join(random.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(12)), domain)
    return set(resolve(rnd))


# ------------------------------------------------------- tech fingerprints

TECH = [
    ("Cloudflare",      [r"cloudflare", r"__cfduid", r"cf-ray"]),
    ("Akamai",          [r"akamai", r"akamai-ghost"]),
    ("AWS CloudFront",  [r"cloudfront", r"x-amz-cf-id"]),
    ("Fastly",          [r"fastly", r"x-served-by"]),
    ("Nginx",           [r"^nginx"]),
    ("Apache",          [r"^apache"]),
    ("IIS",             [r"^microsoft-iis"]),
    ("LiteSpeed",       [r"litespeed"]),
    ("OpenResty",       [r"openresty"]),
    ("Caddy",           [r"^caddy"]),
    ("Express/Node",    [r"x-powered-by:\s*express", r"express"]),
    ("PHP",             [r"x-powered-by:\s*php", r"\.php"]),
    ("ASP.NET",         [r"x-aspnet-version", r"x-powered-by:\s*asp\.net", r"__viewstate"]),
    ("Django",          [r"csrftoken", r"django"]),
    ("Laravel",         [r"laravel_session", r"x-powered-by:\s*laravel"]),
    ("Rails",           [r"_rails_session", r"x-runtime"]),
    ("Spring Boot",     [r"whitelabel error page", r"x-application-context"]),
    ("Next.js",         [r"__next_data__", r"/_next/static/"]),
    ("Nuxt",            [r"__nuxt__", r"/_nuxt/"]),
    ("React",           [r"data-reactroot", r"react-dom"]),
    ("Vue",             [r"data-v-", r"vue\.js", r"__vue__"]),
    ("Angular",         [r"ng-version", r"ng-app"]),
    ("jQuery",          [r"jquery"]),
    ("Bootstrap",       [r"bootstrap\.min\.(css|js)"]),
    ("WordPress",       [r"wp-content", r"wp-includes", r"/wp-json/"]),
    ("Drupal",          [r"drupal", r"sites/default/files"]),
    ("Joomla",          [r"/media/jui/", r"joomla"]),
    ("Magento",         [r"mage/cookies", r"magento"]),
    ("Shopify",         [r"cdn\.shopify\.com", r"shopify"]),
    ("Ghost",           [r"ghost-url", r"content=\"ghost"]),
    ("Swagger UI",      [r"swagger-ui", r"swagger\.json"]),
    ("GraphQL",         [r"graphql", r"/graphiql"]),
    ("Firebase",        [r"firebaseio\.com", r"firebase"]),
    ("Sentry",          [r"sentry\.io", r"sentry-dsn"]),
    ("Google Analytics",[r"googletagmanager", r"google-analytics"]),
    ("Cloudflare Turnstile", [r"challenges\.cloudflare\.com"]),
    ("reCAPTCHA",       [r"google\.com/recaptcha", r"grecaptcha"]),
]

INTERESTING_EXT = re.compile(
    r"\.(?:php\d?|asp|aspx|ashx|asmx|jsp|jspx|do|action|cgi|pl|py|rb|"
    r"json|xml|yml|yaml|env|ini|conf|config|cfg|log|sql|bak|old|backup|swp|"
    r"zip|tar|gz|rar|7z|db|sqlite|pem|key|p12|pfx|crt|git|svn|DS_Store)(?:$|[?#])",
    re.I,
)

INTERESTING_KW = re.compile(
    r"(?:^|[?&/])(?:redirect|url|next|return|returnurl|continue|dest|destination|"
    r"callback|cb|target|rurl|out|view|file|filename|path|folder|dir|document|"
    r"download|upload|load|page|template|include|require|src|source|"
    r"id|uid|user|account|order|invoice|item|product|token|key|api_key|apikey|"
    r"secret|password|passwd|pwd|email|mail|debug|test|admin|role|is_admin|"
    r"format|type|action|cmd|exec|query|search|q|lang|locale|host|domain|"
    r"proxy|wsdl|soap|xml|jsonp|callback)(?:=|/|$)",
    re.I,
)

SECRET_PATTERNS = [
    ("AWS Access Key",        r"\bAKIA[0-9A-Z]{16}\b"),
    ("AWS Secret Key",        r"(?i)aws_?secret_?access_?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"),
    ("Google API Key",        r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ("Google OAuth Client",   r"\b[0-9]{8,}-[0-9a-z]{32}\.apps\.googleusercontent\.com\b"),
    ("Stripe Secret",         r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b"),
    ("Stripe Publishable",    r"\bpk_live_[0-9a-zA-Z]{20,}\b"),
    ("GitHub Token",          r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("GitLab Token",          r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
    ("Slack Token",           r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    ("Slack Webhook",         r"https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+"),
    ("Private Key Block",     r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("JWT",                   r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ("Firebase DB",           r"https://[a-z0-9\-]+\.firebaseio\.com"),
    ("Firebase API Key",      r"(?i)firebase[^0-9a-z]{0,20}AIza[0-9A-Za-z\-_]{35}"),
    ("Mapbox Token",          r"\bpk\.[A-Za-z0-9\-_]{60,}\b"),
    ("SendGrid Key",          r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ("Twilio Key",            r"\bSK[0-9a-fA-F]{32}\b"),
    ("Heroku Key",            r"(?i)heroku[^0-9a-z]{0,20}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    ("NPM Token",             r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("DigitalOcean Token",    r"\bdop_v1_[a-f0-9]{64}\b"),
    ("Shopify Token",         r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    ("Discord Webhook",       r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9\-_]+"),
    ("Discord Token",         r"\b(?:mfa\.[A-Za-z0-9\-_]{80,}|[A-Za-z0-9\-_]{24,26}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{25,30})\b"),
    ("Telegram Bot Token",    r"\b[0-9]{8,10}:[A-Za-z0-9_\-]{35}\b"),
    ("Basic Auth in URL",     r"\b(?:https?|ftp)://[^/\s:@]{2,}:[^/\s:@]{2,}@[^\s/]+"),
    ("Generic Secret Assign", r"(?i)(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key)\s*[:=]\s*['\"]([A-Za-z0-9_\-\.]{16,80})['\"]"),
]

ENDPOINT_RE = re.compile(
    r"[\"'`]((?:https?://[^\"'`\s]{4,200})|(?:/(?:api|v[0-9]|graphql|rest|internal|admin|oauth|auth|user|account|payment|webhook)[^\"'`\s]{1,150}))[\"'`]",
    re.I,
)

DEFAULT_WORDLIST = """admin
administrator
api
api/v1
api/v2
app
assets
backup
backups
config
config.json
console
dashboard
db
debug
dev
docs
download
env
.env
.git
.git/config
.git/HEAD
.svn
.htaccess
.htpasswd
.idea
.vscode
logs
login
logout
metrics
monitoring
old
panel
phpinfo.php
private
prod
public
register
robots.txt
s3
s3.yml
secret
secrets
server-status
settings
setup
shell
sql
sqlite
staging
static
status
storage
swagger
swagger-ui
swagger.json
test
tmp
upload
uploads
user
users
v1
v2
web.config
wp-admin
wp-config.php
wp-content
wp-json
xmlrpc.php
graphql
graphiql
actuator
actuator/env
actuator/health
actuator/heapdump
health
healthz
info
version
debug.log
error.log
access.log
backup.zip
backup.sql
database.sql
dump.sql
dump.tar.gz
site.zip
www.zip
config.php.bak
index.php.bak
""".split()


# --------------------------------------------------------------- utilities

def norm_host(h):
    h = h.strip().lower().strip(".")
    h = re.sub(r"^\*\.", "", h)
    h = h.split("/")[0].split(":")[0]
    return h


def is_sub_of(host, domain):
    return host == domain or host.endswith("." + domain)


def base_domain(host):
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two_level = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "mil", "sch", "web", "my"}
    if parts[-2] in two_level and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# --------------------------------------------------------------- ui / color

CSI = "\033["
RESET = CSI + "0m"
BOLD = CSI + "1m"
DIM = CSI + "2m"
RED = CSI + "31m"
GREEN = CSI + "32m"
YELLOW = CSI + "33m"
BLUE = CSI + "34m"
MAGENTA = CSI + "35m"
CYAN = CSI + "36m"
GRAY = CSI + "90m"
BRED = CSI + "91m"
BGREEN = CSI + "92m"
BYELLOW = CSI + "93m"
BBLUE = CSI + "94m"
BMAGENTA = CSI + "95m"
BCYAN = CSI + "96m"

USE_COLOR = False
_LEVEL_COLORS = {"[+]": GREEN, "[*]": CYAN, "[!]": YELLOW, "[-]": RED}
_ASCII_FALLBACK = {
    "─": "-", "│": "|", "╭": "+", "╮": "+", "╰": "+", "╯": "+",
    "├": "+", "┤": "+", "▸": ">", "◆": "*", "█": "#", "░": ".", "·": "-",
    "…": "~",
}


def safe_out(text):
    """Make text encodable for stdout (e.g. cp1252 consoles without box chars)."""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        str(text).encode(enc)
        return str(text)
    except (UnicodeEncodeError, LookupError):
        plain = "".join(_ASCII_FALLBACK.get(ch, ch) for ch in str(text))
        return plain.encode(enc, errors="replace").decode(enc, errors="replace")


def paint(text, *styles):
    if not USE_COLOR or not styles:
        return str(text)
    return "".join(styles) + str(text) + RESET


def gradient(text, palette):
    if not USE_COLOR:
        return text
    return "".join(palette[i % len(palette)] + ch for i, ch in enumerate(text)) + RESET


def status_color(st):
    if 200 <= st < 300:
        return GREEN
    if 300 <= st < 400:
        return CYAN
    if 400 <= st < 500:
        return YELLOW
    if st >= 500:
        return RED
    return DIM


def init_ui(color_mode="auto"):
    """Enable ANSI on Windows consoles; disable on pipes, NO_COLOR or --color never."""
    global USE_COLOR
    if color_mode == "never" or os.environ.get("NO_COLOR"):
        USE_COLOR = False
        return
    if color_mode == "auto" and not sys.stdout.isatty():
        USE_COLOR = False
        return
    if os.name == "nt":
        try:
            import ctypes
            kernel = ctypes.windll.kernel32
            handle = kernel.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass
    USE_COLOR = True


def log(msg="", force=False):
    out = str(msg)
    if QUIET and not force and not re.match(r"^\s*\[[+!]\]", out):
        return
    if USE_COLOR and out:
        m = re.match(r"^(\s*)(\[\+\]|\[\*\]|\[!\]|\[-\])(.*)$", out)
        if m:
            lead, tag, rest = m.groups()
            out = lead + BOLD + _LEVEL_COLORS[tag] + tag + RESET + rest
    stream = sys.stderr if JSON_MODE else sys.stdout
    print(safe_out(out), file=stream, flush=True)


def emit(record):
    """Emit one NDJSON record on stdout when --json is active."""
    if not JSON_MODE:
        return
    rec = {"tool": "bh.py", "version": VERSION,
           "ts": datetime.now().isoformat(timespec="seconds")}
    rec.update(record)
    sys.stdout.write(json.dumps(rec, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def print_header():
    if QUIET or JSON_MODE:
        return
    rule = "─" * 64
    word = gradient("bh.py", [BCYAN, BCYAN, CYAN, BMAGENTA, BMAGENTA])
    word = paint(word, BOLD) if USE_COLOR else word
    log("")
    log("  " + paint(rule, CYAN))
    log("  " + paint("◆", BCYAN) + " " + word + " "
        + paint("v" + VERSION, DIM) + "  " + paint("·", GRAY) + " "
        + paint("Bug Hunter Lite", BOLD) + "  " + paint("·", GRAY) + " "
        + paint("zero-dep recon", DIM))
    log("  " + paint(rule, CYAN))


def banner(title):
    if QUIET or JSON_MODE:
        return
    inner = 64
    log("")
    log("  " + paint("╭" + "─" * inner + "╮", CYAN))
    text = ("▸ " + title)[: inner - 2]
    pad = inner - 1 - len(text)
    log("  " + paint("│", CYAN) + " " + paint(text, BOLD, BCYAN) + " " * pad + paint("│", CYAN))
    log("  " + paint("╰" + "─" * inner + "╯", CYAN))


def summary_box(title, rows):
    """rows: list of (label, value) or (label, value, color)."""
    if QUIET or JSON_MODE:
        return
    inner = 64
    rows = [(str(r[0]), str(r[1]), (r[2] if len(r) > 2 else "")) for r in rows]
    label_w = min(max((len(r[0]) for r in rows), default=0), 18)

    log("")
    log("  " + paint("╭" + "─" * inner + "╮", CYAN))
    head = ("▸ " + title)[: inner - 2]
    log("  " + paint("│", CYAN) + " " + paint(head, BOLD, BCYAN)
        + " " * (inner - 1 - len(head)) + paint("│", CYAN))
    log("  " + paint("├" + "─" * inner + "┤", CYAN))
    for label, value, color in rows:
        lab = label[:label_w].ljust(label_w)
        max_val = inner - 4 - label_w
        val = value if len(value) <= max_val else "…" + value[-(max_val - 1):]
        visible = " " + lab + "  " + val
        pad = inner - len(visible)
        line = " " + paint(lab, DIM) + "  " + paint(val, BOLD, color)
        log("  " + paint("│", CYAN) + line + " " * max(0, pad) + paint("│", CYAN))
    log("  " + paint("╰" + "─" * inner + "╯", CYAN))


class Progress:
    """Single-line progress bar; rendered only on a TTY, skipped when piped."""

    def __init__(self, total, label="working"):
        self.total = max(1, int(total))
        self.done = 0
        self.label = label
        self.enabled = sys.stdout.isatty() and not QUIET and not JSON_MODE

    def update(self, n=1):
        self.done += n
        if not self.enabled:
            return
        width = 24
        frac = min(1.0, self.done / self.total)
        filled = int(width * frac)
        bar = "█" * filled + "░" * (width - filled)
        if USE_COLOR:
            bar = CYAN + bar + RESET
        sys.stdout.write(safe_out("\r  %s %3d/%-3d %s" % (bar, self.done, self.total, paint(self.label, DIM)) + " " * 6))
        sys.stdout.flush()

    def clear(self):
        if self.enabled:
            sys.stdout.write("\r" + " " * 110 + "\r")
            sys.stdout.flush()


# ------------------------------------------------------- subdomain sources

def src_crtsh(domain):
    out = set()
    data = get_json("https://crt.sh/?q=%%25.%s&output=json" % domain, timeout=40, passive=True)
    if isinstance(data, list):
        for row in data:
            for name in str(row.get("name_value", "")).split("\n"):
                out.add(norm_host(name))
    return out


def src_hackertarget(domain):
    out = set()
    st, _, body = http("https://api.hackertarget.com/hostsearch/?q=%s" % domain, timeout=30, passive=True)
    if st == 200 and "," in body:
        for line in body.splitlines():
            if "," in line:
                out.add(norm_host(line.split(",")[0]))
    return out


def src_otx(domain):
    out = set()
    data = get_json("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns" % domain, timeout=30, passive=True)
    if isinstance(data, dict):
        for rec in data.get("passive_dns", []) or []:
            out.add(norm_host(rec.get("hostname", "")))
    return out


def src_certspotter(domain):
    out = set()
    data = get_json(
        "https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names" % domain,
        timeout=30, passive=True,
    )
    if isinstance(data, list):
        for row in data:
            for name in row.get("dns_names", []) or []:
                out.add(norm_host(name))
    return out


def src_urlscan(domain):
    out = set()
    data = get_json("https://urlscan.io/api/v1/search/?q=domain:%s&size=1000" % domain, timeout=30, passive=True)
    if isinstance(data, dict):
        for row in data.get("results", []) or []:
            dom = (row.get("page") or {}).get("domain")
            if dom:
                out.add(norm_host(dom))
    return out


def src_rapiddns(domain):
    out = set()
    st, _, body = http("https://rapiddns.io/subdomain/%s?full=1" % domain, timeout=30, passive=True)
    if st == 200 and body:
        for m in re.finditer(r">([A-Za-z0-9_\-\.]+\.%s)<" % re.escape(domain), body):
            out.add(norm_host(m.group(1)))
    return out


SUBDOMAIN_SOURCES = [
    ("crt.sh", src_crtsh),
    ("hackertarget", src_hackertarget),
    ("alienvault-otx", src_otx),
    ("certspotter", src_certspotter),
    ("urlscan", src_urlscan),
    ("rapiddns", src_rapiddns),
]


def enumerate_subdomains(domain, threads=6):
    found = set()
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = {ex.submit(fn, domain): name for name, fn in SUBDOMAIN_SOURCES}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                res = fut.result()
            except Exception as e:
                log("  [-] %-16s error: %s" % (name, e))
                continue
            clean = {h for h in res if h and is_sub_of(h, domain) and re.match(r"^[a-z0-9_\-\.]+$", h)}
            found |= clean
            log("  [+] %-16s %5d hosts" % (name, len(clean)))
    return sorted(found)


# --------------------------------------------------------- live host probe

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

SECURITY_HEADERS = [
    ("Content-Security-Policy", "content-security-policy"),
    ("X-Frame-Options", "x-frame-options"),
    ("X-Content-Type-Options", "x-content-type-options"),
    ("Referrer-Policy", "referrer-policy"),
    ("Strict-Transport-Security", "strict-transport-security"),
    ("Permissions-Policy", "permissions-policy"),
]


def audit_security_headers(hdrs):
    """Return list of missing baseline security header names."""
    return [name for name, key in SECURITY_HEADERS
            if not (hdrs.get(key) or "").strip()]


def probe_host(host, timeout=12):
    """Return dict with status/url/server/title/tech/ips or None."""
    ips = resolve(host)
    if not ips:
        return None
    for scheme in ("https", "http"):
        url = "%s://%s/" % (scheme, host)
        st, hdrs, body = http(url, timeout=timeout, maxbody=200 * 1024)
        if st == 0:
            continue
        title = ""
        m = TITLE_RE.search(body or "")
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        blob = ("\n".join("%s: %s" % kv for kv in hdrs.items()) + "\n" + (body or "")[:60000]).lower()
        tech = sorted({name for name, pats in TECH if any(re.search(p, blob) for p in pats)})
        return {
            "host": host,
            "url": url,
            "status": st,
            "server": hdrs.get("server", ""),
            "title": title,
            "tech": tech,
            "ips": ips,
            "len": len(body or ""),
            "headers_missing": audit_security_headers(hdrs),
        }
    return None


# -------------------------------------------------------------- url harvest

def urls_wayback(domain, limit=5000):
    """CDX API with retry/backoff — it 429s aggressively under load."""
    out = set()
    q = (
        "http://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=original"
        "&collapse=urlkey&filter=statuscode:200&limit=%d" % (domain, limit)
    )
    for attempt in range(3):
        st, _, body = http(q, timeout=60, passive=True)
        if st == 200 and body.strip().startswith("["):
            try:
                data = json.loads(body)
            except Exception:
                data = []
            for row in data[1:]:
                if row:
                    out.add(row[0])
            return out
        if st in (429, 503):
            wait = 4 * (attempt + 1)
            log("  [!] wayback %s, retry in %ds" % (st, wait))
            time.sleep(wait)
            continue
        break
    return out


def urls_otx(domain, limit=5000):
    """AlienVault OTX URL list — good fallback when wayback throttles."""
    out = set()
    page = 1
    while len(out) < limit and page <= 10:
        data = get_json(
            "https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=500&page=%d"
            % (domain, page),
            timeout=30, passive=True,
        )
        if not isinstance(data, dict):
            break
        rows = data.get("url_list") or []
        if not rows:
            break
        for row in rows:
            u = row.get("url")
            if u:
                out.add(u)
        if not data.get("has_next"):
            break
        page += 1
    return out


def urls_urlscan(domain, limit=5000):
    out = set()
    data = get_json("https://urlscan.io/api/v1/search/?q=domain:%s&size=1000" % domain, timeout=30, passive=True)
    if isinstance(data, dict):
        for row in data.get("results", []) or []:
            u = (row.get("page") or {}).get("url")
            if u:
                out.add(u)
            if len(out) >= limit:
                break
    return out


def urls_commoncrawl(domain, limit=5000):
    out = set()
    idx = get_json("https://index.commoncrawl.org/collinfo.json", timeout=30, passive=True)
    if not isinstance(idx, list) or not idx:
        return out
    api = idx[0].get("cdx-api")
    if not api:
        return out
    st, _, body = http(
        "%s?url=*.%s&output=json&fl=url&collapse=urlkey&limit=%d" % (api, domain, limit),
        timeout=60, passive=True,
    )
    if st == 200 and body:
        for line in body.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.add(json.loads(line)["url"])
            except Exception:
                continue
    return out


def triage_urls(urls):
    params, files, kw = [], [], []
    for u in urls:
        if "?" in u:
            params.append(u)
        if INTERESTING_EXT.search(u):
            files.append(u)
        if INTERESTING_KW.search(u):
            kw.append(u)
    return sorted(set(params)), sorted(set(files)), sorted(set(kw))


def collect_js(urls):
    js = set()
    for u in urls:
        path = urllib.parse.urlparse(u).path.lower()
        if path.endswith(".js") or ".js?" in u.lower():
            js.add(u)
    return sorted(js)


# --------------------------------------------------- live HTML asset discovery

SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""", re.I)
LINK_HREF_RE = re.compile(
    r"""<link\b[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""", re.I)
ANCHOR_HREF_RE = re.compile(
    r"""<a\b[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""", re.I)


def _attr_value(m):
    return next((g for g in m.groups() if g), "")


def _same_domain_url(raw, base_url, domain):
    raw = (raw or "").strip()
    if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    u = urllib.parse.urldefrag(urllib.parse.urljoin(base_url, raw))[0]
    p = urllib.parse.urlparse(u)
    if p.scheme not in ("http", "https"):
        return None
    host = (p.hostname or "").lower()
    if not host or not is_sub_of(host, domain):
        return None
    return u


def extract_page_urls(html, base_url, domain, include_links=True):
    """Extract same-domain script/link (and optionally anchor) URLs from HTML."""
    found = set()
    for rx in (SCRIPT_SRC_RE, LINK_HREF_RE):
        for m in rx.finditer(html or ""):
            u = _same_domain_url(_attr_value(m), base_url, domain)
            if u:
                found.add(u)
    if include_links:
        for m in ANCHOR_HREF_RE.finditer(html or ""):
            u = _same_domain_url(_attr_value(m), base_url, domain)
            if u:
                found.add(u)
    return found


def parse_robots(text, base_url, domain):
    """Return (same-domain URLs, fetchable disallow paths, notes) from robots.txt."""
    urls, paths, notes = set(), [], []
    seen = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key, val = key.strip().lower(), val.strip()
        if not val:
            continue
        if key == "sitemap":
            u = _same_domain_url(val, base_url, domain)
            if u:
                urls.add(u)
            if re.search(r"(?i)(localhost|127\.0\.0\.1)", val):
                notes.append("robots.txt Sitemap points to %s" % val)
        elif key == "disallow":
            if "*" in val or val in ("/", ""):
                continue
            p = (val if val.startswith("/") else "/" + val).rstrip("/") or "/"
            if p not in seen:
                seen.add(p)
                paths.append(p)
    return urls, paths[:5], notes


def live_discover(domain, timeout=12, max_pages=5):
    """Fetch live homepage/robots/disallowed pages and extract JS/asset/page URLs.

    Returns (urls_set, stats). Gives URL/JS discovery even when Wayback is 429
    or the target has never been archived (common for fresh Next.js deploys).
    """
    domain = norm_host(domain)
    base = None
    home_html = ""
    for scheme in ("https", "http"):
        root = "%s://%s/" % (scheme, domain)
        st, hdrs, body = http(root, timeout=timeout, maxbody=600 * 1024)
        if st == 0:
            continue
        base = root
        if is_challenge_body(body):
            log("  [!] live discovery: homepage is a bot-challenge page (status %s)" % st)
        else:
            home_html = body or ""
        break

    stats = {"pages": 0, "urls": 0, "notes": [], "challenge": False}
    if not base:
        return set(), stats

    urls = {base}
    page_urls = [base]
    if home_html:
        urls |= extract_page_urls(home_html, base, domain)
        stats["pages"] = 1
    else:
        stats["challenge"] = True

    st, _, robots = http(base + "robots.txt", timeout=timeout, maxbody=200 * 1024)
    if st == 200 and robots and not is_challenge_body(robots):
        r_urls, paths, notes = parse_robots(robots, base, domain)
        urls |= r_urls
        stats["notes"].extend(notes)
        for p in paths[:max_pages]:
            page_url = urllib.parse.urljoin(base, p)
            if page_url in page_urls:
                continue
            page_urls.append(page_url)
            st2, _, body2 = http(page_url, timeout=timeout, maxbody=600 * 1024)
            if st2 <= 0:
                continue
            if is_challenge_body(body2):
                stats["challenge"] = True
                continue
            if st2 == 200 and body2:
                urls.add(page_url)
                urls |= extract_page_urls(body2, page_url, domain)
                stats["pages"] += 1

    urls = {u for u in urls
            if is_sub_of((urllib.parse.urlparse(u).hostname or "").lower(), domain)}
    stats["urls"] = len(urls)
    return urls, stats


# ------------------------------------------------------------ secret hunter

def scan_secrets(text):
    hits = []
    for name, pat in SECRET_PATTERNS:
        for m in re.finditer(pat, text):
            val = m.group(0)
            if len(val) > 300:
                val = val[:300] + "..."
            hits.append((name, val))
    return hits


def extract_endpoints(text):
    eps = set()
    for m in ENDPOINT_RE.finditer(text):
        ep = m.group(1).strip()
        if len(ep) < 4:
            continue
        eps.add(ep)
    return sorted(eps)[:400]


def hunt_js(urls, threads=20, timeout=15):
    results = []
    if not urls:
        return results

    def worker(u):
        st, _, body = http(u, timeout=timeout, maxbody=MAXBODY)
        if st != 200 or not body:
            return None
        return {
            "url": u,
            "size": len(body),
            "secrets": scan_secrets(body),
            "endpoints": extract_endpoints(body),
        }

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = {ex.submit(worker, u): u for u in urls}
        for fut in as_completed(futs):
            try:
                r = fut.result()
            except Exception:
                r = None
            if r and (r["secrets"] or r["endpoints"]):
                results.append(r)
    results.sort(key=lambda x: -len(x["secrets"]))
    return results


# ----------------------------------------------------------- dir brute force

CHALLENGE_MARKERS = (
    "vercel security checkpoint",
    "just a moment...",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "checking your browser before accessing",
    "cf-chl-",
    "ddos-guard",
    "sucuri website firewall",
)


def is_challenge_body(body):
    """True if body looks like a WAF/anti-bot interstitial instead of an app page."""
    low = (body or "")[:10000].lower()
    return any(m in low for m in CHALLENGE_MARKERS)


def soft404_len(base_url, timeout=10):
    rnd = "bh-%s-%d" % (''.join(random.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(10)), random.randint(100, 999))
    url = base_url.rstrip("/") + "/" + rnd
    st, _, body = http(url, timeout=timeout, maxbody=100 * 1024)
    return (st, len(body or ""), is_challenge_body(body))


def is_challenge_response(hdrs, body):
    """True for body-level challenges and WAF challenge headers."""
    if is_challenge_body(body):
        return True
    hdrs = hdrs or {}
    if (hdrs.get("x-vercel-mitigated") or "").strip().lower() == "challenge":
        return True
    if (hdrs.get("cf-mitigated") or "").strip().lower() == "challenge":
        return True
    return False


def is_waf_deny(hdrs, body):
    """True if response is a WAF deny/block page, not an application resource."""
    hdrs = hdrs or {}
    if (hdrs.get("x-vercel-mitigated") or "").strip().lower() == "deny":
        return True
    if (hdrs.get("cf-mitigated") or "").strip().lower() == "deny":
        return True
    if hdrs.get("x-sucuri-id") and "access denied" in (body or "")[:500].lower():
        return True
    return False


_CHALLENGE_SENTINEL = "__bh_challenge__"
_WAF_SENTINEL = "__bh_waf_deny__"


def brute_dirs(base_url, words, threads=25, timeout=10, extra_ext=None, delay=0.0):
    base = base_url.rstrip("/") + "/"
    w404, l404, base_challenge = soft404_len(base_url, timeout=timeout)
    log("  [*] soft-404 baseline: status=%s len=%s%s" % (w404, l404, " [CHALLENGE]" if base_challenge else ""))

    if base_challenge:
        log("  [!] baseline returns a bot-challenge page (status %s) — dir brute aborted." % w404)
        log("  [!] target is behind anti-bot/WAF; retry later with lower --threads.")
        return []

    words = list(dict.fromkeys(words))
    if extra_ext:
        ext_words = []
        for w in words:
            if "." not in w:
                for e in extra_ext:
                    ext_words.append(w + "." + e)
        words += ext_words
        words = list(dict.fromkeys(words))

    found = []
    total_words = len(words)
    throttle_lock = threading.Lock()
    next_slot = [0.0]

    def throttle():
        if delay <= 0:
            return
        with throttle_lock:
            now = time.time()
            wait = max(0.0, next_slot[0] - now)
            next_slot[0] = max(now, next_slot[0]) + delay
        if wait > 0:
            time.sleep(wait)

    def worker(w):
        throttle()
        url = base + w.lstrip("/")
        st, hdrs, body = http(url, timeout=timeout, maxbody=64 * 1024,
                              follow_redirects=False)
        ln = len(body or "")
        if st == 0:
            return None
        if is_challenge_response(hdrs, body):
            return _CHALLENGE_SENTINEL
        if is_waf_deny(hdrs, body):
            return _WAF_SENTINEL
        if st in (404, 410):
            return None
        if st == w404 and abs(ln - l404) < 60:
            return None
        res = {
            "path": w,
            "url": url,
            "status": st,
            "len": ln,
            "server": hdrs.get("server", ""),
            "ctype": hdrs.get("content-type", ""),
        }
        loc = hdrs.get("location")
        if st in (301, 302, 303, 307, 308) and loc:
            res["redirect"] = urllib.parse.urljoin(url, loc)
        return res

    def run_pass(paths, workers, label):
        challenges, waf_hits = [], 0
        prog = Progress(len(paths), label)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(worker, w): w for w in paths}
            for fut in as_completed(futs):
                w = futs[fut]
                try:
                    r = fut.result()
                except Exception:
                    r = None
                prog.update()
                if r == _CHALLENGE_SENTINEL:
                    challenges.append(w)
                elif r == _WAF_SENTINEL:
                    waf_hits += 1
                elif r:
                    prog.clear()
                    found.append(r)
                    extra = " -> " + r["redirect"] if r.get("redirect") else ""
                    log("  [+] %s %-8s %s%s" % (
                        paint("%-3s" % r["status"], BOLD, status_color(r["status"])),
                        str(r["len"]) + "b", r["url"], extra))
        prog.clear()
        return challenges, waf_hits

    blocked_paths, waf = run_pass(words, threads, "bruteforcing")
    if waf:
        log("  [!] %d WAF-deny response(s) ignored (block page, not a real path)." % waf)

    if blocked_paths:
        ratio = len(blocked_paths) / float(total_words or 1)
        log("  [!] %d/%d responses were bot-challenge pages (WAF/anti-bot)." % (len(blocked_paths), total_words))
        if ratio >= 0.25 and blocked_paths:
            retry_threads = max(1, min(threads // 2, 4))
            delay = max(delay, 0.25)
            log("  [*] challenge ratio high (%.0f%%) — pausing 6s, retrying %d path(s) at %d threads, delay %.2fs"
                % (ratio * 100, len(blocked_paths), retry_threads, delay))
            time.sleep(6)
            blocked2, waf2 = run_pass(blocked_paths, retry_threads, "retrying")
            if waf2:
                log("  [!] %d WAF-deny response(s) ignored during retry." % waf2)
            if blocked2:
                log("  [!] %d path(s) still challenge after retry — results incomplete." % len(blocked2))
                log("  [!] lower --threads, add --delay, or retry later.")
        else:
            log("  [!] lower --threads or add --delay for full coverage.")

    uniq = {r["path"]: r for r in found}
    all_found = sorted(uniq.values(), key=lambda x: (x["status"], x["path"]))
    return all_found


# ------------------------------------------------------------------ report

def load_previous(outdir):
    """Merge results from earlier runs in the same outdir so report stays cumulative."""
    d = {}
    if not os.path.isdir(outdir):
        return d
    try:
        with open(os.path.join(outdir, "hosts.json"), encoding="utf-8") as f:
            d["hosts"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "urls.json"), encoding="utf-8") as f:
            obj = json.load(f)
        if isinstance(obj, dict):
            d.update(obj)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "secrets.json"), encoding="utf-8") as f:
            d["js_hits"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "dirs.json"), encoding="utf-8") as f:
            d["dirs"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "fuzz.json"), encoding="utf-8") as f:
            obj = json.load(f)
        if isinstance(obj, dict):
            d["fuzz"] = obj.get("findings") or []
            d["host_header"] = obj.get("host_header") or []
        elif isinstance(obj, list):
            d["fuzz"] = obj
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "cors.json"), encoding="utf-8") as f:
            d["cors"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "takeover.json"), encoding="utf-8") as f:
            d["takeover"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "graphql.json"), encoding="utf-8") as f:
            d["graphql"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "api.json"), encoding="utf-8") as f:
            d["api"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "jwt.json"), encoding="utf-8") as f:
            d["jwt"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "sourcemaps.json"), encoding="utf-8") as f:
            d["sourcemaps"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "headers.json"), encoding="utf-8") as f:
            d["headers"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "redirects.json"), encoding="utf-8") as f:
            d["redirects"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "params.json"), encoding="utf-8") as f:
            d["params"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "exposure.json"), encoding="utf-8") as f:
            d["exposure"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "wellknown.json"), encoding="utf-8") as f:
            d["wellknown"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "dns.json"), encoding="utf-8") as f:
            d["dns"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "oidc.json"), encoding="utf-8") as f:
            d["oidc"] = json.load(f)
    except Exception:
        pass
    for _jkey, _jfile in (("api_probe", "api_probe.json"), ("cache", "cache.json"),
                          ("authz", "authz.json"), ("origin", "origin.json"),
                          ("backups", "backups.json"), ("crawl", "crawl.json")):
        try:
            with open(os.path.join(outdir, _jfile), encoding="utf-8") as f:
                d[_jkey] = json.load(f)
        except Exception:
            pass
    try:
        with open(os.path.join(outdir, "nuclei.json"), encoding="utf-8") as f:
            d["nuclei"] = json.load(f)
    except Exception:
        pass
    try:
        with open(os.path.join(outdir, "httpx.json"), encoding="utf-8") as f:
            d["httpx"] = json.load(f)
    except Exception:
        pass
    return d


def write_report(outdir, domain, data):
    os.makedirs(outdir, exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    path = os.path.join(outdir, "report.md")
    lines = []
    a = lines.append
    a("# Bug Hunter Report — `%s`" % domain)
    a("")
    a("- Generated: %s" % ts)
    a("- Tool: bh.py v%s" % VERSION)
    a("")

    hosts = data.get("hosts") or []
    live = [h for h in hosts if h.get("status")]
    a("## Summary")
    a("")
    a("| Metric | Count |")
    a("|---|---|")
    a("| Subdomains discovered | %d |" % len(hosts))
    a("| Live hosts | %d |" % len(live))
    a("| URLs harvested | %d |" % len(data.get("urls") or []))
    a("| URLs with params | %d |" % len(data.get("param_urls") or []))
    a("| JS files scanned | %d |" % len(data.get("js_files") or []))
    a("| Secret hits | %d |" % sum(len(r.get("secrets") or []) for r in (data.get("js_hits") or []) if isinstance(r, dict)))
    a("| Fuzz findings | %d |" % len(data.get("fuzz") or []))
    a("| CORS findings | %d |" % sum(len(r.get("findings") or []) for r in (data.get("cors") or []) if isinstance(r, dict)))
    a("| Takeover candidates | %d |" % len([t for t in (data.get("takeover") or [])
                                             if t.get("verdict") in ("confirmed", "dangling-dns", "potential")]))
    a("| GraphQL findings | %d |" % sum(len(g.get("findings") or []) for g in (data.get("graphql") or [])
                                        if isinstance(g, dict)))
    a("| OpenAPI specs exposed | %d |" % len([s for s in (data.get("api") or [])
                                              if isinstance(s, dict) and s.get("is_spec")]))
    a("| API spec findings | %d |" % sum(len(s.get("findings") or []) for s in (data.get("api") or [])
                                         if isinstance(s, dict)))
    a("| JWTs analyzed | %d |" % len([j for j in (data.get("jwt") or []) if isinstance(j, dict)]))
    a("| JWT findings | %d |" % sum(len(j.get("findings") or []) for j in (data.get("jwt") or [])
                                     if isinstance(j, dict)))
    a("| Source maps found | %d |" % len([s for s in (data.get("sourcemaps") or [])
                                           if isinstance(s, dict)]))
    a("| Source map findings | %d |" % sum(len(s.get("findings") or []) for s in (data.get("sourcemaps") or [])
                                            if isinstance(s, dict)))
    a("| Header audits | %d |" % len([h for h in (data.get("headers") or []) if isinstance(h, dict)]))
    a("| Header audit findings | %d |" % sum(len(h.get("findings") or []) for h in (data.get("headers") or [])
                                              if isinstance(h, dict)))
    a("| Redirect audits | %d |" % len([r for r in (data.get("redirects") or []) if isinstance(r, dict)]))
    a("| Redirect findings | %d |" % sum(len(r.get("findings") or []) for r in (data.get("redirects") or [])
                                         if isinstance(r, dict)))
    a("| Hidden params accepted | %d |" % sum(len(p.get("accepted") or []) for p in (data.get("params") or [])
                                               if isinstance(p, dict)))
    a("| Exposed sensitive paths | %d |" % sum(len(r.get("hits") or []) for r in (data.get("exposure") or [])
                                               if isinstance(r, dict)))
    a("| Well-known files found | %d |" % sum(len(r.get("found") or []) for r in (data.get("wellknown") or [])
                                               if isinstance(r, dict)))
    a("| DNS audit findings | %d |" % sum(len(r.get("findings") or []) for r in (data.get("dns") or [])
                                          if isinstance(r, dict)))
    a("| OIDC docs found | %d |" % len([r for r in (data.get("oidc") or [])
                                        if isinstance(r, dict) and r.get("found")]))
    a("| API live probes | %d |" % len([r for r in (data.get("api_probe") or [])
                                        if isinstance(r, dict)]))
    a("| Cache probe findings | %d |" % sum(len(r.get("findings") or []) for r in (data.get("cache") or [])
                                             if isinstance(r, dict)))
    a("| Authz probes | %d |" % len([r for r in (data.get("authz") or []) if isinstance(r, dict)]))
    a("| Origin candidates | %d |" % sum(len(r.get("candidates") or []) for r in (data.get("origin") or [])
                                          if isinstance(r, dict)))
    a("| Backup scan hits | %d |" % sum(len(r.get("hits") or []) for r in (data.get("backups") or [])
                                         if isinstance(r, dict)))
    crawl_obj = data.get("crawl") if isinstance(data.get("crawl"), dict) else {}
    a("| Crawl pages fetched | %d |" % len(crawl_obj.get("pages") or []))
    a("| Imported Nuclei findings | %d |" % sum(len(r.get("findings") or []) for r in (data.get("nuclei") or [])
                                               if isinstance(r, dict)))
    a("| Imported httpx probes | %d |" % len([r for r in (data.get("httpx") or [])
                                             if isinstance(r, dict)]))
    a("")

    if live:
        a("## Live Hosts")
        a("")
        a("| Status | Host | Server | Tech | Title |")
        a("|---|---|---|---|---|")
        for h in sorted(live, key=lambda x: x["host"]):
            a("| %s | `%s` | %s | %s | %s |" % (
                h["status"], h["host"], (h.get("server") or "-")[:28],
                ", ".join(h.get("tech") or [])[:60] or "-",
                (h.get("title") or "-")[:50].replace("|", "\\|"),
            ))
        a("")

    hdr_hosts = [h for h in live if h.get("headers_missing")]
    if hdr_hosts:
        a("## Missing Security Headers")
        a("")
        a("| Host | Missing |")
        a("|---|---|")
        for h in sorted(hdr_hosts, key=lambda x: x["host"]):
            a("| `%s` | %s |" % (h["host"], ", ".join(h["headers_missing"])))
        a("")

    dead = [h for h in hosts if not h.get("status")]
    if dead:
        a("## Resolving but Dead")
        a("")
        for h in dead[:300]:
            a("- `%s` -> %s" % (h["host"], ", ".join(h.get("ips") or []) or "(no DNS)"))
        a("")

    for section, key, limit in [
        ("Parameterized URLs (IDOR/SSRF/XSS candidates)", "param_urls", 200),
        ("Interesting Files / Backups", "file_urls", 200),
        ("Keyword-Matched URLs", "kw_urls", 200),
    ]:
        items = data.get(key) or []
        if items:
            a("## %s" % section)
            a("")
            for u in items[:limit]:
                a("- %s" % u)
            if len(items) > limit:
                a("- ... and %d more (see json)" % (len(items) - limit))
            a("")

    js_hits = data.get("js_hits") or []
    if js_hits:
        a("## JS Secrets & Endpoints")
        a("")
        for r in js_hits:
            if not isinstance(r, dict):
                continue
            a("### `%s`" % r.get("url", "?"))
            a("")
            secrets = r.get("secrets") or []
            endpoints = r.get("endpoints") or []
            if secrets:
                a("**Secrets:**")
                a("")
                a("```")
                for name, val in secrets[:40]:
                    if str(name).upper() == "JWT" or str(val).strip().startswith("eyJ"):
                        a("[%s] %s (redacted)" % (name, _jwt_hint(val)))
                    else:
                        a("[%s] %s" % (name, val))
                a("```")
                a("")
            if endpoints:
                a("**Endpoints:**")
                a("")
                for e in endpoints[:60]:
                    a("- `%s`" % e)
                a("")

    dirs = data.get("dirs") or []
    if dirs:
        a("## Directory Brute Results")
        a("")
        a("| Status | Size | URL | Redirect | Type |")
        a("|---|---|---|---|---|")
        for d in dirs:
            a("| %s | %s | %s | %s | %s |" % (
                d.get("status"), d.get("len"), d.get("url"),
                d.get("redirect") or "-", (d.get("ctype") or "")[:40]))
        a("")

    fuzz = data.get("fuzz") or []
    if fuzz:
        a("## Parameter Fuzzing")
        a("")
        a("| Severity | Type | Param | URL | Evidence |")
        a("|---|---|---|---|---|")
        for f in fuzz:
            pname = str(f.get("param", "-"))
            loc = f.get("location")
            if loc and loc != "query":
                pname = "%s (%s)" % (pname, loc)
            a("| %s | %s | `%s` | %s | %s |" % (
                f.get("severity", "-"), f.get("type", "-"), pname,
                f.get("url", "-"), (f.get("evidence") or "-").replace("|", "\\|")[:120]))
        a("")

    host_header = data.get("host_header") or []
    reflected = [h for h in host_header if h.get("reflected")]
    if reflected:
        a("## Host Header Injection")
        a("")
        a("| Header | Status | Injected value | Evidence |")
        a("|---|---|---|---|")
        for h in reflected:
            a("| %s | %s | `%s` | %s |" % (
                h.get("header"), h.get("status"), h.get("injected"),
                (h.get("evidence") or "-").replace("|", "\\|")[:120]))
        a("")

    cors = data.get("cors") or []
    cors_rows = [(c.get("url", "?"), f) for c in cors if isinstance(c, dict)
                 for f in (c.get("findings") or [])]
    if cors_rows:
        a("## CORS Misconfiguration")
        a("")
        a("| Severity | Type | URL | Evidence |")
        a("|---|---|---|---|")
        for url, f in cors_rows:
            a("| %s | %s | %s | %s |" % (
                f.get("severity", "-"), f.get("type", "-"), url,
                (f.get("evidence") or "-").replace("|", "\\|")[:120]))
        a("")

    takeover = data.get("takeover") or []
    interesting = [t for t in takeover
                   if t.get("verdict") in ("confirmed", "dangling-dns", "potential")]
    if interesting:
        a("## Subdomain Takeover Candidates")
        a("")
        a("| Verdict | Host | Provider | CNAME | Evidence |")
        a("|---|---|---|---|---|")
        for t in interesting:
            a("| %s | `%s` | %s | %s | %s |" % (
                t.get("verdict"), t.get("host"), t.get("provider") or "-",
                ", ".join(t.get("cname") or []) or "-",
                (t.get("evidence") or "-").replace("|", "\\|")[:120]))
        a("")

    gql = data.get("graphql") or []
    gql_eps = [g for g in gql if isinstance(g, dict) and g.get("is_graphql")]
    gql_rows = [(g.get("url", "?"), f) for g in gql if isinstance(g, dict)
                for f in (g.get("findings") or [])]
    if gql_eps or gql_rows:
        a("## GraphQL")
        a("")
        if gql_eps:
            a("| Endpoint | Introspection | Queries | Mutations | Suspicious mutations | Accessible queries |")
            a("|---|---|---|---|---|---|")
            for g in gql_eps:
                intr = g.get("introspection") or {}
                enabled = bool(intr.get("enabled"))
                a("| `%s` | %s | %s | %s | %s | %s |" % (
                    g.get("url"),
                    "enabled" if enabled else "disabled",
                    intr.get("queries", "-") if enabled else "-",
                    intr.get("mutations", "-") if enabled else "-",
                    ", ".join((intr.get("suspicious_mutations") or [])[:8]) or "-",
                    ", ".join(g.get("accessible_queries") or []) or "-"))
            a("")
        if gql_rows:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for url, f in gql_rows:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"), url,
                    (f.get("evidence") or "-").replace("|", "\\|")[:140]))
            a("")
        sus_all = sorted({m for g in gql_eps
                          for m in ((g.get("introspection") or {}).get("suspicious_mutations") or [])})
        if sus_all:
            a("**Sensitive-looking mutations to review manually:** "
              + ", ".join("`%s`" % m for m in sus_all[:40]))
            a("")

    api_specs = [s for s in (data.get("api") or []) if isinstance(s, dict) and s.get("is_spec")]
    if api_specs:
        a("## OpenAPI / Swagger")
        a("")
        a("| Spec | Version | Title | Base URL | Endpoints | Sensitive | Unauth | Auth schemes |")
        a("|---|---|---|---|---|---|---|---|")
        for s in api_specs:
            ep = str(s.get("endpoints_total", 0))
            if s.get("endpoints_truncated"):
                ep += " (truncated)"
            a("| `%s` | %s | %s | `%s` | %s | %s | %s | %s |" % (
                s.get("url", "?"), s.get("spec_version") or "-",
                (s.get("title") or "-").replace("|", "\\|")[:60],
                s.get("base_url") or "-", ep, s.get("sensitive_count", 0),
                s.get("unauth_total", 0),
                ", ".join(s.get("auth_schemes") or []) or "none"))
        a("")
        api_rows = [(s.get("url", "?"), f) for s in api_specs
                    for f in (s.get("findings") or []) if isinstance(f, dict)]
        if api_rows:
            a("| Severity | Type | Spec | Evidence |")
            a("|---|---|---|---|")
            for url, f in api_rows:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"), url,
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")
        sens_eps = [(s, e) for s in api_specs for e in (s.get("endpoints") or [])
                    if isinstance(e, dict) and e.get("sensitive")]
        if sens_eps:
            a("**Sensitive-looking operations to review manually:**")
            a("")
            a("| Method | Path | Auth declared | Operation | Parameters |")
            a("|---|---|---|---|---|")
            for s, e in sens_eps[:60]:
                params = ", ".join(
                    "%s%s" % (p.get("name"), "" if p.get("required") else "?")
                    for p in (e.get("parameters") or []) if isinstance(p, dict))
                a("| %s | `%s` | %s | %s | %s |" % (
                    e.get("method"), e.get("path"),
                    "yes" if e.get("auth") else "**no**",
                    e.get("operation_id") or "-", params[:120] or "-"))
            if len(sens_eps) > 60:
                a("")
                a("_... and %d more sensitive operation(s) (see api.json)_" % (len(sens_eps) - 60))
            a("")

    jwt_rows = [j for j in (data.get("jwt") or []) if isinstance(j, dict)]
    if jwt_rows:
        a("## JWT Analysis")
        a("")
        a("| Token | Alg | kid | Weak secret | Claims (keys) | Findings |")
        a("|---|---|---|---|---|---|")
        for j in jwt_rows:
            weak = ("`%s`" % str(j["weak_secret"]).replace("`", "'")[:60]
                    .replace("|", "\\|")) if j.get("weak_secret") else "-"
            claim_keys = ", ".join(str(k).replace("|", "\\|") for k in
                                   list((j.get("claims") or {}).keys())[:16])
            a("| %s | %s | %s | %s | %s | %d |" % (
                j.get("id") or "-", j.get("alg") or "-",
                (str(j["kid"]).replace("|", "\\|")[:40]) if j.get("kid") else "-",
                weak, claim_keys[:160] or "-", len(j.get("findings") or [])))
        a("")
        jwt_findings = [(j.get("id") or j.get("token_hint") or "?", f)
                        for j in jwt_rows for f in (j.get("findings") or [])
                        if isinstance(f, dict)]
        if jwt_findings:
            a("| Severity | Type | Token | Evidence |")
            a("|---|---|---|---|")
            for tid, f in jwt_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"), tid,
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")
        weak_rows = [j for j in jwt_rows if j.get("weak_secret")]
        if weak_rows:
            a("**Tokens signed with a cracked HMAC secret — treat as forgeable; rotate the signing "
              "key and invalidate existing sessions:** "
              + ", ".join("`%s`" % (j.get("id") or "?") for j in weak_rows[:30]))
            a("")

    sm_rows = [s for s in (data.get("sourcemaps") or []) if isinstance(s, dict)]
    if sm_rows:
        a("## Source Map Exposure")
        a("")
        a("| Map URL | JS asset | Via | Sources | With source | Size | Secrets | Findings |")
        a("|---|---|---|---|---|---|---|---|")
        for s in sm_rows:
            a("| %s | %s | %s | %s%s | %s | %s B | %s | %d |" % (
                str(s.get("url") or "-").replace("|", "\\|"),
                str(s.get("js_url") or "-").replace("|", "\\|"),
                "inline" if s.get("inline") else str(s.get("via") or "-").replace("|", "\\|"),
                s.get("sources_count", 0),
                " (truncated)" if s.get("sources_truncated") else "",
                s.get("sources_content_count", 0), s.get("map_size") or 0,
                len(s.get("secrets") or []), len(s.get("findings") or [])))
        a("")
        sm_findings = [(s.get("url") or "?", f) for s in sm_rows
                       for f in (s.get("findings") or []) if isinstance(f, dict)]
        if sm_findings:
            a("| Severity | Type | Map | Evidence |")
            a("|---|---|---|---|")
            for surl, f in sm_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(surl).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:180]))
            a("")
        sample_paths = []
        for s in sm_rows:
            for pth in (s.get("sources") or []):
                if pth not in sample_paths:
                    sample_paths.append(pth)
                if len(sample_paths) >= 20:
                    break
            if len(sample_paths) >= 20:
                break
        if sample_paths:
            a("**Sample exposed source paths:** "
              + ", ".join("`%s`" % str(x).replace("`", "'") for x in sample_paths[:20]))
            a("")

    hdr_rows = [h for h in (data.get("headers") or []) if isinstance(h, dict)]
    if hdr_rows:
        a("## HTTP Header & Cookie Audit")
        a("")
        a("| URL | Status | Scheme | CSP | HSTS max-age | Cookies | Missing | Findings |")
        a("|---|---|---|---|---|---|---|---|")
        for h in hdr_rows:
            csp = h.get("csp") or {}
            if csp.get("present"):
                csp_s = "enforced" if csp.get("enforced") else "report-only"
            else:
                csp_s = "missing"
            hsts = h.get("hsts") or {}
            if hsts.get("present"):
                hsts_s = str(hsts.get("max_age")) if hsts.get("max_age") is not None else "present"
            else:
                hsts_s = "-"
            a("| %s | %s | %s | %s | %s | %d | %s | %d |" % (
                str(h.get("url") or "-").replace("|", "\\|"),
                h.get("status", "-"),
                str(h.get("scheme") or "-").replace("|", "\\|"),
                csp_s, hsts_s, len(h.get("cookies") or []),
                ", ".join(h.get("missing") or []) or "-",
                len(h.get("findings") or [])))
        a("")
        hdr_findings = [(h.get("url") or "?", f) for h in hdr_rows
                        for f in (h.get("findings") or []) if isinstance(f, dict)]
        if hdr_findings:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for hurl, f in hdr_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(hurl).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:180]))
            a("")
        cookie_rows = [(h.get("url") or "?", c) for h in hdr_rows
                       for c in (h.get("cookies") or []) if isinstance(c, dict)]
        if cookie_rows:
            a("| Cookie | Secure | HttpOnly | SameSite | Path | Domain | Session |")
            a("|---|---|---|---|---|---|---|")
            for _curl, c in cookie_rows[:100]:
                a("| `%s` | %s | %s | %s | %s | %s | %s |" % (
                    str(c.get("name") or "-").replace("|", "\\|")[:60],
                    "yes" if c.get("secure") else "**no**",
                    "yes" if c.get("httponly") else "**no**",
                    str(c.get("samesite") or "-").replace("|", "\\|"),
                    str(c.get("path") or "-").replace("|", "\\|"),
                    str(c.get("domain") or "-").replace("|", "\\|"),
                    "yes" if c.get("session") else "no"))
            if len(cookie_rows) > 100:
                a("")
                a("_... and %d more cookie(s) (see headers.json)_" % (len(cookie_rows) - 100))
            a("")

    rdr_rows = [r for r in (data.get("redirects") or []) if isinstance(r, dict)]
    if rdr_rows:
        a("## Redirect Chain Audit")
        a("")
        a("| URL | Final URL | Final status | Redirects | Loop | Stopped | Findings |")
        a("|---|---|---|---|---|---|---|")
        for r in rdr_rows:
            a("| %s | %s | %s | %d | %s | %s | %d |" % (
                str(r.get("url") or "-").replace("|", "\\|"),
                str(r.get("final_url") or "-").replace("|", "\\|"),
                r.get("final_status", "-"), r.get("hops", 0),
                "yes" if r.get("loop") else "no",
                str(r.get("stopped") or "-").replace("|", "\\|"),
                len(r.get("findings") or [])))
        a("")
        hop_rows = []
        for r in rdr_rows:
            for idx, c in enumerate(r.get("chain") or []):
                if isinstance(c, dict):
                    hop_rows.append((r.get("url") or "?", idx, c))
        if hop_rows:
            a("| URL | Hop | Status | Target |")
            a("|---|---|---|---|")
            for rurl, idx, c in hop_rows[:100]:
                target = c.get("resolved") or c.get("location") or "-"
                a("| %s | %d | %s | %s |" % (
                    str(rurl).replace("|", "\\|"), idx, c.get("status", "-"),
                    str(target).replace("|", "\\|")[:180]))
            if len(hop_rows) > 100:
                a("")
                a("_... and %d more hop(s) (see redirects.json)_" % (len(hop_rows) - 100))
            a("")
        rdr_findings = [(r.get("url") or "?", f) for r in rdr_rows
                        for f in (r.get("findings") or []) if isinstance(f, dict)]
        if rdr_findings:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for rurl, f in rdr_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(rurl).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:180]))
            a("")

    exp_rows = [r for r in (data.get("exposure") or []) if isinstance(r, dict)]
    exp_hits = [(r.get("base") or "?", h) for r in exp_rows
                for h in (r.get("hits") or []) if isinstance(h, dict)]
    if exp_hits:
        a("## Sensitive File Exposure")
        a("")
        a("| Severity | Type | URL | Status | Size | Evidence |")
        a("|---|---|---|---|---|---|")
        for _base, h in exp_hits[:200]:
            a("| %s | %s | %s | %s | %s | %s |" % (
                h.get("severity", "-"), h.get("type", "-"),
                str(h.get("url") or "-").replace("|", "\\|"),
                h.get("status", "-"), h.get("len", "-"),
                str(h.get("snippet") or "-").replace("|", "\\|")[:140]))
        if len(exp_hits) > 200:
            a("")
            a("_... and %d more hit(s) (see exposure.json)_" % (len(exp_hits) - 200))
        a("")

    wk_rows = [r for r in (data.get("wellknown") or []) if isinstance(r, dict)]
    wk_found = [(r.get("base") or "?", f) for r in wk_rows
                for f in (r.get("found") or []) if isinstance(f, dict)]
    wk_findings = [(r.get("base") or "?", f) for r in wk_rows
                   for f in (r.get("findings") or []) if isinstance(f, dict)]
    if wk_found or wk_findings:
        a("## Well-Known Files & Configuration")
        a("")
        if wk_found:
            a("| Base | File | Status | Size | Detail |")
            a("|---|---|---|---|---|")
            for base, f in wk_found[:100]:
                a("| %s | `%s` | %s | %s | %s |" % (
                    str(base).replace("|", "\\|"),
                    str(f.get("path") or "-").replace("`", "'"),
                    f.get("status", "-"), f.get("len", "-"),
                    str(f.get("detail") or "-").replace("|", "\\|")[:100]))
            if len(wk_found) > 100:
                a("")
                a("_... and %d more file(s) (see wellknown.json)_" % (len(wk_found) - 100))
            a("")
        if wk_findings:
            a("| Severity | Type | Base | Evidence |")
            a("|---|---|---|---|")
            for base, f in wk_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(base).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    dns_rows = [r for r in (data.get("dns") or []) if isinstance(r, dict)]
    dns_findings = [(r.get("domain") or "?", f) for r in dns_rows
                    for f in (r.get("findings") or []) if isinstance(f, dict)]
    if dns_rows:
        a("## DNS Record Audit")
        a("")
        a("| Domain | A | AAAA | MX | NS | SPF | DMARC | CAA | Findings |")
        a("|---|---|---|---|---|---|---|---|---|")
        for r in dns_rows:
            _recs = r.get("records") or {}
            a("| `%s` | %d | %d | %d | %d | %s | %s | %s | %d |" % (
                str(r.get("domain") or "?").replace("|", "\\|").replace("`", "'"),
                len(_recs.get("A") or []), len(_recs.get("AAAA") or []),
                len(_recs.get("MX") or []), len(_recs.get("NS") or []),
                "yes" if r.get("spf") else "no",
                "yes" if r.get("dmarc") else "no",
                "yes" if _recs.get("CAA") else "no",
                len(r.get("findings") or [])))
        a("")
        if dns_findings:
            a("| Severity | Type | Domain | Evidence |")
            a("|---|---|---|---|")
            for dom, f in dns_findings:
                a("| %s | %s | `%s` | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(dom).replace("|", "\\|").replace("`", "'"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    oidc_rows = [r for r in (data.get("oidc") or []) if isinstance(r, dict)]
    oidc_findings = [(r.get("issuer_url") or "?", f) for r in oidc_rows
                     for f in (r.get("findings") or []) if isinstance(f, dict)]
    if oidc_rows:
        a("## OIDC Discovery Audit")
        a("")
        a("| Issuer URL | Doc | Issuer | Endpoints | JWKS keys | Findings |")
        a("|---|---|---|---|---|---|")
        for r in oidc_rows:
            a("| `%s` | %s | %s | %d | %s | %d |" % (
                str(r.get("issuer_url") or "?").replace("|", "\\|").replace("`", "'"),
                "found" if r.get("found") else "absent",
                str(r.get("issuer") or "-").replace("|", "\\|").replace("`", "'")[:60],
                len(r.get("endpoints") or {}),
                (r.get("jwks") or {}).get("key_count", "-")
                if r.get("jwks") else "-",
                len(r.get("findings") or [])))
        a("")
        if oidc_findings:
            a("| Severity | Type | Issuer | Evidence |")
            a("|---|---|---|---|")
            for iu, f in oidc_findings:
                a("| %s | %s | `%s` | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(iu).replace("|", "\\|").replace("`", "'"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    nucl_rows = [r for r in (data.get("nuclei") or []) if isinstance(r, dict)]
    nucl_findings = [(r.get("host") or r.get("url") or "?", f) for r in nucl_rows
                     for f in (r.get("findings") or []) if isinstance(f, dict)]
    if nucl_rows:
        a("## Imported Nuclei Findings")
        a("")
        a("| Template | Name | Severity | URL | Matcher |")
        a("|---|---|---|---|---|")
        for r in nucl_rows:
            a("| `%s` | %s | %s | %s | %s |" % (
                str(r.get("template_id") or "-").replace("|", "\\|").replace("`", "'"),
                str(r.get("name") or "-").replace("|", "\\|")[:80],
                str(r.get("severity") or "-"),
                str(r.get("url") or "-").replace("|", "\\|"),
                str(r.get("matcher") or "-").replace("|", "\\|")[:60]))
        a("")
        if nucl_findings:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for src, f in nucl_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(f.get("url") or src).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    hx_rows = [r for r in (data.get("httpx") or []) if isinstance(r, dict)]
    hx_findings = [(r.get("url") or "?", f) for r in hx_rows
                   for f in (r.get("findings") or []) if isinstance(f, dict)]
    if hx_rows:
        a("## Imported httpx Probes")
        a("")
        a("| URL | Status | Title | Tech | Server |")
        a("|---|---|---|---|---|")
        for r in hx_rows:
            a("| %s | %s | %s | %s | %s |" % (
                str(r.get("url") or "-").replace("|", "\\|"),
                r.get("status", "-"),
                str(r.get("title") or "-").replace("|", "\\|")[:60],
                str(", ".join(r.get("tech") or []) or "-").replace("|", "\\|")[:80],
                str(r.get("server") or "-").replace("|", "\\|")[:60]))
        a("")
        if hx_findings:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for src, f in hx_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(f.get("url") or src).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    params_res = [p for p in (data.get("params") or []) if isinstance(p, dict)]
    if params_res:
        a("## Hidden Parameter Discovery")
        a("")
        acc_rows = [(p.get("url", "?"), x) for p in params_res
                    for x in (p.get("accepted") or []) if isinstance(x, dict)]
        if acc_rows:
            a("| URL | Param | Status | Evidence |")
            a("|---|---|---|---|")
            for url, x in acc_rows:
                a("| %s | `%s` | %s | %s |" % (
                    url, x.get("param", "-"), x.get("status", "-"),
                    (x.get("evidence") or "-").replace("|", "\\|")[:120]))
            a("")
        param_findings = [(p.get("url", "?"), f) for p in params_res
                          for f in (p.get("findings") or [])
                          if isinstance(f, dict) and f.get("type") != "param-found"]
        if param_findings:
            a("| Severity | Type | Param | URL | Evidence |")
            a("|---|---|---|---|---|")
            for url, f in param_findings:
                a("| %s | %s | `%s` | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"), f.get("param", "-"), url,
                    (f.get("evidence") or "-").replace("|", "\\|")[:120]))
            a("")

    ap_rows = [r for r in (data.get("api_probe") or []) if isinstance(r, dict)]
    ap_findings = [(r.get("url") or "?", f) for r in ap_rows
                   for f in (r.get("findings") or []) if isinstance(f, dict)]
    if ap_rows:
        a("## API Live Probe")
        a("")
        a("| Method | Path | Verdict | Unauth | Auth | Declared auth |")
        a("|---|---|---|---|---|---|")
        for r in ap_rows[:150]:
            ua = r.get("unauth") or {}
            au = r.get("auth") or {}
            a("| %s | `%s` | %s | %s | %s | %s |" % (
                r.get("probed_method") or r.get("method") or "-",
                str(r.get("path") or "-").replace("|", "\\|").replace("`", "'"),
                r.get("verdict") or "-",
                ("%s %db" % (ua.get("status"), ua.get("len") or 0)) if ua else "-",
                ("%s %db" % (au.get("status"), au.get("len") or 0)) if au else "-",
                "yes" if r.get("declared_auth") else "no"))
        a("")
        if ap_findings:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for u, f in ap_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(u).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    cache_rows = [r for r in (data.get("cache") or []) if isinstance(r, dict)]
    cache_findings = [(r.get("url") or "?", f) for r in cache_rows
                      for f in (r.get("findings") or []) if isinstance(f, dict)]
    if cache_rows:
        a("## Cache Poisoning / Deception Probe")
        a("")
        a("| URL | Status | Header probes | Deception probes | Findings |")
        a("|---|---|---|---|---|")
        for r in cache_rows[:100]:
            a("| %s | %s | %d | %d | %d |" % (
                str(r.get("url") or "-").replace("|", "\\|"),
                r.get("status", "-"), len(r.get("probes") or []),
                len(r.get("deception") or []), len(r.get("findings") or [])))
        a("")
        if cache_findings:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for u, f in cache_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(u).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    authz_rows = [r for r in (data.get("authz") or []) if isinstance(r, dict)]
    authz_findings = [(r.get("url") or "?", f) for r in authz_rows
                      for f in (r.get("findings") or []) if isinstance(f, dict)]
    if authz_rows:
        a("## Authorization Differential (Two-Session)")
        a("")
        a("| URL | Object ID | A | B | Similarity | Verdict |")
        a("|---|---|---|---|---|---|")
        for r in authz_rows[:150]:
            ra = r.get("a") or {}
            rb = r.get("b") or {}
            a("| %s | %s | %s | %s | %.2f | %s |" % (
                str(r.get("url") or "-").replace("|", "\\|"),
                "yes" if r.get("object_id") else "no",
                ra.get("status", "-"), rb.get("status", "-"),
                float(r.get("similarity") or 0), r.get("verdict") or "-"))
        a("")
        if authz_findings:
            a("| Severity | Type | URL | Evidence |")
            a("|---|---|---|---|")
            for u, f in authz_findings:
                a("| %s | %s | %s | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(u).replace("|", "\\|"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    origin_rows = [r for r in (data.get("origin") or []) if isinstance(r, dict)]
    origin_findings = [(r.get("domain") or "?", f) for r in origin_rows
                       for f in (r.get("findings") or []) if isinstance(f, dict)]
    if origin_rows:
        a("## CDN / Origin Discovery")
        a("")
        a("| Domain | CDN | CNAME | Candidates | Direct | Findings |")
        a("|---|---|---|---|---|---|")
        for r in origin_rows:
            base = r.get("baseline") or {}
            dns = r.get("dns") or {}
            a("| `%s` | %s | %s | %d | %d | %d |" % (
                str(r.get("domain") or "?").replace("|", "\\|").replace("`", "'"),
                str(base.get("cdn") or dns.get("cdn_hint") or "-").replace("|", "\\|"),
                str(", ".join(dns.get("cnames") or []) or "-").replace("|", "\\|")[:80],
                len(r.get("candidates") or []),
                len([c for c in (r.get("candidates") or []) if c.get("direct")]),
                len(r.get("findings") or [])))
        a("")
        if origin_findings:
            a("| Severity | Type | IP | Evidence |")
            a("|---|---|---|---|")
            for dom, f in origin_findings:
                a("| %s | %s | `%s` | %s |" % (
                    f.get("severity", "-"), f.get("type", "-"),
                    str(f.get("ip") or f.get("ref") or "-"),
                    (f.get("evidence") or "-").replace("|", "\\|")[:160]))
            a("")

    bk_rows = [r for r in (data.get("backups") or []) if isinstance(r, dict)]
    bk_hits = [h for r in bk_rows for h in (r.get("hits") or []) if isinstance(h, dict)]
    if bk_rows:
        a("## Backup Mutation Scan")
        a("")
        a("| Base | Checked | Hits | Blocked |")
        a("|---|---|---|---|")
        for r in bk_rows[:100]:
            a("| %s | %s | %d | %s |" % (
                str(r.get("base") or "-").replace("|", "\\|"),
                r.get("checked", "-"), len(r.get("hits") or []),
                "yes" if r.get("blocked") else "no"))
        a("")
        if bk_hits:
            a("| Severity | Kind | Status | Size | URL | Snippet |")
            a("|---|---|---|---|---|---|")
            for h in bk_hits[:150]:
                a("| %s | %s | %s | %s | %s | %s |" % (
                    h.get("severity", "-"), h.get("kind", "-"),
                    h.get("status", "-"), h.get("len", "-"),
                    str(h.get("url") or "-").replace("|", "\\|"),
                    (h.get("snippet") or "-").replace("|", "\\|")[:120]))
            a("")

    if crawl_obj:
        cstats = crawl_obj.get("stats") or {}
        a("## Same-Origin Crawl")
        a("")
        a("- Pages fetched: %d | URLs discovered: %d | robots: %s | sitemaps: %s | challenge pages: %s"
          % (len(crawl_obj.get("pages") or []), len(crawl_obj.get("urls") or []),
             cstats.get("robots", 0), cstats.get("sitemaps", 0), cstats.get("challenge", 0)))
        a("")
        cpages = [p for p in (crawl_obj.get("pages") or []) if isinstance(p, dict)]
        if cpages:
            a("| Status | Depth | Links | URL | Title |")
            a("|---|---|---|---|---|")
            for p in cpages[:150]:
                a("| %s | %s | %s | %s | %s |" % (
                    p.get("status", "-"), p.get("depth", "-"), p.get("links", "-"),
                    str(p.get("url") or "-").replace("|", "\\|"),
                    str(p.get("title") or "-").replace("|", "\\|")[:60]))
            a("")

    a("## Next Steps")
    a("")
    a("1. Confirm fuzz hits manually (Burp Repeater) before reporting — rule out reflection-only noise.")
    a("2. Fetch backup & config files — check for source disclosure and creds.")
    a("3. Validate every JS secret; check scope before use.")
    a("4. Run `bh.py dirs` on each live host with a bigger wordlist.")
    a("5. Fingerprint outdated versions -> map to CVE (nuclei, searchsploit).")
    a("6. For takeover candidates, verify the provider dashboard before claiming impact.")
    a("7. For GraphQL endpoints, test sensitive mutations/queries manually with an authorized account.")
    a("8. For exposed API specs, verify sensitive operations manually — the spec is documentation, not live proof.")
    a("9. For JWT findings, confirm server-side signature enforcement using an authorized test account only; rotate any cracked signing secret.")
    a("10. For exposed source maps, verify the map is publicly reachable and confirm it is not intended as public source; check leaked sources/secrets before reporting.")
    a("11. For header/cookie findings, confirm impact with your own authorized session (CSP/XSS chain, clickjacking framing, cookie capture) — never use other users' cookies.")
    a("12. For redirect findings, confirm open redirects manually with a neutral domain you control, capture the 302 Location and document the impact chain; verify downgrade/loop hops with curl -sI.")
    a("13. For exposed sensitive files (.env/.git/backups/actuator), re-check reachability without credentials, confirm the content is production data, and recommend removal + credential rotation — redact any secret values in the report.")
    a("14. For DNS/OIDC findings, confirm each item with a second read-only lookup before reporting: align SPF/DKIM/DMARC and add CAA/MTA-STS, verify a dangling NS/MX is genuinely unclaimed (two resolvers), and re-fetch the OIDC discovery document to verify issuer match, PKCE and endpoint schemes.")
    a("15. Re-run later into a new directory and use `bh.py diff --old <prev> --new <cur>`.")
    a("16. For `api-probe` hits, replay the unauth GET manually and confirm the JSON/data is real production data (not a public/health endpoint); compare with an authorized session.")
    a("17. For `cache-poisoning` / `cache-deception` hits, re-test with a fresh cache-buster and a second browser/session; confirm no CDN purge happened between poison and verify requests.")
    a("18. For `authz` BOLA candidates, verify with two test accounts you own that account B is not the owner of the object, and capture both status/body snippets.")
    a("19. For `origin-direct-access` hits, confirm the IP belongs to the target (certificate/WHOIS/cloud console) and still serves the site directly; do not bypass WAF protections in production without approval.")
    a("20. For `backup-file` hits, re-download the file without credentials, confirm it is production data, redact secrets, and recommend deletion + credential rotation.")
    a("21. Run `bh.py crawl -d <domain>` to refresh urls.json before deeper modules, then `api`, `api-probe`, `cache`, `backups` and `origin`.")
    a("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path


def save_json(outdir, name, obj):
    os.makedirs(outdir, exist_ok=True)
    p = os.path.join(outdir, name)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    return p


# -------------------------------------------------------- config / profiles

CONFIG_KEYS = {
    "threads": int, "timeout": int, "delay": float, "color": str,
    "proxy": str, "headers": list, "cookie": str, "user_agent": str,
    "json": bool, "quiet": bool, "max_urls": int, "max_params": int,
}

CONFIG_TEMPLATE = {
    "defaults": {
        "threads": 10,
        "delay": 0.2,
        "color": "auto",
    },
    "profiles": {
        "example": {
            "headers": ["Authorization: Bearer REPLACE_ME"],
            "threads": 5,
            "delay": 0.5,
        },
    },
}

SECRET_HEADER_RE = re.compile(
    r"(?:authorization|cookie|token|secret|api[-_]?key|session|password|auth)", re.I)


def default_config_path():
    env = os.environ.get("BH_CONFIG")
    if env:
        return env
    return os.path.join(os.path.expanduser("~"), ".bh", "config.json")


def load_config(path=None):
    """Load config JSON. Returns (dict, resolved_path, error_or_None)."""
    path = path or default_config_path()
    if not os.path.exists(path):
        return {}, path, None
    try:
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
    except Exception as e:
        return {}, path, "config parse error: %s" % e
    if not isinstance(obj, dict):
        return {}, path, "config root must be a JSON object"
    return obj, path, None


def resolve_config(cfg, profile=None):
    """Merge defaults + selected profile into known keys. Returns (merged, warnings)."""
    merged, warnings = {}, []

    def add_layer(layer):
        if not isinstance(layer, dict):
            return
        for k, v in layer.items():
            if k not in CONFIG_KEYS:
                warnings.append("unknown config key: %s" % k)
                continue
            typ = CONFIG_KEYS[k]
            if typ is bool:
                if isinstance(v, bool):
                    merged[k] = v
                else:
                    warnings.append("config key %s must be boolean" % k)
            elif typ is int:
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    warnings.append("config key %s must be a number" % k)
                else:
                    merged[k] = int(v)
            elif typ is float:
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    warnings.append("config key %s must be a number" % k)
                else:
                    merged[k] = float(v)
            elif typ is list:
                if isinstance(v, list):
                    merged[k] = [str(x) for x in v]
                elif isinstance(v, str):
                    merged[k] = [v]
                else:
                    warnings.append("config key %s must be a list of strings" % k)
            else:
                if isinstance(v, str):
                    merged[k] = v
                else:
                    warnings.append("config key %s must be a string" % k)

    add_layer(cfg.get("defaults"))
    if profile:
        profs = cfg.get("profiles")
        if isinstance(profs, dict) and isinstance(profs.get(profile), dict):
            add_layer(profs[profile])
        elif not isinstance(profs, dict) or profile not in profs:
            warnings.append("profile not found: %s" % profile)
    return merged, warnings


def redact_header_line(raw):
    """Return 'Name: <redacted>' for sensitive headers, else the header name."""
    parsed = parse_header_arg(raw)
    if not parsed:
        return "<invalid>"
    name, _value = parsed
    if SECRET_HEADER_RE.search(name):
        return name + ": <redacted>"
    return "%s: <value>" % name


def redact_proxy(proxy):
    if not proxy:
        return ""
    try:
        p = urllib.parse.urlsplit(proxy)
        if p.username or p.password:
            host = p.hostname or ""
            if p.port:
                host += ":%s" % p.port
            return "%s://<redacted>@%s" % (p.scheme, host)
    except Exception:
        pass
    return proxy


def apply_config_to_args(args, cfg, profile=None):
    """Fill unset CLI args from config defaults/profile; CLI always wins."""
    merged, warnings = resolve_config(cfg, profile)
    for key in ("threads", "timeout", "delay", "color", "proxy",
                "json", "quiet", "max_urls", "max_params"):
        if hasattr(args, key) and getattr(args, key) is None and key in merged:
            setattr(args, key, merged[key])
    cfg_headers = list(merged.get("headers") or [])
    cli_headers = list(getattr(args, "header", None) or [])
    args.header = cfg_headers + cli_headers
    if getattr(args, "cookie", None) is None and merged.get("cookie"):
        args.cookie = merged["cookie"]
    if getattr(args, "user_agent", None) is None and merged.get("user_agent"):
        args.user_agent = merged["user_agent"]
    return merged, warnings


def cmd_config(args):
    path = getattr(args, "config", None) or default_config_path()
    if getattr(args, "path_only", False):
        log(path)
        return {"path": path}
    if getattr(args, "init", False):
        if os.path.exists(path) and not getattr(args, "force", False):
            log("  [!] config exists: %s (use --force to overwrite)" % path)
            return {"path": path, "written": False}
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(CONFIG_TEMPLATE, f, indent=2)
            f.write("\n")
        log("  [+] config written: %s" % path)
        log("  [*] edit it, then use --profile <name> on any command")
        return {"path": path, "written": True}

    cfg, path, err = load_config(path)
    if err:
        log("  [!] %s (%s)" % (err, path))
        return {"path": path, "error": err}
    profile = getattr(args, "profile", None)
    merged, warnings = resolve_config(cfg, profile)
    log("  [*] config: %s" % path)
    log("  [*] profile: %s" % (profile or "(none)"))
    profs = cfg.get("profiles")
    if isinstance(profs, dict) and profs:
        log("  [*] available profiles: %s" % ", ".join(sorted(profs)))
    https = merged.get("headers") or []
    log("  [*] resolved settings%s:" % (" (secrets redacted)" if (https or merged.get("cookie") or merged.get("proxy")) else ""))
    for k in sorted(merged):
        if k == "headers":
            if not https:
                continue
            log("      headers: %d" % len(https))
            for h in https:
                log("        - %s" % redact_header_line(h))
        elif k == "cookie":
            log("      cookie: <redacted>")
        elif k == "proxy":
            log("      proxy: %s" % redact_proxy(merged["proxy"]))
        else:
            log("      %s: %s" % (k, merged[k]))
    for w in warnings:
        log("  [!] %s" % w)
    out = {}
    for k, v in merged.items():
        if k == "headers":
            out[k] = [redact_header_line(h) for h in v]
        elif k in ("cookie",):
            out[k] = "<redacted>" if v else ""
        elif k == "proxy":
            out[k] = redact_proxy(v)
        else:
            out[k] = v
    return {"path": path, "profile": profile, "settings": out, "warnings": warnings}


# ------------------------------------------------------------ param fuzzing

XSS_MARK = "bhxss"
TRAVERSAL_SIG = "root:x:0:0:"
REDIRECT_PARAM_RE = re.compile(
    r"^(?:redirect|redirect_?url|redir|url|next|return|return_?url|continue|"
    r"dest|destination|callback|cb|target|rurl|out|view|goto|go|back|to|link|forward)$",
    re.I)
FILE_PARAM_RE = re.compile(
    r"(?:file|filename|path|folder|dir|document|doc|download|upload|load|page|"
    r"template|include|require|src|source|img|image|asset)$", re.I)
SQL_ERROR_RE = re.compile(
    r"(?:SQL syntax[^<]{0,80}MySQL|Warning:\s*mysql_|valid MySQL result|"
    r"PostgreSQL[^<]{0,40}ERROR|pg_query\(\)|PG::SyntaxError|syntax error at or near|"
    r"ORA-\d{4,5}|SQLite/JDBCDriver|SQLite\.Exception|sqlite3\.OperationalError|"
    r"unclosed quotation mark after the character string|"
    r"Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|"
    r"SequelizeDatabaseError|SQLSTATE\[\d{5}\])", re.I)


def query_params(url):
    return urllib.parse.parse_qsl(urllib.parse.urlparse(url).query, keep_blank_values=True)


def with_param(url, name, value):
    """Return url with query param `name` set to `value`, other params kept."""
    p = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    out, replaced = [], False
    for k, v in pairs:
        if k == name and not replaced:
            out.append((k, value))
            replaced = True
        else:
            out.append((k, v))
    if not replaced:
        out.append((name, value))
    return urllib.parse.urlunsplit(
        (p.scheme, p.netloc, p.path, urllib.parse.urlencode(out), ""))


def snippet(text, needle, width=90):
    """Compact context around needle for evidence output."""
    text = re.sub(r"\s+", " ", text or "")
    i = text.find(needle)
    if i < 0:
        return text[:width]
    start = max(0, i - width // 2)
    return text[start:start + width].strip()


def _body_probe_findings(url, param, location, base_has_sql, send, delay, leaf=None):
    """Run marker/SQL/redirect/traversal probes for one param via `send(value)`.

    `send(value)` must return the (status, headers, body) tuple for that value.
    `param` is the reported name (may be dotted for JSON); `leaf` is the key used
    for redirect/file heuristics.
    """
    findings = []
    leaf = leaf if leaf is not None else param.split(".")[-1]
    token = "%s%06x" % (XSS_MARK, random.getrandbits(24))

    def call(value):
        if delay:
            time.sleep(delay)
        return send(value)

    # 1) reflection probe -> raw XSS if angle brackets survive
    st, _h, body = call(token)
    body = body or ""
    if token in body:
        raw_payload = '"><%s>' % token
        st2, _h2, body2 = call(raw_payload)
        body2 = body2 or ""
        if ("<%s>" % token) in body2:
            findings.append({
                "url": url, "param": param, "location": location,
                "type": "xss-reflected-raw", "severity": "high",
                "payload": raw_payload, "status": st2,
                "evidence": snippet(body2, "<%s>" % token),
            })
        else:
            findings.append({
                "url": url, "param": param, "location": location,
                "type": "reflection-encoded", "severity": "info",
                "payload": token, "status": st, "evidence": snippet(body, token),
            })

    # 2) SQL error probe (skip when the baseline already errors)
    st3, _h3, body3 = call("'")
    body3 = body3 or ""
    m = SQL_ERROR_RE.search(body3)
    if m and not base_has_sql:
        findings.append({
            "url": url, "param": param, "location": location, "type": "sql-error",
            "severity": "medium", "payload": "'", "status": st3,
            "evidence": snippet(body3, m.group(0)),
        })

    # 3) open redirect on redirect-ish params
    if REDIRECT_PARAM_RE.match(leaf):
        target = "https://example.com/bh-%s" % token
        st4, hdrs4, body4 = call(target)
        loc = hdrs4.get("location") or ""
        marker = "example.com/bh-%s" % token
        ev = ""
        if marker in loc:
            ev = "Location: " + loc
        elif marker in (body4 or ""):
            ev = "payload reflected in body"
        if ev:
            findings.append({
                "url": url, "param": param, "location": location,
                "type": "open-redirect", "severity": "medium",
                "payload": target, "status": st4, "evidence": ev[:200],
            })

    # 4) path traversal on file-ish params
    if FILE_PARAM_RE.search(leaf):
        payload = "../../../../../../etc/passwd"
        st5, _h5, body5 = call(payload)
        if TRAVERSAL_SIG in (body5 or ""):
            findings.append({
                "url": url, "param": param, "location": location,
                "type": "path-traversal", "severity": "high", "payload": payload,
                "status": st5,
                "evidence": "signature %s found in response" % TRAVERSAL_SIG,
            })
    return findings


def fuzz_url(url, timeout=12, delay=0.0, max_params=8, crlf=True, idor=True):
    """Active-but-read-only GET fuzzing of one URL's query parameters.

    crlf=True adds a CRLF/header-injection probe per param; idor=True adds a
    mutation probe for ID-shaped params (numeric/UUID/hex values only).
    """
    findings = []
    params = query_params(url)[:max_params]
    if not params:
        return findings

    _base_st, _base_hdrs, base_body = http(url, timeout=timeout,
                                           follow_redirects=False, maxbody=400 * 1024)
    base_has_sql = bool(SQL_ERROR_RE.search(base_body or ""))

    for name, old in params:
        def send(value, name=name):
            return http(with_param(url, name, value), timeout=timeout,
                        follow_redirects=False, maxbody=400 * 1024)
        findings.extend(_body_probe_findings(url, name, "query", base_has_sql,
                                             send, delay, leaf=name))
        if crlf:
            f = probe_crlf(url, name, timeout=timeout, delay=delay)
            if f:
                findings.append(f)
        if idor:
            f = probe_idor(url, name, old, _base_st, base_body,
                           timeout=timeout, delay=delay)
            if f:
                findings.append(f)
    return findings


# param names that are ID-like (mutation candidates) / that must never be mutated
IDOR_NAME_RE = re.compile(
    r"(?:^|_)(?:id|uid|user|userid|account|order|invoice|profile|item|post|product|"
    r"doc|file|ticket|customer|org|tenant|group|msg|message|pid|tid|sid|oid|subject|"
    r"entry|node|record|row|reservation|transaction)(?:$|_)", re.I)
IDOR_EXCLUDE_RE = re.compile(
    r"^(?:page|p|limit|offset|start|size|sort|dir|lang|language|format|callback|cb|"
    r"v|ver|version|cache|nocache|t|ts|timestamp|random|per|per_page|rows|view|"
    r"mode|step|tab|q|query|s|search)$", re.I)
IDOR_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
IDOR_ERR_MARKERS = ("not found", "unauthorized", "forbidden", "access denied",
                    "does not exist", "no permission", "invalid id")


def _idor_mutation(name, value):
    """Return a same-shape mutated value for an ID-like param, else None.

    Only numeric, 32-hex (MD5-ish) and UUID values are mutated, and only for
    ID-like param names — pagination/sort/lang params are excluded.
    """
    n = str(name or "").strip().lower()
    v = str(value or "").strip()
    if not v or IDOR_EXCLUDE_RE.match(n):
        return None
    if not (IDOR_NAME_RE.search(n) or n.endswith("_id") or n == "id"):
        return None
    if re.fullmatch(r"\d{1,12}", v):
        num = int(v)
        return str(num + 1 if num < 999999999 else num - 1)
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "%032x" % random.getrandbits(128)
    if IDOR_UUID_RE.match(v):
        return "%08x-%04x-%04x-%04x-%012x" % (
            random.getrandbits(32), random.getrandbits(16),
            random.getrandbits(16), random.getrandbits(16),
            random.getrandbits(48))
    return None


def probe_idor(url, param, old_value, base_status, base_body,
               timeout=12, delay=0.0):
    """Mutate an ID-shaped param and flag a 200 whose body changes (heuristic).

    A real IDOR still needs a second authorized account to prove cross-object
    access — this is the suspect-grade signal that points at where to look.
    """
    new_value = _idor_mutation(param, old_value)
    if not new_value or base_status != 200:
        return None
    if delay:
        time.sleep(delay)
    st, _h, body = http(with_param(url, param, new_value), timeout=timeout,
                        follow_redirects=False, maxbody=400 * 1024)
    if st != 200:
        return None
    body = body or ""
    base_body = base_body or ""
    if body == base_body:
        return None
    bl, nb = len(base_body), len(body)
    if bl > 0:
        ratio = nb / float(bl)
        if ratio < 0.4 or ratio > 2.5:
            return None
        if abs(nb - bl) < 8 and body[:300] == base_body[:300]:
            return None
    low = body[:500].lower()
    for marker in IDOR_ERR_MARKERS:
        if marker in low:
            return None
    return {
        "url": url, "param": param, "location": "query", "type": "idor-suspect",
        "severity": "medium", "payload": "%s -> %s" % (old_value, new_value),
        "evidence": ("mutating %s (%s -> %s) returned 200 with a different body "
                     "(%d -> %d bytes); verify ownership with a second authorized "
                     "account" % (param, old_value, new_value, bl, nb)),
    }


def probe_crlf(url, param, timeout=12, delay=0.0):
    """Send a CRLF-bearing value and look for an injected response header.

    Raw CR/LF in the value becomes %0D%0A on the wire (urlencode); if the server
    decodes it and writes it into a response header, our marker header shows up
    as its own entry in the parsed response headers.
    """
    mark = "bh%06x" % random.getrandbits(24)
    value = "x\r\nX-Bh-Crlf: " + mark
    if delay:
        time.sleep(delay)
    st, hdrs, _body = http(with_param(url, param, value), timeout=timeout,
                           follow_redirects=False, maxbody=200 * 1024)
    if st <= 0:
        return None
    for k, _v in (hdrs or {}).items():
        if str(k).lower() == "x-bh-crlf":
            return {
                "url": url, "param": param, "location": "query",
                "type": "crlf-injection", "severity": "high",
                "payload": value.replace("\r", "\\r").replace("\n", "\\n"),
                "evidence": ("injected response header X-Bh-Crlf: %s reflected for "
                             "param %s (status %d)" % (mark, param, st)),
            }
    return None


def probe_http_methods(url, timeout=12, delay=0.0):
    """OPTIONS Allow parsing + TRACE echo check (read-only, no state change)."""
    findings = []
    if delay:
        time.sleep(delay)
    st, hdrs, _b = http(url, method="OPTIONS", timeout=timeout,
                        follow_redirects=False, maxbody=64 * 1024)
    allow = ""
    if st > 0:
        allow = str(hdrs.get("allow") or hdrs.get("public") or "")
    verbs = [v.strip().upper() for v in allow.split(",") if v.strip()]

    if delay:
        time.sleep(delay)
    mark = "bhtrace%06x" % random.getrandbits(24)
    st2, _h2, body2 = http(url, method="TRACE", headers={"X-Bh-Trace": mark},
                           timeout=timeout, follow_redirects=False,
                           maxbody=200 * 1024)
    body2 = body2 or ""
    if st2 > 0 and mark in body2:
        findings.append({
            "url": url, "param": "TRACE", "location": "method",
            "type": "trace-xst", "severity": "medium",
            "payload": "TRACE with X-Bh-Trace: " + mark,
            "evidence": ("TRACE echoes the X-Bh-Trace request header (cross-site "
                         "tracing); status %d, Allow: %s" % (st2, allow or "-")),
        })
    unsafe = [v for v in verbs if v in ("PUT", "DELETE", "PATCH", "PROPFIND",
                                        "PROPPATCH", "MKCOL", "MOVE", "COPY")]
    if unsafe:
        findings.append({
            "url": url, "param": "OPTIONS", "location": "method",
            "type": "method-unsafe-allowed", "severity": "low",
            "payload": "OPTIONS",
            "evidence": ("OPTIONS Allow advertises %s (verify auth enforcement; "
                         "read-only probe)" % ", ".join(unsafe)),
        })
    return findings


def _json_leaves(obj, prefix=()):
    """Yield (path_tuple, value) for every scalar leaf in a JSON structure."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _json_leaves(v, prefix + (str(k),))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _json_leaves(v, prefix + (str(i),))
    else:
        yield prefix, obj


def _json_set(obj, path, value):
    cur = obj
    for key in path[:-1]:
        cur = cur[int(key)] if isinstance(cur, list) else cur[key]
    last = path[-1]
    if isinstance(cur, list):
        cur[int(last)] = value
    else:
        cur[last] = value


def fuzz_json_body(url, template, timeout=12, delay=0.0, max_params=8):
    """Opt-in POST JSON body fuzzing. `template` is a dict/list or JSON string.

    The endpoint is called once per probe per leaf field. Returns finding dicts
    with location='json' and dotted param paths.
    """
    findings = []
    if isinstance(template, str):
        try:
            template = json.loads(template)
        except Exception as e:
            return [{"url": url, "param": "-", "location": "json",
                     "type": "json-error", "severity": "info", "status": 0,
                     "evidence": "template is not valid JSON: %s" % e}]
    if not isinstance(template, (dict, list)):
        template = {"value": template}
    leaves = list(_json_leaves(template))[:max_params]
    if not leaves:
        return findings

    hdr = {"Content-Type": "application/json", "Accept": "application/json, */*"}
    _st, _h, base_body = http(url, method="POST",
                              data=json.dumps(template).encode("utf-8"),
                              headers=hdr, timeout=timeout,
                              follow_redirects=False, maxbody=400 * 1024)
    base_has_sql = bool(SQL_ERROR_RE.search(base_body or ""))

    for path, _old in leaves:
        pname = ".".join(path)
        leaf = next((p for p in reversed(path) if not p.isdigit()), pname)

        def send(value, path=path):
            obj = json.loads(json.dumps(template))
            _json_set(obj, path, value)
            return http(url, method="POST",
                        data=json.dumps(obj).encode("utf-8"), headers=hdr,
                        timeout=timeout, follow_redirects=False,
                        maxbody=400 * 1024)
        findings.extend(_body_probe_findings(url, pname, "json", base_has_sql,
                                             send, delay, leaf=leaf))
    return findings


def fuzz_form_body(url, data, timeout=12, delay=0.0, max_params=8):
    """Opt-in POST form-urlencoded body fuzzing. `data` is 'a=1&b=2' or a dict."""
    findings = []
    if isinstance(data, dict):
        pairs = [(str(k), str(v)) for k, v in data.items()]
    else:
        pairs = urllib.parse.parse_qsl(data or "", keep_blank_values=True)
    pairs = pairs[:max_params]
    if not pairs:
        return findings

    hdr = {"Content-Type": "application/x-www-form-urlencoded"}
    _st, _h, base_body = http(url, method="POST",
                              data=urllib.parse.urlencode(pairs).encode("utf-8"),
                              headers=hdr, timeout=timeout,
                              follow_redirects=False, maxbody=400 * 1024)
    base_has_sql = bool(SQL_ERROR_RE.search(base_body or ""))

    for name, _old in pairs:
        def send(value, name=name):
            out, replaced = [], False
            for k, v in pairs:
                if k == name and not replaced:
                    out.append((k, value))
                    replaced = True
                else:
                    out.append((k, v))
            return http(url, method="POST",
                        data=urllib.parse.urlencode(out).encode("utf-8"),
                        headers=hdr, timeout=timeout,
                        follow_redirects=False, maxbody=400 * 1024)
        findings.extend(_body_probe_findings(url, name, "form", base_has_sql,
                                             send, delay, leaf=name))
    return findings


# ---------------------------------------------------------- hidden params

COMMON_PARAMS = """
id uid user_id userid user username account account_id profile email name role
admin is_admin debug test mode action cmd exec command shell code eval query
search q s keyword filter sort order orderby order_by page limit offset start
count per_page size cursor next prev prev_page redirect redirect_url redirect_uri
redir url uri dest destination target callback cb return return_url return_to
continue goto go to link forward out view file filename filepath file_path path
folder dir document doc download upload load include require src source img image
asset template theme layout lang locale format type output api_key apikey api-key
key token access_token auth auth_token session sessionid session_id password pass
passwd pwd secret client_id client_secret signature sig nonce hash otp code pin
number phone mobile address city country zip postal ref referer referrer origin
host domain site server proxy wsdl xml json data payload input value val msg
message text content comment title description status state step tab section cat
category product item order_id orderid invoice transaction txn amount price
currency coupon promo discount cart checkout payment pay method gateway webhook
notify notification
""".split()


def load_param_words(path=None, max_words=0):
    """Return builtin or custom parameter wordlist (deduped, optionally capped)."""
    if path:
        with open(path, encoding="utf-8", errors="replace") as f:
            words = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    else:
        words = COMMON_PARAMS
    out, seen = [], set()
    for w in words:
        w = w.strip()
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    if max_words and max_words > 0:
        out = out[:max_words]
    return out


def _probe_fetch_info(url, timeout=12, delay=0.0):
    if delay:
        time.sleep(delay)
    st, _hdrs, body = http(url, timeout=timeout, follow_redirects=False,
                           maxbody=400 * 1024)
    body = body or ""
    return {"status": st, "len": len(body),
            "hash": hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:12],
            "body": body}


def evaluate_param_probe(ctrl1, ctrl2, resp, marker, echo=False, echo_delta=0):
    """Compare one candidate-param response against two random-param controls.

    Each dict needs status/len/hash (+ body for marker reflection). Returns
    (accepted: bool, signals: list[str], reflected: bool).

    echo=True means the controls already show that arbitrary query input is
    echoed into the response body (so every candidate's body differs from the
    controls). In that mode the hash-only signal is suppressed and the length
    delta is adjusted by echo_delta (candidate name length minus control name
    length), leaving only signals that cannot be explained by query echo.
    """
    signals = []
    statuses = {ctrl1["status"], ctrl2["status"]}
    if resp["status"] not in statuses:
        signals.append("status %s->%s" % (ctrl1["status"], resp["status"]))
    c_med = (ctrl1["len"] + ctrl2["len"]) // 2
    c_spread = abs(ctrl1["len"] - ctrl2["len"])
    threshold = max(40, c_spread * 2 + 10, int(c_med * 0.08))
    delta = resp["len"] - c_med
    if echo:
        delta -= echo_delta
    len_changed = abs(delta) > threshold
    if len_changed:
        signals.append("len %+d" % delta)
    ctrl_stable = (ctrl1["status"] == ctrl2["status"]
                   and ctrl1["len"] == ctrl2["len"]
                   and ctrl1["hash"] == ctrl2["hash"])
    if not echo and ctrl_stable and resp["hash"] != ctrl1["hash"] and not len_changed:
        signals.append("body differs from control")
    ctrl_reflects = marker in (ctrl1.get("body") or "") or marker in (ctrl2.get("body") or "")
    reflected = (marker in (resp.get("body") or "")) and not ctrl_reflects
    if reflected:
        signals.append("marker reflected")
    return bool(signals), signals, reflected


def discover_params(url, words, timeout=12, delay=0.0, threads=10, probe=False,
                    max_fuzz=5):
    """Discover hidden query params via baseline x2 + random-control x2 + candidates.

    GET only. Accepted params get a raw-XSS reflection check; with probe=True,
    up to max_fuzz accepted params also get the full marker/SQL/redirect/traversal
    probe set. Never raises.
    """
    marker = "%s%06x" % (XSS_MARK, random.getrandbits(24))
    ctl_name = "bhctl%06x" % random.getrandbits(24)
    ctl_url = with_param(url, ctl_name, marker)
    existing = {k for k, _v in query_params(url)}
    cands = [w for w in words if w not in existing]

    base1 = _probe_fetch_info(url, timeout, delay)
    base2 = _probe_fetch_info(url, timeout, delay)
    ctl1 = _probe_fetch_info(ctl_url, timeout, delay)
    ctl2 = _probe_fetch_info(ctl_url, timeout, delay)
    ctl_blob = (ctl1.get("body") or "") + (ctl2.get("body") or "")
    echo_target = bool(ctl_name in ctl_blob or marker in ctl_blob)

    def one(name):
        return name, _probe_fetch_info(with_param(url, name, marker), timeout, delay)

    responses = []
    workers = max(1, min(int(threads or 1), 10))
    if cands:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(one, name) for name in cands]
            for fut in as_completed(futs):
                try:
                    responses.append(fut.result())
                except Exception:
                    continue
    order = {w: i for i, w in enumerate(cands)}
    responses.sort(key=lambda pair: order.get(pair[0], 0))

    accepted, findings, fkeys = [], [], set()

    def add_finding(param, ftype, severity, evidence, payload=None):
        key = (param, ftype)
        if key in fkeys:
            return
        fkeys.add(key)
        f = {"url": url, "param": param, "type": ftype, "severity": severity,
             "evidence": evidence}
        if payload is not None:
            f["payload"] = payload
        findings.append(f)

    for name, r in responses:
        ok, signals, reflected = evaluate_param_probe(
            ctl1, ctl2, r, marker, echo=echo_target,
            echo_delta=(len(name) - len(ctl_name)) if echo_target else 0)
        if not ok:
            continue
        ev = ", ".join(signals)
        accepted.append({"param": name, "status": r["status"], "len": r["len"],
                         "signals": signals, "evidence": ev})
        add_finding(name, "param-found", "info", "hidden param accepted (%s)" % ev)
        if reflected:
            raw_payload = '\"><%s>' % marker
            raw_r = _probe_fetch_info(with_param(url, name, raw_payload), timeout, delay)
            if ("<%s>" % marker) in raw_r["body"]:
                add_finding(name, "xss-reflected-raw", "high",
                            "raw <%s> reflected unescaped" % marker, raw_payload)
            else:
                add_finding(name, "reflection-encoded", "low",
                            "marker reflected (encoded) in response", marker)

    if probe and accepted:
        base_has_sql = bool(SQL_ERROR_RE.search(base1["body"] or ""))
        for item in accepted[:max(0, max_fuzz)]:
            name = item["param"]

            def send(value, name=name):
                if delay:
                    time.sleep(delay)
                return http(with_param(url, name, value), timeout=timeout,
                            follow_redirects=False, maxbody=400 * 1024)
            res = _body_probe_findings(url, name, "discovered", base_has_sql,
                                       send, delay, leaf=name)
            for f in res:
                add_finding(name, f["type"], f.get("severity", "info"),
                            f.get("evidence", ""), f.get("payload"))

    return {
        "url": url, "tried": len(cands), "echo_target": echo_target,
        "baseline": {"status": base1["status"], "len": base1["len"],
                     "stable": base1["hash"] == base2["hash"]},
        "control": {"status": ctl1["status"], "len": ctl1["len"],
                    "stable": ctl1["hash"] == ctl2["hash"]},
        "accepted": accepted, "findings": findings,
    }


STATIC_ASSET_RE = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|pdf|mp4|webm|"
    r"zip|gz|tar|txt|xml)(?:$|\?)", re.I)


def params_targets(domain, outdir, timeout=12, max_urls=3):
    """Pick candidate URLs for hidden-param discovery from cache, else live HTML."""
    targets = []

    def add(u):
        u = (u or "").strip()
        if u and u not in targets and u.lower().startswith(("http://", "https://")) \
                and not STATIC_ASSET_RE.search(u):
            targets.append(u)
            return len(targets) < max_urls * 3
        return True

    obj = _load_urls_obj(outdir)
    for key in ("param_urls", "kw_urls", "urls"):
        for u in obj.get(key) or []:
            if not add(u):
                break
    if not targets:
        try:
            live, _ = live_discover(domain, timeout=timeout)
            for u in sorted(live):
                if not add(u):
                    break
        except Exception:
            pass
    return targets[:max_urls]


def check_host_header(url, timeout=12):
    """Probe Host / X-Forwarded-Host injection for reflection."""
    token = "bh%06x.example.com" % random.getrandbits(24)
    out = []
    for header in ("Host", "X-Forwarded-Host"):
        st, hdrs, body = http(url, headers={header: token}, timeout=timeout,
                              follow_redirects=False, maxbody=400 * 1024)
        if st == 0:
            continue
        loc = hdrs.get("location") or ""
        body = body or ""
        ev = ""
        if token in loc:
            ev = "Location: " + loc
        elif token in body:
            ev = "host reflected in response body"
        out.append({"header": header, "status": st, "injected": token,
                    "reflected": bool(ev), "evidence": ev[:200]})
    return out


# ------------------------------------------------------------------- cors

CORS_ORIGINS = ["https://bh-cors-a.example", "https://bh-cors-b.example", "null"]


def check_cors(url, timeout=12):
    """Send GET/OPTIONS with attacker origins and evaluate ACAO/ACAC."""
    probes = []
    for origin in CORS_ORIGINS:
        st, hdrs, _ = http(url, headers={"Origin": origin}, timeout=timeout,
                           follow_redirects=False, maxbody=64 * 1024)
        probes.append({
            "origin": origin, "status": st,
            "acao": (hdrs.get("access-control-allow-origin") or "").strip(),
            "acac": (hdrs.get("access-control-allow-credentials") or "").strip().lower(),
            "acam": (hdrs.get("access-control-allow-methods") or "").strip(),
        })
    st, hdrs, _ = http(url, method="OPTIONS", headers={
        "Origin": CORS_ORIGINS[0],
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "authorization,content-type",
    }, timeout=timeout, follow_redirects=False, maxbody=64 * 1024)
    preflight = {
        "status": st,
        "origin": CORS_ORIGINS[0],
        "acao": (hdrs.get("access-control-allow-origin") or "").strip(),
        "acac": (hdrs.get("access-control-allow-credentials") or "").strip().lower(),
        "acam": (hdrs.get("access-control-allow-methods") or "").strip(),
    }
    return {"url": url, "probes": probes, "preflight": preflight,
            "findings": evaluate_cors(probes, preflight)}


def evaluate_cors(probes, preflight):
    findings = []
    reflected = [p for p in probes
                 if p["origin"] != "null" and p["acao"] == p["origin"]]
    if len(reflected) >= 2:
        creds = any(p["acac"] == "true" for p in reflected)
        findings.append({
            "type": "origin-reflect",
            "severity": "high" if creds else "medium",
            "evidence": "ACAO reflects %d arbitrary origins%s"
                        % (len(reflected), " with credentials" if creds else ""),
            "origins": [p["origin"] for p in reflected],
        })
    elif len(reflected) == 1:
        p = reflected[0]
        findings.append({
            "type": "origin-reflect-single",
            "severity": "medium" if p["acac"] == "true" else "low",
            "evidence": "ACAO=%s ACAC=%s" % (p["acao"], p["acac"] or "-"),
        })

    null_p = next((p for p in probes if p["origin"] == "null" and p["acao"] == "null"), None)
    if null_p:
        findings.append({
            "type": "null-origin",
            "severity": "high" if null_p["acac"] == "true" else "medium",
            "evidence": "ACAO=null ACAC=%s" % (null_p["acac"] or "-"),
        })

    wild = next((p for p in probes if p["acao"] == "*"), None)
    if wild:
        findings.append({
            "type": "wildcard",
            "severity": "info",
            "evidence": "ACAO=* ACAC=%s" % (wild["acac"] or "-"),
        })

    if (preflight.get("acao") == preflight.get("origin")
            and preflight.get("acac") == "true"):
        findings.append({
            "type": "preflight-reflect-credentials", "severity": "high",
            "evidence": "OPTIONS ACAO=%s ACAC=true" % preflight.get("acao"),
        })
    return findings


# ------------------------------------------------------- subdomain takeover

DOH_ENDPOINTS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"]

# (provider, cname suffixes, body fingerprints for a dangling resource)
TAKEOVER_PROVIDERS = [
    ("GitHub Pages", ["github.io"], ["there isn't a github pages site here"]),
    ("Heroku", ["herokuapp.com", "herokudns.com"], ["no such app"]),
    ("AWS S3", ["s3.amazonaws.com", "s3-website"], ["nosuchbucket",
                                                   "the specified bucket does not exist"]),
    ("Azure", ["cloudapp.azure.com", "azurewebsites.net", "cloudapp.net",
               "trafficmanager.net", "blob.core.windows.net"],
     ["404 web site not found", "error 404 - web app not found"]),
    ("Shopify", ["myshopify.com"], ["sorry, this shop is currently unavailable"]),
    ("Netlify", ["netlify.app", "netlify.com"], ["not found - request id"]),
    ("Vercel", ["vercel.app", "now.sh"], ["the deployment could not be found",
                                          "deployment_not_found"]),
    ("Fastly", ["fastly.net", "fastlylb.net"], ["fastly error: unknown domain"]),
    ("Zendesk", ["zendesk.com"], ["help center closed",
                                  "this help center no longer exists"]),
    ("WordPress.com", ["wordpress.com"], ["do you want to register"]),
    ("Tumblr", ["domains.tumblr.com"], ["there's nothing here",
                                        "whatever you were looking for doesn't currently exist"]),
    ("Pantheon", ["pantheonsite.io"],
     ["the gods are wise, but do not know of the site which you seek"]),
    ("Bitbucket", ["bitbucket.io"], ["repository not found"]),
    ("Surge.sh", ["surge.sh"], ["project not found"]),
    ("ReadMe", ["readme.io"], ["project doesnt exist... yet"]),
    ("Ghost", ["ghost.io"], ["domain is not configured"]),
    ("Ngrok", ["ngrok.io", "ngrok-free.app", "ngrok.app"], ["tunnel not found",
                                                            "ngrok.io not found"]),
    ("Fly.io", ["fly.dev"], ["could not find app"]),
    ("Render", ["onrender.com"], ["not found - render"]),
    ("Webflow", ["webflow.io"], ["the page you are looking for doesn't exist"]),
    ("Unbounce", ["unbouncepages.com"],
     ["the requested url was not found on this server"]),
]


def doh_json(name, rtype="CNAME", timeout=10):
    for base in DOH_ENDPOINTS:
        url = "%s?name=%s&type=%s" % (base, urllib.parse.quote(name), rtype)
        st, _h, body = http(url, headers={"Accept": "application/dns-json"},
                            timeout=timeout, maxbody=256 * 1024, passive=True)
        if st == 200 and body:
            try:
                data = json.loads(body)
            except Exception:
                continue
            if isinstance(data, dict):
                return data
    return None


def dns_cname_chain(host, timeout=10, max_hops=6):
    """Follow CNAMEs via DNS-over-HTTPS; returns list of target hostnames."""
    chain, cur = [], norm_host(host)
    for _ in range(max_hops):
        data = doh_json(cur, "CNAME", timeout=timeout)
        if not isinstance(data, dict):
            break
        targets = [a.get("data", "").rstrip(".").lower()
                   for a in (data.get("Answer") or []) if a.get("type") == 5]
        if not targets:
            break
        nxt = targets[-1]
        if not nxt or nxt == cur or nxt in chain:
            break
        chain.append(nxt)
        cur = nxt
    return chain


def provider_for(cnames):
    """Return (provider, fingerprints) if any CNAME points at a known service."""
    for name, suffixes, fps in TAKEOVER_PROVIDERS:
        for c in cnames:
            for s in suffixes:
                if c == s or c.endswith("." + s) or c.startswith(s + "."):
                    return name, fps
    return None, []


def check_takeover(host, timeout=12):
    """CNAME + dangling-service fingerprint check for one host."""
    host = norm_host(host)
    res = {"host": host, "cname": [], "provider": None, "status": 0,
           "verdict": "no-cname", "evidence": ""}
    chain = dns_cname_chain(host, timeout=timeout)
    res["cname"] = chain
    if not chain:
        return res

    provider, fps = provider_for(chain)
    res["provider"] = provider
    final = chain[-1]
    final_ips = resolve(final)

    st, _h, body = http("https://%s/" % host, timeout=timeout, maxbody=300 * 1024)
    if st == 0:
        st, _h, body = http("http://%s/" % host, timeout=timeout, maxbody=300 * 1024)
    res["status"] = st
    blob = (body or "")[:200000].lower()

    hit = next((fp for fp in fps if fp in blob), "")
    if not hit:
        for name, _suffixes, other_fps in TAKEOVER_PROVIDERS:
            found = next((fp for fp in other_fps if fp in blob), "")
            if found:
                hit = found
                res["provider"] = res["provider"] or name
                break

    if hit:
        res["verdict"] = "confirmed"
        res["evidence"] = "provider fingerprint: %r" % hit
    elif not final_ips:
        res["verdict"] = "dangling-dns"
        res["evidence"] = "CNAME target %s has no A/AAAA record" % final
    elif provider:
        res["verdict"] = "potential"
        res["evidence"] = "CNAME -> %s (%s) but target still responds" % (final, provider)
    else:
        res["verdict"] = "safe"
    return res


# ------------------------------------------------------------------ graphql

GRAPHQL_PATHS = [
    "/graphql", "/graphiql", "/api/graphql", "/v1/graphql", "/query",
    "/gql", "/graphql/", "/api/graphiql",
]

GRAPHQL_INTROSPECTION = (
    "query IntrospectionQuery { __schema { queryType { name } "
    "mutationType { name } subscriptionType { name } types { kind name "
    "description fields(includeDeprecated: true) { name description "
    "args { name description type { kind name ofType { kind name ofType "
    "{ kind name ofType { kind name } } } } defaultValue } type { kind "
    "name ofType { kind name ofType { kind name ofType { kind name } } } } "
    "isDeprecated deprecationReason } inputFields { name description type "
    "{ kind name ofType { kind name ofType { kind name } } } defaultValue } "
    "interfaces { kind name } enumValues(includeDeprecated: true) { name "
    "description isDeprecated deprecationReason } possibleTypes { kind name } } "
    "directives { name description locations args { name description type "
    "{ kind name ofType { kind name ofType { kind name } } } defaultValue } } } }"
)

GRAPHQL_IDE_RE = re.compile(
    r"(?i)(graphiql|graphql-playground|graphql playground|apollo sandbox|"
    r"apollo-server-landing-page|graphql voyager)")

GRAPHQL_SENSITIVE_RE = re.compile(
    r"(?i)(delete|remove|drop|destroy|purge|admin|role|permission|impersonate|"
    r"transfer|withdraw|payout|refund|grant|revoke|reset|password|mfa|2fa|"
    r"token|secret|api[-_]?key|export|dump|backup|restore|invite|promote|ban|"
    r"unban|disable|enable|set[-_]?(role|price|plan|balance)|"
    r"update[-_]?(role|price|plan|balance))")


def _gql_unwrap_type(t):
    """Walk a GraphQL type ref (NON_NULL/LIST/ofType) -> (named_kind, named_name)."""
    cur = t if isinstance(t, dict) else {}
    for _ in range(8):
        if cur.get("kind") in ("SCALAR", "OBJECT", "ENUM", "INPUT_OBJECT",
                               "INTERFACE", "UNION"):
            return cur.get("kind") or "", cur.get("name") or ""
        nxt = cur.get("ofType")
        if not isinstance(nxt, dict):
            return cur.get("kind") or "", cur.get("name") or ""
        cur = nxt
    return cur.get("kind") or "", cur.get("name") or ""


def _gql_required_args(field):
    """Count required (non-null, no default) arguments on a schema field."""
    n = 0
    for a in (field.get("args") or []):
        if not isinstance(a, dict):
            continue
        t = a.get("type") or {}
        if isinstance(t, dict) and t.get("kind") == "NON_NULL" \
                and a.get("defaultValue") in (None, ""):
            n += 1
    return n


def gql_schema_summary(schema, max_probes=5):
    """Summarize an introspection __schema and build safe root-query probes."""
    if not isinstance(schema, dict):
        return {}
    types = [t for t in (schema.get("types") or []) if isinstance(t, dict)]
    by_name = {t.get("name"): t for t in types if t.get("name")}

    def fields_of(root):
        name = root.get("name") if isinstance(root, dict) else root
        t = by_name.get(name) or {}
        return [f for f in (t.get("fields") or [])
                if isinstance(f, dict) and f.get("name")]

    qfields = fields_of(schema.get("queryType"))
    mfields = fields_of(schema.get("mutationType"))
    sfields = fields_of(schema.get("subscriptionType"))
    qnames = [f["name"] for f in qfields]
    mnames = [f["name"] for f in mfields]
    suspicious = sorted(n for n in mnames if GRAPHQL_SENSITIVE_RE.search(n))

    probes = []
    for f in qfields:
        if len(probes) >= max_probes:
            break
        if f["name"].startswith("__") or _gql_required_args(f) > 0:
            continue
        kind, _name = _gql_unwrap_type(f.get("type"))
        if not kind:
            continue
        sel = "" if kind in ("SCALAR", "ENUM") else " { __typename }"
        probes.append({"field": f["name"], "query": "{ %s%s }" % (f["name"], sel)})

    return {
        "types": len(types),
        "queries": len(qnames),
        "mutations": len(mnames),
        "subscriptions": len(sfields),
        "query_names": qnames,
        "mutation_names": mnames,
        "suspicious_mutations": suspicious,
        "probes": probes,
    }


def gql_request(url, payload, timeout=12, delay=0.0):
    """POST a JSON GraphQL payload (dict or raw list/bytes). Never raises."""
    if delay:
        time.sleep(delay)
    if isinstance(payload, (bytes, bytearray)):
        data = bytes(payload)
    else:
        data = json.dumps(payload).encode("utf-8")
    hdr = {"Content-Type": "application/json", "Accept": "application/json"}
    return http(url, method="POST", data=data, headers=hdr, timeout=timeout,
                follow_redirects=False, maxbody=400 * 1024)


def _gql_parse(body):
    try:
        return json.loads(body or "")
    except Exception:
        return None


def probe_graphql(url, timeout=12, delay=0.0, max_probes=5, probe_queries=True):
    """Read-only GraphQL probes: endpoint, IDE, suggestions, GET/batch, introspection.

    Never sends mutations. Root-query field probes only call no-required-arg
    query fields from the introspected schema (max `max_probes` requests).
    """
    res = {"url": url, "status": 0, "is_graphql": False, "ide": None,
           "introspection": {"enabled": False}, "get_query": False,
           "batch": False, "field_suggestions": False,
           "accessible_queries": [], "findings": [], "schema": None}
    findings = res["findings"]
    unauthenticated = not DEFAULT_HEADERS

    # 1) endpoint confirmation: POST {__typename}
    st, hdrs, body = gql_request(url, {"query": "{__typename}"}, timeout, delay)
    res["status"] = st
    j = _gql_parse(body) if st in (200, 400, 401, 403, 405, 422, 500) else None
    errors = j.get("errors") if isinstance(j, dict) and isinstance(j.get("errors"), list) else None
    data = j.get("data") if isinstance(j, dict) and isinstance(j.get("data"), dict) else None
    if data is not None or errors is not None:
        res["is_graphql"] = True

    # 2) IDE page (GraphiQL / Playground / Apollo Sandbox) via GET
    if res["is_graphql"] or st != 404:
        ist, ihdrs, ibody = http(url, headers={"Accept": "text/html,application/xhtml+xml"},
                                 timeout=timeout, follow_redirects=False,
                                 maxbody=400 * 1024)
        ictype = (ihdrs.get("content-type") or "").lower()
        if ist == 200 and ("html" in ictype or "<html" in (ibody or "")[:2000].lower()):
            m = GRAPHQL_IDE_RE.search(ibody or "")
            if m:
                res["ide"] = m.group(1)
                findings.append({
                    "url": url, "type": "graphql-ide-exposed", "severity": "low",
                    "evidence": "IDE '%s' served at endpoint (HTTP %d)" % (m.group(1), ist),
                })

    if not res["is_graphql"]:
        return res

    findings.append({
        "url": url, "type": "graphql-endpoint", "severity": "info",
        "evidence": "POST {__typename} accepted (HTTP %d, %s)" % (
            st, "no auth headers" if unauthenticated else "custom headers set"),
    })

    # 3) field suggestions + verbose errors on an invalid field
    bogus = "__bhNoSuchField_%06x" % random.getrandbits(24)
    _st_f, _hf, body_f = gql_request(url, {"query": "{ %s }" % bogus}, timeout, delay)
    jf = _gql_parse(body_f)
    msgs = " | ".join(str(e.get("message") or "") for e in (jf.get("errors") or [])
                      if isinstance(e, dict)) if isinstance(jf, dict) else ""
    if re.search(r"(?i)did you mean", msgs):
        res["field_suggestions"] = True
        findings.append({
            "url": url, "type": "graphql-field-suggestions", "severity": "info",
            "evidence": re.sub(r"\s+", " ", msgs)[:200],
        })
    if re.search(r"(stacktrace|traceback|\"exception\"\s*:)", body_f or "", re.I):
        findings.append({
            "url": url, "type": "graphql-verbose-errors", "severity": "info",
            "evidence": "error response exposes debug/stack-trace data",
        })

    # 4) GET query execution
    gurl = with_param(url, "query", "{__typename}")
    gst, _gh, gbody = http(gurl, headers={"Accept": "application/json"},
                           timeout=timeout, follow_redirects=False, maxbody=200 * 1024)
    gj = _gql_parse(gbody) if gst == 200 else None
    if isinstance(gj, dict) and isinstance(gj.get("data"), dict) \
            and "__typename" in gj["data"]:
        res["get_query"] = True
        findings.append({
            "url": url, "type": "graphql-get-query-enabled", "severity": "low",
            "evidence": "GET ?query={__typename} executed (HTTP %d)" % gst,
        })

    # 5) array batching
    _bst, _bh, bbody = gql_request(url, [{"query": "{__typename}"},
                                         {"query": "{__typename}"}], timeout, delay)
    bj = _gql_parse(bbody)
    if isinstance(bj, list) and len(bj) == 2 and all(
            isinstance(x, dict) and ("data" in x or "errors" in x) for x in bj):
        res["batch"] = True
        findings.append({
            "url": url, "type": "graphql-batch-enabled", "severity": "info",
            "evidence": "array batching accepted (2 queries in 1 request)",
        })

    # 6) introspection: POST first, then GET fallback
    _st_i, _hi, body_i = gql_request(url, {"query": GRAPHQL_INTROSPECTION}, timeout, delay)
    ji = _gql_parse(body_i)
    schema, via = None, "POST"
    if isinstance(ji, dict) and isinstance(ji.get("data"), dict) \
            and isinstance(ji["data"].get("__schema"), dict):
        schema = ji["data"]["__schema"]
    else:
        giurl = with_param(url, "query", GRAPHQL_INTROSPECTION)
        gst_i, _ghi, gbody_i = http(giurl, headers={"Accept": "application/json"},
                                    timeout=timeout, follow_redirects=False,
                                    maxbody=800 * 1024)
        gji = _gql_parse(gbody_i) if gst_i == 200 else None
        if isinstance(gji, dict) and isinstance(gji.get("data"), dict) \
                and isinstance(gji["data"].get("__schema"), dict):
            schema = gji["data"]["__schema"]
            via = "GET"

    if schema is not None:
        summary = gql_schema_summary(schema, max_probes=max_probes)
        res["schema"] = schema
        res["introspection"] = {
            "enabled": True, "via": via,
            "types": summary.get("types", 0),
            "queries": summary.get("queries", 0),
            "mutations": summary.get("mutations", 0),
            "subscriptions": summary.get("subscriptions", 0),
            "query_names": summary.get("query_names", []),
            "mutation_names": summary.get("mutation_names", []),
            "suspicious_mutations": summary.get("suspicious_mutations", []),
        }
        findings.append({
            "url": url, "type": "graphql-introspection-enabled", "severity": "info",
            "evidence": "schema via %s: %d types, %d queries, %d mutations, %d subscriptions" % (
                via, summary.get("types", 0), summary.get("queries", 0),
                summary.get("mutations", 0), summary.get("subscriptions", 0)),
        })
        mnames = summary.get("mutation_names") or []
        if mnames:
            sus = summary.get("suspicious_mutations") or []
            ev = "%d mutation(s): %s" % (len(mnames), ", ".join(mnames[:12]))
            if sus:
                ev += " | review: %s" % ", ".join(sus[:8])
            findings.append({
                "url": url, "type": "graphql-mutations-exposed",
                "severity": "low" if unauthenticated else "info",
                "evidence": ev[:240],
            })
        if probe_queries and unauthenticated:
            accessible = []
            for p in (summary.get("probes") or [])[:max(0, max_probes)]:
                pst, _ph, pbody = gql_request(url, {"query": p["query"]}, timeout, delay)
                pj = _gql_parse(pbody) if pst == 200 else None
                if not isinstance(pj, dict):
                    continue
                pd = pj.get("data")
                if isinstance(pd, dict) and p.get("field") in pd \
                        and pd[p["field"]] is not None:
                    accessible.append(p["field"])
            res["accessible_queries"] = accessible
            if accessible:
                findings.append({
                    "url": url, "type": "graphql-query-unauthenticated", "severity": "info",
                    "evidence": "root query field(s) readable without auth: %s"
                                % ", ".join(accessible),
                })
    else:
        msg = ""
        if isinstance(ji, dict):
            msg = " | ".join(str(e.get("message") or "") for e in (ji.get("errors") or [])
                             if isinstance(e, dict))
        res["introspection"] = {"enabled": False,
                                "note": re.sub(r"\s+", " ", msg)[:160]}
    return res


def graphql_candidates(domain, outdir, timeout=12, max_urls=10):
    """Build bounded GraphQL endpoint candidates for a domain."""
    targets = []

    def add(u):
        u = (u or "").strip()
        if u and u not in targets and u.lower().startswith(("http://", "https://")):
            targets.append(u)

    obj = _load_urls_obj(outdir)
    for key in ("param_urls", "kw_urls", "urls"):
        for u in obj.get(key) or []:
            low = u.lower()
            if "graphql" in low or "graphiql" in low or "/gql" in low:
                add(u)

    bases = []

    def add_base(b):
        if b and b not in bases:
            bases.append(b)

    add_base("https://%s" % domain)
    add_base("https://www.%s" % domain)
    try:
        live, _ = live_discover(domain, timeout=timeout)
        for u in sorted(live):
            p = urllib.parse.urlparse(u)
            if p.scheme and p.netloc and len(bases) < 5:
                add_base("%s://%s" % (p.scheme, p.netloc))
    except Exception:
        pass

    for path in ("/graphql", "/graphiql"):
        for base in bases:
            add(base.rstrip("/") + path)
    for base in bases:
        for path in GRAPHQL_PATHS:
            add(base.rstrip("/") + path)
    return targets[:max_urls]


# --------------------------------------------------------------- openapi / api

OPENAPI_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
    "/api-docs", "/swagger/v1/swagger.json", "/api/openapi.json",
    "/api/swagger.json", "/openapi.yaml", "/swagger-ui.html",
    "/swagger-ui/", "/swagger-ui/index.html", "/docs", "/redoc",
    "/api/v1/openapi.json", "/api-docs/swagger.json",
]
OPENAPI_UI_RE = re.compile(
    r"(?i)(swagger[-_ ]?ui|redoc|rapidoc|openapi[-_ ]?explorer|api[-_ ]?docs|"
    r"swagger[-_ ]?docs|scalar\.js|swaggeruibundle)")
OPENAPI_SPEC_PATH_RE = re.compile(
    r"(?i)(openapi|swagger|api[-_]?docs|api[-_]?spec|\.json$|\.ya?ml$)")
OPENAPI_CACHE_HINT_RE = re.compile(
    r"(?i)(openapi|swagger|api[-_]?docs|api[-_]?spec|api/spec|"
    r"(?:^|/)(?:spec|docs?)[^?#]*\.(?:json|ya?ml)(?:$|[?#]))")
OPENAPI_ASSET_RE = re.compile(
    r"(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|"
    r"mp4|webm|mp3)(?:$|[?#])")
OPENAPI_STATIC_RE = re.compile(
    r"(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|"
    r"mp4|webm|mp3|pdf|html?|txt|xml|zip|gz)(?:$|[?#])")
OPENAPI_REF_PATTERNS = (
    re.compile(r"""(?i)["']?url["']?\s*[:=]\s*["']([^"'\s<>]{2,600})["']"""),
    re.compile(r"""(?i)["']?spec[-_]?url["']?\s*[:=]\s*["']([^"'\s<>]{2,600})["']"""),
    re.compile(r"""(?i)["']?configUrl["']?\s*[:=]\s*["']([^"'\s<>]{2,600})["']"""),
    re.compile(r"""(?i)(?:href|src)\s*=\s*["']([^"'\s<>]{2,600})["']"""),
    re.compile(r"""(?i)["']([^"'\s<>]{1,500}?(?:openapi|swagger|api[-_]?docs|api[-_]?spec)[^"'\s<>]{0,500}?\.(?:json|ya?ml)(?:\?[^"'\s<>]*)?)["']"""),
)
OPENAPI_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
OPENAPI_SENSITIVE_RE = re.compile(
    r"(?i)(admin|internal|debug|export|backup|dump|secret|token|password|passwd|"
    r"reset|transfer|impersonat|role|billing|payment|invoice|webhook|credential|"
    r"sudo|privilege|permission|api[_-]?key|apikey|delete|remove|disable|grant|"
    r"revoke|private|config)")
OPENAPI_MAXBODY = 3 * 1024 * 1024
OPENAPI_MAX_ENDPOINTS = 500
OPENAPI_MAX_FINDINGS = 25
OPENAPI_MAX_PARAMS = 15
OPENAPI_MAX_REFS = 20


def _openapi_kind(obj):
    """Return (kind, version) with kind 'openapi3'/'swagger2'/None for a parsed spec."""
    if not isinstance(obj, dict):
        return None, ""
    for key, kind in (("openapi", "openapi3"), ("swagger", "swagger2")):
        v = obj.get(key)
        if v is None or isinstance(v, bool):
            continue
        if isinstance(v, (str, int, float)):
            s = str(v).strip()
            if re.match(r"^\d+(?:\.\d+)+", s):
                return kind, s
    return None, ""


def _openapi_join_base(spec_url, base):
    """Resolve an absolute or spec-relative base URL into a clean URL without trailing slash."""
    base = (base or "").strip() or "/"
    try:
        joined = urllib.parse.urljoin(spec_url, base)
    except Exception:
        joined = base
    if not joined.lower().startswith(("http://", "https://")):
        try:
            p = urllib.parse.urlparse(spec_url)
        except Exception:
            p = None
        if p and p.netloc:
            joined = "%s://%s%s" % (p.scheme or "https", p.netloc,
                                    joined if joined.startswith("/") else "/" + joined)
    return joined.rstrip("/") or joined


def _openapi_base_url(obj, spec_url):
    """Resolve the API base URL advertised by the spec (servers/host/basePath) or its origin."""
    try:
        p = urllib.parse.urlparse(spec_url)
    except Exception:
        p = None
    origin = "%s://%s" % (p.scheme, p.netloc) if (p and p.scheme and p.netloc) else ""
    if not isinstance(obj, dict):
        return origin + "/" if origin else ""
    kind, _ver = _openapi_kind(obj)
    if kind == "openapi3":
        servers = obj.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            s = servers[0]
            u = s.get("url")
            if isinstance(u, str) and u.strip():
                u = u.strip()
                vars_ = s.get("variables")
                if isinstance(vars_, dict):
                    def sub(m):
                        v = vars_.get(m.group(1))
                        if isinstance(v, dict) and v.get("default") is not None:
                            return str(v.get("default"))
                        return m.group(0)
                    u = re.sub(r"\{([^{}]+)\}", sub, u)
                return _openapi_join_base(spec_url, u)
        return _openapi_join_base(spec_url, "/")
    if kind == "swagger2":
        host = obj.get("host") if isinstance(obj.get("host"), str) else ""
        base_path = obj.get("basePath") if isinstance(obj.get("basePath"), str) else ""
        schemes = obj.get("schemes") if isinstance(obj.get("schemes"), list) else []
        scheme = ""
        for s in schemes:
            if isinstance(s, str) and s.lower() in ("https", "http"):
                if s.lower() == "https":
                    scheme = "https"
                    break
                scheme = scheme or "http"
        if not scheme:
            scheme = (p.scheme if p else "") or "https"
        bp = base_path.strip("/")
        if host:
            return "%s://%s%s" % (scheme, host.strip().strip("/"), ("/" + bp) if bp else "")
        if bp:
            return _openapi_join_base(spec_url, "/" + bp)
        return _openapi_join_base(spec_url, "/")
    return origin + "/" if origin else ""


def _openapi_param_type(p):
    """Best-effort parameter type label for a Swagger2 or OpenAPI3 parameter object."""
    t = p.get("type")
    if isinstance(t, str) and t.strip():
        return t.strip()[:30]
    sc = p.get("schema")
    if isinstance(sc, dict):
        t = sc.get("type")
        if isinstance(t, str) and t.strip():
            return t.strip()[:30]
        if "$ref" in sc:
            return "ref"
        if isinstance(sc.get("oneOf"), list) or isinstance(sc.get("anyOf"), list):
            return "union"
    if isinstance(p.get("content"), dict):
        return "content"
    return ""


def _openapi_auth_schemes(obj):
    """Sorted declared security scheme names (components.securitySchemes / securityDefinitions)."""
    names = []
    kind, _ver = _openapi_kind(obj)
    if kind == "openapi3":
        comps = obj.get("components")
        schemes = comps.get("securitySchemes") if isinstance(comps, dict) else None
        if isinstance(schemes, dict):
            names = sorted(str(k) for k in schemes.keys())
    elif kind == "swagger2":
        defs = obj.get("securityDefinitions")
        if isinstance(defs, dict):
            names = sorted(str(k) for k in defs.keys())
    return names[:30]


def _openapi_obj_to_record(obj, spec_url):
    """Turn a parsed OpenAPI/Swagger object into a finding-rich result record (None if not a spec)."""
    kind, ver = _openapi_kind(obj)
    if not kind:
        return None
    paths = obj.get("paths")
    if not isinstance(paths, dict):
        return None
    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    title = str(info.get("title") or "").strip()[:160] or None
    base_url = _openapi_base_url(obj, spec_url)
    schemes = _openapi_auth_schemes(obj)
    global_sec = obj.get("security") if isinstance(obj.get("security"), list) else None

    total = sensitive_count = unauth_total = unauth_sensitive_count = 0
    shown, sens_eps = [], []
    for path, item in paths.items():
        if not isinstance(path, str) or not isinstance(item, dict):
            continue
        path_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in OPENAPI_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            op_id = str(op.get("operationId") or "").strip()[:120] or None
            summary = str(op.get("summary") or "").strip()[:160] or None
            if isinstance(op.get("security"), list):
                sec = op.get("security")
            elif global_sec is not None:
                sec = global_sec
            else:
                sec = []
            auth = bool(sec)
            blob = " ".join([path, op_id or "", summary or ""])
            matches = sorted({m.group(0).lower() for m in OPENAPI_SENSITIVE_RE.finditer(blob)})
            sensitive = bool(matches)
            op_params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
            pmap = {}
            for p in path_params + op_params:
                if isinstance(p, dict) and p.get("name"):
                    pmap[(str(p.get("name")), str(p.get("in") or "query"))] = p
            params = []
            for p in list(pmap.values())[:OPENAPI_MAX_PARAMS]:
                params.append({
                    "name": str(p.get("name"))[:80],
                    "in": str(p.get("in") or "query")[:20],
                    "required": bool(p.get("required")),
                    "type": _openapi_param_type(p),
                })
            ep = {"method": method.upper(), "path": path, "operation_id": op_id,
                  "summary": summary, "auth": auth, "sensitive": sensitive,
                  "deprecated": bool(op.get("deprecated")), "parameters": params}
            total += 1
            if sensitive:
                sensitive_count += 1
                sens_eps.append((ep, matches))
            if not auth:
                unauth_total += 1
                if sensitive:
                    unauth_sensitive_count += 1
            if len(shown) < OPENAPI_MAX_ENDPOINTS:
                shown.append(ep)

    ranked = []
    for ep, matches in sens_eps:
        ev = "%s %s | op=%s | matched=%s | %s" % (
            ep["method"], ep["path"], ep["operation_id"] or "-",
            ",".join(matches) or "-",
            "auth declared" if ep["auth"] else "no auth declared")
        if ep.get("summary"):
            ev += " | %s" % ep["summary"]
        if ep["auth"]:
            ranked.append((1, ep["path"], ep["method"], {
                "url": spec_url, "type": "openapi-sensitive-endpoint",
                "severity": "info", "evidence": ev}))
        else:
            ranked.append((0, ep["path"], ep["method"], {
                "url": spec_url, "type": "openapi-sensitive-unauth-endpoint",
                "severity": "medium", "evidence": ev}))
    ranked.sort(key=lambda x: (x[0], x[1], x[2]))

    ev = ("spec v%s exposed | title=%s | %d endpoint(s) | %d sensitive | %d unauth | "
          "auth schemes: %s" % (ver, title or "-", total, sensitive_count, unauth_total,
                                ", ".join(schemes) or "none"))
    if len(shown) < total:
        ev += " | endpoints stored %d/%d" % (len(shown), total)
    findings = [{"url": spec_url, "type": "openapi-spec-exposed", "severity": "low",
                 "evidence": ev}]
    findings.extend(x[3] for x in ranked[:max(0, OPENAPI_MAX_FINDINGS - 1)])
    return {
        "is_spec": True, "format": None, "parsed": True, "spec_version": ver,
        "title": title, "base_url": base_url, "endpoints_total": total,
        "endpoints_truncated": len(shown) < total, "endpoints": shown,
        "sensitive_count": sensitive_count, "unauth_total": unauth_total,
        "unauth_sensitive_count": unauth_sensitive_count,
        "auth_schemes": schemes, "findings": findings,
    }


# ---- conservative YAML-lite reader (enough for OpenAPI/Swagger; no anchors/schemas)

def _yaml_strip_comment(line):
    quote = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                if quote == "'" and i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
                return line[:i]
        i += 1
    return line


def _yaml_lines(text):
    out = []
    for raw in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        raw = raw.replace("\t", "  ")
        s = _yaml_strip_comment(raw).rstrip()
        if not s.strip():
            continue
        stripped = s.lstrip(" ")
        if stripped in ("---", "..."):
            continue
        out.append((len(s) - len(stripped), stripped))
        if len(out) >= 60000:
            break
    return out


def _yaml_unquote(s):
    s = (s or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        inner = s[1:-1]
        if s[0] == '"':
            try:
                return json.loads(s)
            except Exception:
                return inner
        return inner.replace("''", "'")
    return s


def _yaml_split_kv(text):
    """Split 'key: value' at the first unquoted top-level colon followed by space/EOL."""
    quote = None
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                if quote == "'" and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                if i + 1 >= n or text[i + 1] in " \t":
                    return text[:i], text[i + 1:].strip()
        i += 1
    return None, None


def _yaml_split_flow(text):
    parts, cur = [], []
    quote = None
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            cur.append(ch)
            if quote == '"' and ch == "\\" and i + 1 < n:
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                if quote == "'" and i + 1 < n and text[i + 1] == "'":
                    cur.append(text[i + 1])
                    i += 2
                    continue
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
                cur.append(ch)
            elif ch in "[{":
                depth += 1
                cur.append(ch)
            elif ch in "]}":
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or parts:
        parts.append(tail)
    return [p for p in parts if p != ""]


def _yaml_scalar(val):
    v = (val or "").strip()
    if not v:
        return ""
    if v in ("null", "Null", "NULL", "~"):
        return None
    if v in ("true", "True", "TRUE"):
        return True
    if v in ("false", "False", "FALSE"):
        return False
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [_yaml_scalar(x) for x in _yaml_split_flow(inner)]
    if v.startswith("{") and v.endswith("}"):
        inner = v[1:-1].strip()
        if not inner:
            return {}
        d = {}
        for part in _yaml_split_flow(inner):
            k, r = _yaml_split_kv(part)
            if k is not None:
                d[_yaml_unquote(k)] = _yaml_scalar(r) if r else None
        return d
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return _yaml_unquote(v)
    if re.match(r"^-?\d+$", v):
        return int(v)
    if re.match(r"^-?\d+\.\d+$", v):
        return float(v)
    return v


def _yaml_parse_block(lines, i, indent):
    if i >= len(lines) or lines[i][0] < indent:
        return None, i
    if lines[i][1] == "-" or lines[i][1].startswith("- "):
        return _yaml_parse_seq(lines, i, indent)
    return _yaml_parse_map(lines, i, indent)


def _yaml_parse_map(lines, i, indent):
    d = {}
    while i < len(lines):
        ind, content = lines[i]
        if ind < indent:
            break
        if ind > indent:
            i += 1
            continue
        if content == "-" or content.startswith("- "):
            break
        key, rest = _yaml_split_kv(content)
        if key is None:
            i += 1
            continue
        key = _yaml_unquote(key.strip())
        i += 1
        if rest in ("|", ">", "|-", ">-", "|+", ">+"):
            style = rest[0]
            chunks, base_ind = [], None
            while i < len(lines) and lines[i][0] > indent:
                ci, cc = lines[i]
                if base_ind is None:
                    base_ind = ci
                chunks.append(" " * max(0, ci - base_ind) + cc)
                i += 1
            d[key] = ("\n" if style == "|" else " ").join(chunks)
            continue
        if rest == "":
            if i < len(lines) and (lines[i][0] > indent or
                                   (lines[i][0] == indent and
                                    (lines[i][1] == "-" or lines[i][1].startswith("- ")))):
                val, i = _yaml_parse_block(lines, i, lines[i][0])
                d[key] = val
            else:
                d[key] = None
        else:
            d[key] = _yaml_scalar(rest)
    return d, i


def _yaml_parse_seq(lines, i, indent):
    arr = []
    while i < len(lines):
        ind, content = lines[i]
        if ind < indent:
            break
        if ind > indent:
            i += 1
            continue
        if not (content == "-" or content.startswith("- ")):
            break
        rest = content[1:].strip() if content != "-" else ""
        if rest == "":
            i += 1
            if i < len(lines) and lines[i][0] > ind:
                val, i = _yaml_parse_block(lines, i, lines[i][0])
                arr.append(val)
            else:
                arr.append(None)
            continue
        raw_after = content[1:]
        key_indent = ind + 1 + (len(raw_after) - len(raw_after.lstrip(" ")))
        k, r = _yaml_split_kv(rest)
        if k is not None:
            item = {}
            key = _yaml_unquote(k.strip())
            i += 1
            if r == "":
                if i < len(lines) and (lines[i][0] > key_indent or
                                       (lines[i][0] == key_indent and
                                        (lines[i][1] == "-" or lines[i][1].startswith("- ")))):
                    val, i = _yaml_parse_block(lines, i, lines[i][0])
                    item[key] = val
                else:
                    item[key] = None
            else:
                item[key] = _yaml_scalar(r)
            if i < len(lines) and lines[i][0] == key_indent and \
                    not (lines[i][1] == "-" or lines[i][1].startswith("- ")):
                extra, i = _yaml_parse_map(lines, i, key_indent)
                if isinstance(extra, dict):
                    item.update(extra)
            arr.append(item)
        else:
            arr.append(_yaml_scalar(rest))
            i += 1
            while i < len(lines) and lines[i][0] > ind:
                i += 1
    return arr, i


def _openapi_parse_yaml(text):
    """Parse an OpenAPI/Swagger YAML document with a small indentation-based reader.

    Supports the common spec subset (info/title, servers/variables, host/basePath/schemes,
    security, securityDefinitions names, paths + operations + parameters). Schema bodies,
    anchors/aliases and advanced YAML features are intentionally not resolved.
    """
    try:
        lines = _yaml_lines(text)
        if not lines:
            return None
        doc, _ = _yaml_parse_block(lines, 0, lines[0][0])
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    kind, _ver = _openapi_kind(doc)
    if not kind:
        return None
    return doc


def _openapi_spec_like(url):
    """True if a URL path looks like a spec/doc endpoint (not a static asset/HTML page)."""
    try:
        path = urllib.parse.urlparse(str(url or "")).path or ""
    except Exception:
        path = ""
    low = path.lower()
    if OPENAPI_STATIC_RE.search(low):
        return False
    if re.search(r"(openapi|swagger|api[-_]?docs|api[-_]?spec)", low):
        return True
    return bool(re.search(r"\.(json|ya?ml)$", low))


def _openapi_extract_refs(body, base_url, max_refs=OPENAPI_MAX_REFS):
    """Extract spec URLs referenced by an HTML API-docs page (swagger-ui/redoc/rapidoc...)."""
    text = body or ""
    out = []

    def add(raw):
        raw = html.unescape(str(raw or "")).strip().strip("'\"")
        if not raw or len(raw) > 800:
            return
        if raw.lower().startswith(("data:", "javascript:", "mailto:", "tel:", "#")):
            return
        try:
            full = urllib.parse.urljoin(base_url, raw)
            p = urllib.parse.urlparse(full)
        except Exception:
            return
        if p.scheme not in ("http", "https") or not p.netloc:
            return
        if not _openapi_spec_like(full):
            return
        full = urllib.parse.urlunparse((p.scheme, p.netloc, p.path, "", p.query, ""))
        if full not in out:
            out.append(full)

    for pat in OPENAPI_REF_PATTERNS:
        for m in pat.finditer(text):
            add(m.group(1))
            if len(out) >= max_refs:
                return out
    return out[:max_refs]


def probe_openapi(url, timeout=12, delay=0.0):
    """GET one candidate URL; detect JSON/YAML OpenAPI specs or HTML API-docs pages.

    Returns a result record. HTML docs pages carry private `_refs` (spec URLs to enqueue);
    callers pop `_refs` before saving. Never raises for HTTP errors.
    """
    res = {
        "url": url, "status": 0, "is_spec": False, "format": None,
        "parsed": False, "spec_version": None, "title": None,
        "base_url": None, "endpoints_total": 0,
        "endpoints_truncated": False, "endpoints": [],
        "sensitive_count": 0, "unauth_total": 0, "unauth_sensitive_count": 0,
        "auth_schemes": [], "findings": [], "_refs": [],
    }
    if delay:
        time.sleep(delay)
    st, hdrs, body = http(url, timeout=timeout, maxbody=OPENAPI_MAXBODY,
                          follow_redirects=True)
    res["status"] = st
    if st == 0 or not body:
        return res
    ctype = (hdrs.get("content-type") or "").lower()
    text = body.lstrip("\ufeff \t\r\n")

    obj, fmt = None, None
    if text.startswith("{"):
        try:
            cand = json.loads(body)
            if isinstance(cand, dict) and _openapi_kind(cand)[0] and \
                    isinstance(cand.get("paths"), dict):
                obj, fmt = cand, "json"
        except Exception:
            obj = None
    if obj is None and re.search(r"(?im)^[ \t]*(?:openapi|swagger)[ \t]*:", body[:8192]):
        cand = _openapi_parse_yaml(body)
        if isinstance(cand, dict) and _openapi_kind(cand)[0] and \
                isinstance(cand.get("paths"), dict):
            obj, fmt = cand, "yaml"
    if obj is not None:
        rec = _openapi_obj_to_record(obj, url)
        if rec is not None:
            rec["format"] = fmt
            rec["url"] = url
            rec["status"] = st
            res.update(rec)
            return res

    html_like = ("html" in ctype or "xml" in ctype or
                 re.search(r"(?i)<(?:!doctype\s+html|html|head|body|script|redoc|rapi-doc)\b",
                           body[:20000]))
    if html_like and OPENAPI_UI_RE.search(body[:300000]):
        res["format"] = "ui"
        res["_refs"] = _openapi_extract_refs(body[:500000], url)
    return res


def openapi_candidates(domain=None, outdir=None, url=None, timeout=12, max_urls=16):
    """Build bounded OpenAPI/Swagger spec + docs-UI candidate URLs for a URL or domain."""
    targets = []

    def add(u):
        u = (u or "").strip()
        if u and u not in targets and u.lower().startswith(("http://", "https://")):
            targets.append(u)

    if url:
        add(url)
        path = urllib.parse.urlparse(url).path or "/"
        if not _openapi_spec_like(path):
            p = urllib.parse.urlparse(url)
            origin = "%s://%s" % (p.scheme, p.netloc)
            for sp in OPENAPI_PATHS:
                add(origin.rstrip("/") + sp)
        return targets[:max_urls]

    if not domain:
        return []
    if outdir:
        obj = _load_urls_obj(outdir)
        for key in ("urls", "param_urls", "kw_urls", "file_urls"):
            for u in obj.get(key) or []:
                if not isinstance(u, str) or OPENAPI_ASSET_RE.search(u):
                    continue
                if OPENAPI_CACHE_HINT_RE.search(u):
                    add(u)
    bases = []

    def add_base(b):
        if b and b not in bases:
            bases.append(b)

    add_base("https://%s" % domain)
    add_base("https://www.%s" % domain)
    try:
        live, _ = live_discover(domain, timeout=timeout)
        for u in sorted(live):
            p = urllib.parse.urlparse(u)
            if p.scheme and p.netloc and len(bases) < 7:
                add_base("%s://%s" % (p.scheme, p.netloc))
    except Exception:
        pass
    for path in OPENAPI_PATHS:
        for base in bases:
            add(base.rstrip("/") + path)
    return targets[:max_urls]


# ------------------------------------------------------------------- jwt

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
JWT_HMAC_ALGS = {"hs256": hashlib.sha256, "hs384": hashlib.sha384, "hs512": hashlib.sha512}
JWT_LONG_LIVED_SECONDS = 30 * 24 * 3600
JWT_MAX_TOKENS = 100
JWT_MAX_CLAIMS = 100

JWT_WEAK_SECRETS = """
secret secretkey secret_key secret-key jwtsecret jwt_secret jwt-secret jwt_secret_key
jwtsecretkey jwtSecret jwtSecretKey myJwtSecret myjwtsecret
supersecret super_secret super-secret superSecret superSecretKey super_secret_key supersecretkey
password password123 password1234 passw0rd Passw0rd changeme changeit changethis
letmein welcome admin admin123 administrator root toor test test123 testing tester
dev development devsecret dev-secret dev_secret dev-secret-key local localhost
stage staging prod production qwerty qwerty123 123456 1234567 12345678 123456789 1234567890
0123456789 abc123 iloveyou monkey dragon master default guest demo sample example
your-256-bit-secret your-256-bit-secret-key your-384-bit-secret your-512-bit-secret
your-secret your-secret-key your_secret your_secret_key your-secret-key-here
a-string-secret-at-least-256-bits-long
mysecret my-secret my_secret mysecretkey my-secret-key my_secret_key my-key
my-super-secret my-super-secret-key my-super-secret-key-123
s3cr3t s3cret s3cr3tkey secret123 secret12 secret1234 secrets topsecret top-secret
notsosecret not-so-secret notsosecretkey notsosecret123 private privatekey private_key
private-key privatekey123 private-key-123 jwt jwtkey jwt_key jwt-key jwt123
jwt-secret-key jwt_secret_key jwtSecretKey jwtSecretKey123 jwt-signing-key jwt_signing_key
jwt-signing-secret jwt_signing_secret token token_secret token-secret tokensecret token123
access_token access-token accesstoken access-token-secret auth authsecret auth_secret auth-secret
authkey auth_key auth-key api apikey api_key api-key api_secret api-secret apisecret
api-key-secret key key123 keysecret key-secret key_secret key_secret_key signingkey
signing_key signing-key signingsecret signing_secret signing-secret signkey sign_key sign-secret
hmacsecret hmac_secret hmac-secret hmacsecretkey hmac-secret-key
keycloak keycloak-secret springboot spring-boot-secret spring-boot-jwt-secret
insecure insecure-secret insecure_secret insecure-key secretkey123 secret-key secret-key-123
secret_key_123 secret_key_here secretKey SECRET PASSWORD
12345678901234567890123456789012 0123456789abcdef0123456789abcdef
base64 base64secret c2VjcmV0 c2VjcmV0a2V5 c2VjcmV0MTIz Y2hhbmdlbWU=
shhhhh shhh hidden hidden-secret security securitykey secure securekey secure-secret
change-me please-change-me replace-me replaceme
secret-token secrettoken secret_token supersecret123 secret123456
jwt-secret-123 jwtsecret123 admin-secret test-secret test_secret testsecret
dev-secret-123 development-secret development_secret prod-secret production-secret
signing-key-123 jwt-key-123 my-signing-key my_signing_key
""".split()
JWT_WEAK_SECRETS = sorted(set(JWT_WEAK_SECRETS))

JWT_PRIVILEGED_CLAIMS = frozenset((
    "admin", "is_admin", "isadmin", "superuser", "is_superuser", "super_user", "is_staff",
    "staff", "role", "roles", "permission", "permissions", "scope", "scopes", "groups",
    "group", "authorities", "entitlements", "privilege", "privileges", "access_level",
    "accesslevel", "plan", "tier", "tenant", "tenant_id", "org", "organization", "org_id",
    "account_type", "user_type", "user_role", "features",
))
JWT_PII_CLAIMS = frozenset((
    "email", "email_address", "mail", "phone", "phone_number", "mobile", "address",
    "street", "ssn", "social_security_number", "national_id", "nik", "ktp", "dob",
    "birthdate", "birth_date", "date_of_birth", "name", "first_name", "last_name",
    "full_name", "ip_address",
))
JWT_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _jwt_b64url_decode(part):
    """Decode one base64url JWT segment -> bytes (None on failure)."""
    s = str(part or "").strip()
    if not s:
        return b""
    try:
        pad = "=" * ((4 - len(s) % 4) % 4)
        return base64.urlsafe_b64decode(s + pad)
    except Exception:
        return None


def decode_jwt(token):
    """Decode a compact JWT without verifying it -> dict or None if malformed."""
    t = str(token or "").strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    if not t or t.count(".") != 2:
        return None
    parts = t.split(".")
    if len(parts) != 3 or len(parts[0]) < 4 or len(parts[1]) < 4:
        return None
    raw_h = _jwt_b64url_decode(parts[0])
    raw_p = _jwt_b64url_decode(parts[1])
    if raw_h is None or raw_p is None:
        return None
    try:
        header = json.loads(raw_h.decode("utf-8"))
        payload = json.loads(raw_p.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {
        "token": t, "header": header, "payload": payload,
        "signing_input": parts[0] + "." + parts[1],
        "signature": parts[2] or "",
    }


def _jwt_shrink_payload(payload):
    """Bound stored claims size (top-level key count, string lengths) -> dict."""
    out = {}
    for i, (k, v) in enumerate(payload.items()):
        if i >= JWT_MAX_CLAIMS:
            break
        key = re.sub(r"\s+", " ", str(k)).strip()[:80] or "?"
        if isinstance(v, str) and len(v) > 300:
            out[key] = v[:300] + "..."
        elif isinstance(v, (dict, list)):
            try:
                s = json.dumps(v, ensure_ascii=False)
            except Exception:
                s = str(v)
            if len(s) > 600:
                out[key] = s[:600] + "..."
            else:
                out[key] = v
        elif isinstance(v, (int, float, bool)) or v is None:
            out[key] = v
        else:
            out[key] = str(v)[:300]
    return out


def _jwt_claim_str(v, limit=40):
    """Compact string for a claim value (boolean/list/dict safe, truncated)."""
    if isinstance(v, bool):
        s = "true" if v else "false"
    elif v is None:
        s = "null"
    elif isinstance(v, (list, tuple)):
        try:
            s = ",".join(str(x) for x in v)
        except Exception:
            s = str(v)
    elif isinstance(v, dict):
        try:
            s = json.dumps(v, ensure_ascii=False, sort_keys=True)
        except Exception:
            s = str(v)
    else:
        s = str(v)
    s = re.sub(r"\s+", " ", s).strip()
    return (s[:limit] + "...") if len(s) > limit else s


def _jwt_ts(ts):
    """Epoch seconds -> UTC ISO-8601 string (best effort)."""
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return "?"


def _jwt_crack_hs(parsed, wordlist=None):
    """Offline dictionary check for HS256/HS384/HS512 -> (secret, origin) or (None, None)."""
    alg = str((parsed.get("header") or {}).get("alg") or "").strip().lower()
    fn = JWT_HMAC_ALGS.get(alg)
    sig = parsed.get("signature") or ""
    if not fn or not sig:
        return None, None
    sig_raw = _jwt_b64url_decode(sig)
    if not sig_raw:
        return None, None
    msg = parsed["signing_input"].encode("utf-8")
    for origin, words in (("built-in", JWT_WEAK_SECRETS), ("wordlist", wordlist or ())):
        for secret in words:
            if not secret:
                continue
            digest = hmac.new(secret.encode("utf-8"), msg, fn).digest()
            if hmac.compare_digest(digest, sig_raw):
                return secret, origin
    return None, None


def load_jwt_wordlist(path):
    """Read a custom HMAC secret wordlist (one candidate per line, # comments ignored)."""
    words = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            w = line.strip()
            if w and not w.startswith("#"):
                words.append(w)
    return words


def analyze_jwt(token, now=None, wordlist=None, crack=True, source="token", source_url=""):
    """Offline JWT audit -> result record (None if the token cannot be decoded).

    Raw token is never stored: only a short hint, a sha256-derived id, decoded header
    metadata and bounded claims. Findings are sorted by severity then type.
    """
    parsed = decode_jwt(token)
    if not parsed:
        return None
    now = time.time() if now is None else now
    header, payload = parsed["header"], parsed["payload"]
    raw_token = parsed["token"]
    fp = hashlib.sha256(raw_token.encode("utf-8", "replace")).hexdigest()[:12]
    tid = "jwt-" + fp
    hint = _jwt_hint(raw_token)
    alg = re.sub(r"\s+", " ", str(header.get("alg") or "")).strip()[:40]
    alg_low = alg.lower()
    typ = re.sub(r"\s+", " ", str(header.get("typ") or "")).strip()[:40] or None
    if header.get("kid") not in (None, ""):
        kid = re.sub(r"\s+", " ", str(header["kid"])).strip()[:160] or None
    else:
        kid = None
    sig = parsed.get("signature") or ""
    has_sig = bool(sig.strip())
    url = source_url or ("jwt:" + tid)
    findings = []

    def add(ftype, severity, evidence):
        findings.append({"url": url, "type": ftype, "severity": severity,
                         "evidence": "%s | %s" % (tid, evidence)})

    if alg_low in ("", "none"):
        add("jwt-alg-none", "high",
            "alg=%s | signature %s" % (alg or "<missing>", "present" if has_sig else "empty"))
    elif not has_sig:
        add("jwt-unsigned", "medium", "alg=%s | empty signature" % alg)

    weak_secret = None
    weak_origin = None
    if crack and alg_low in JWT_HMAC_ALGS and has_sig:
        weak_secret, weak_origin = _jwt_crack_hs(parsed, wordlist)
        if weak_secret is not None:
            add("jwt-weak-secret", "critical",
                "alg=%s | HMAC secret cracked offline (%s dictionary): '%s'"
                % (alg, weak_origin, weak_secret[:80]))

    exp = payload.get("exp")
    exp_num = None
    if isinstance(exp, (int, float)) and not isinstance(exp, bool):
        exp_num = exp
    if "exp" not in payload or exp is None:
        add("jwt-missing-exp", "low", "no exp claim — token does not expire")
    elif exp_num is not None:
        if exp_num < now:
            add("jwt-expired", "info", "expired at %s (exp is in the past)" % _jwt_ts(exp_num))
        elif exp_num - now > JWT_LONG_LIVED_SECONDS:
            add("jwt-long-lived", "low",
                "expires at %s | lifetime over %d day(s) from now"
                % (_jwt_ts(exp_num), int((exp_num - now) // 86400)))
    nbf = payload.get("nbf")
    if isinstance(nbf, (int, float)) and not isinstance(nbf, bool) and nbf > now + 60:
        add("jwt-not-yet-valid", "info", "nbf is at %s (in the future)" % _jwt_ts(nbf))
    if kid:
        add("jwt-kid-header", "low",
            "kid=%s — test kid path-traversal/SQLi/key-confusion in key lookup manually"
            % kid[:100])
    remote_hdrs = []
    for hname in ("jku", "x5u", "jwk"):
        hv = header.get(hname)
        if hv not in (None, "", [], {}):
            remote_hdrs.append("%s=%s" % (hname, _jwt_claim_str(hv, 80)))
    if remote_hdrs:
        add("jwt-remote-key-header", "low",
            "header references a remote/embedded key (%s) — check server allowlist"
            % ", ".join(remote_hdrs))

    priv = []
    for k in payload.keys():
        if str(k).lower() in JWT_PRIVILEGED_CLAIMS:
            priv.append("%s=%s" % (k, _jwt_claim_str(payload.get(k))))
    if priv:
        add("jwt-privileged-claims", "info",
            "authorization claims readable: %s" % ", ".join(priv[:12]))
    pii = sorted({re.sub(r"\s+", " ", str(k)).strip()[:60] for k in payload.keys()
                  if str(k).lower() in JWT_PII_CLAIMS})
    if pii:
        add("jwt-pii-claims", "low",
            "PII-like claims in client-readable payload: %s" % ", ".join(pii[:12]))

    findings.sort(key=lambda f: (JWT_SEV_ORDER.get(f["severity"], 5), f["type"]))
    return {
        "id": tid, "token_hint": hint, "alg": alg or None, "typ": typ, "kid": kid,
        "has_signature": has_sig, "weak_secret": weak_secret,
        "source": source, "source_url": source_url or "", "url": url,
        "exp": exp_num, "claims": _jwt_shrink_payload(payload), "findings": findings,
    }


def extract_jwt_tokens(text):
    """Extract JWT-looking compact tokens from arbitrary text (deduped, order kept)."""
    seen, out = set(), []
    for m in JWT_RE.finditer(text or ""):
        t = m.group(0).strip()
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _jwt_hint(raw_token):
    """Short display hint for a token — never enough to reconstruct it."""
    t = str(raw_token or "").strip()
    if t.lower().startswith("bearer "):
        t = t[7:].strip()
    return (t[:14] + "...") if len(t) > 17 else "jwt-..."


# ------------------------------------------------------------- sourcemaps

SOURCEMAP_MAX_JS_BYTES = 8 * 1024 * 1024
SOURCEMAP_MAX_MAP_BYTES = 5 * 1024 * 1024
SOURCEMAP_MAX_SOURCES = 300
SOURCEMAP_MAX_SECRETS = 50
SOURCEMAP_MAX_FINDINGS = 60
SOURCEMAP_MAX_PATH = 220
SOURCEMAP_MAX_DEPTH = 4

SOURCEMAP_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SOURCEMAP_DIRECTIVE_RE = re.compile(
    r"(?m)(?:^[ \t]*//[@#]\s*sourceMappingURL\s*=\s*([^\s'\"<>]+)|"
    r"/\*[@#]\s*sourceMappingURL\s*=\s*([^\s*'\"<>]+)\s*\*/)")
SOURCEMAP_JS_EXT_RE = re.compile(r"\.(?:js|mjs|cjs)(?:$|[?#])", re.I)
SOURCEMAP_MAP_EXT_RE = re.compile(r"\.map(?:$|[?#])", re.I)


def _sm_clean(s, maxlen=SOURCEMAP_MAX_PATH):
    """Collapse control chars/whitespace and bound length for safe single-line output."""
    t = re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or ""))
    t = re.sub(r"\s+", " ", t).strip()
    return t[:maxlen]


def _sm_display_source(source_root, src):
    """Join a sourceRoot with a source path for display (bounded, single-line)."""
    s = _sm_clean(src)
    r = _sm_clean(source_root)
    if r and s and not re.match(r"^(?:[a-z][a-z0-9+.-]*:|/)", s, re.I):
        s = r.rstrip("/") + "/" + s.lstrip("/")
    return _sm_clean(s)


def _sourcemap_flatten(obj):
    """Flatten a v3 source map (including index-map sections) -> sources + contents."""
    out = {
        "sources": [], "sources_count": 0, "sources_truncated": False,
        "contents": [], "sources_content_count": 0, "sources_content_bytes": 0,
        "file": None, "source_root": "",
    }
    seen = set()

    def walk(m, depth):
        if not isinstance(m, dict) or depth > SOURCEMAP_MAX_DEPTH:
            return
        root = m.get("sourceRoot") if isinstance(m.get("sourceRoot"), str) else ""
        if depth == 0:
            out["file"] = _sm_clean(m.get("file"), 160) if m.get("file") else None
            out["source_root"] = _sm_clean(root, 160)
        secs = m.get("sections")
        if isinstance(secs, list):
            for sec in secs[:200]:
                if isinstance(sec, dict):
                    walk(sec.get("map"), depth + 1)
        srcs = m.get("sources")
        if not isinstance(srcs, list):
            return
        contents = m.get("sourcesContent")
        if not isinstance(contents, list):
            contents = []
        for i, s in enumerate(srcs):
            if not isinstance(s, str) or not s.strip():
                continue
            out["sources_count"] += 1
            disp = _sm_display_source(root, s)
            if disp and disp not in seen:
                seen.add(disp)
                if len(out["sources"]) < SOURCEMAP_MAX_SOURCES:
                    out["sources"].append(disp)
                else:
                    out["sources_truncated"] = True
            c = contents[i] if i < len(contents) else None
            if isinstance(c, str) and c.strip():
                out["sources_content_count"] += 1
                out["sources_content_bytes"] += len(c)
                out["contents"].append((disp or ("source[%d]" % i), c))

    walk(obj, 0)
    return out


def _sourcemap_parse_text(text):
    """Parse source map JSON text -> (info, None) or (None, reason)."""
    t = (text or "").lstrip("\ufeff \t\r\n")
    if not t.startswith("{"):
        return None, "not JSON"
    try:
        obj = json.loads(t)
    except Exception:
        return None, "invalid JSON"
    if not isinstance(obj, dict):
        return None, "not a JSON object"
    if not (isinstance(obj.get("sources"), list) or isinstance(obj.get("sections"), list)):
        return None, "no sources/sections"
    info = _sourcemap_flatten(obj)
    if info["sources_count"] <= 0 and info["sources_content_count"] <= 0:
        return None, "empty sources"
    return info, None


def _sourcemap_decode_data_uri(ref):
    """Decode a data: URI source map -> text (bounded) or None."""
    if not isinstance(ref, str) or not ref.lower().startswith("data:"):
        return None
    head, sep, data = ref.partition(",")
    if not sep:
        return None
    if ";base64" in head.lower():
        b64 = re.sub(r"\s+", "", urllib.parse.unquote(data))
        if len(b64) > (SOURCEMAP_MAX_MAP_BYTES * 4) // 3 + 8:
            return None
        pad = "=" * ((4 - len(b64) % 4) % 4)
        try:
            raw = base64.b64decode(b64 + pad, altchars=b"-_", validate=False)
        except Exception:
            return None
        if len(raw) > SOURCEMAP_MAX_MAP_BYTES:
            return None
        return decode(raw)
    try:
        text = urllib.parse.unquote(data)
    except Exception:
        return None
    if len(text) > SOURCEMAP_MAX_MAP_BYTES:
        return None
    return text


def _sourcemap_find_ref(js_url, hdrs, body):
    """Find the source map reference for a JS response -> (resolved_ref, via) or (None, None)."""
    hdrs = hdrs or {}
    for hname in ("sourcemap", "x-sourcemap"):
        hv = hdrs.get(hname)
        if isinstance(hv, str) and hv.strip():
            ref = hv.strip().strip("'\"")
            if ref.lower().startswith("data:"):
                return ref, hname
            return urllib.parse.urljoin(js_url, ref), hname
    ref = None
    for m in SOURCEMAP_DIRECTIVE_RE.finditer(body or ""):
        cand = (m.group(1) or m.group(2) or "").strip()
        if cand:
            ref = cand
    if not ref:
        return None, None
    if ref.lower().startswith("data:"):
        return ref, "comment"
    return urllib.parse.urljoin(js_url, ref), "comment"


def _sourcemap_scan_secrets(info):
    """Scan embedded sourcesContent for secret patterns -> bounded hit list (JWT redacted)."""
    hits = []
    seen = set()
    for src, content in (info.get("contents") or []):
        for name, val in scan_secrets(content):
            sval = str(val)
            is_jwt = str(name).upper() == "JWT" or sval.strip().startswith("eyJ")
            digest = hashlib.sha1(sval.encode("utf-8", "replace")).hexdigest()[:12]
            key = (name, digest, src)
            if key in seen:
                continue
            seen.add(key)
            shown = (_jwt_hint(sval) + " (redacted)") if is_jwt else sval
            hits.append({
                "name": name,
                "value": _sm_clean(shown, 300),
                "file": _sm_clean(src, 160),
                "digest": digest,
                "jwt": bool(is_jwt),
            })
            if len(hits) >= SOURCEMAP_MAX_SECRETS:
                return hits
    return hits


def _sourcemap_build_record(url, js_url, map_url, inline, via, info, map_size, map_status):
    """Build the stored record (metadata + bounded sources/secrets + findings)."""
    secrets = _sourcemap_scan_secrets(info)
    findings = []

    def add(ftype, sev, ev, ref=None):
        f = {"type": ftype, "severity": sev, "evidence": _sm_clean(ev, 280)}
        if ref:
            f["ref"] = ref
        findings.append(f)

    src_sample = ", ".join(info["sources"][:6])
    if inline:
        add("sourcemap-inline", "low",
            "inline data: source map embedded in JS | %d byte(s) | %d source(s)%s"
            % (map_size, info["sources_count"],
               (" | sample: " + src_sample) if src_sample else ""))
    else:
        add("sourcemap-exposed", "low",
            "status %d | %d byte(s) | %d source(s) | via %s%s"
            % (map_status, map_size, info["sources_count"], via or "-",
               (" | sample: " + src_sample) if src_sample else ""))
    if info["sources_content_count"]:
        cpaths = []
        for pth, _content in (info["contents"] or []):
            if pth not in cpaths:
                cpaths.append(pth)
            if len(cpaths) >= 6:
                break
        add("sourcemap-sources-content", "medium",
            "original source embedded for %d source(s) (%d byte(s))%s"
            % (info["sources_content_count"], info["sources_content_bytes"],
               (" | sample: " + ", ".join(cpaths)) if cpaths else ""))
    for h in secrets:
        if len(findings) >= SOURCEMAP_MAX_FINDINGS:
            break
        shown = h["value"]
        if len(shown) > 120:
            shown = shown[:120] + "..."
        add("sourcemap-secret", "high",
            "%s = %s in %s" % (h["name"], shown, h["file"]),
            ref="%s:%s" % (h["name"], h["digest"]))
    findings.sort(key=lambda f: (SOURCEMAP_SEV_ORDER.get(f["severity"], 5), f["type"]))
    return {
        "url": url, "js_url": js_url or "", "map_url": map_url or "",
        "inline": bool(inline), "via": via or "", "map_status": map_status,
        "map_size": map_size, "file": info.get("file"),
        "source_root": info.get("source_root") or "",
        "sources_count": info["sources_count"],
        "sources": info["sources"],
        "sources_truncated": bool(info["sources_truncated"]),
        "sources_content_count": info["sources_content_count"],
        "sources_content_bytes": info["sources_content_bytes"],
        "secrets": secrets,
        "findings": findings,
    }


def _sourcemap_audit_map(map_url, js_url, via, timeout=12, delay=0.0):
    """GET a source map URL and parse it; returns a record or None."""
    if delay:
        time.sleep(delay)
    st, _hdrs, body = http(map_url, timeout=timeout, maxbody=SOURCEMAP_MAX_MAP_BYTES)
    if st != 200 or not body or is_challenge_body(body):
        return None
    info, _err = _sourcemap_parse_text(body)
    if info is None:
        return None
    return _sourcemap_build_record(
        url=map_url, js_url=js_url, map_url=map_url, inline=False, via=via,
        info=info, map_size=len(body), map_status=st)


def _sourcemap_audit_inline(js_url, ref, via):
    """Decode an inline data: URI source map from a JS bundle -> record or None."""
    text = _sourcemap_decode_data_uri(ref)
    if text is None:
        return None
    info, _err = _sourcemap_parse_text(text)
    if info is None:
        return None
    return _sourcemap_build_record(
        url=js_url, js_url=js_url, map_url="", inline=True, via=via,
        info=info, map_size=len(text), map_status=0)


def audit_sourcemap_url(url, timeout=12, delay=0.0, guess_map=True):
    """Audit one JS or .map URL (read-only GET). Returns a record or None."""
    if not url or not url.lower().startswith(("http://", "https://")):
        return None
    path = urllib.parse.urlparse(url).path or ""
    if SOURCEMAP_MAP_EXT_RE.search(path):
        return _sourcemap_audit_map(url, "", "direct", timeout=timeout, delay=delay)
    if delay:
        time.sleep(delay)
    st, hdrs, body = http(url, timeout=timeout, maxbody=SOURCEMAP_MAX_JS_BYTES)
    if st != 200 or not body or is_challenge_body(body):
        return None
    ref, via = _sourcemap_find_ref(url, hdrs, body)
    if ref and ref.lower().startswith("data:"):
        return _sourcemap_audit_inline(url, ref, via or "inline")
    if ref:
        return _sourcemap_audit_map(ref, url, via or "comment", timeout=timeout, delay=delay)
    if not guess_map:
        return None
    ctype = (hdrs.get("content-type") or "").lower()
    looks_js = bool(SOURCEMAP_JS_EXT_RE.search(path)) or "javascript" in ctype \
        or "ecmascript" in ctype
    if not looks_js:
        return None
    clean = urllib.parse.urlparse(url)
    guessed = "%s://%s%s.map" % (clean.scheme, clean.netloc, clean.path or "/")
    return _sourcemap_audit_map(guessed, url, "guess", timeout=timeout, delay=delay)


def _sourcemap_candidates(domain, outdir, timeout=12):
    """Collect in-scope JS + direct .map candidates from urls.json and live HTML."""
    cached_js, cached_maps = [], []

    def in_scope(u):
        try:
            p = urllib.parse.urlparse(u)
        except Exception:
            return None
        if p.scheme not in ("http", "https") or not p.hostname:
            return None
        if not is_sub_of(p.hostname.lower(), domain):
            return None
        return p

    obj = _load_urls_obj(outdir)
    for key in ("js_files", "urls", "file_urls", "kw_urls", "param_urls"):
        for u in (obj.get(key) or []):
            if not isinstance(u, str):
                continue
            p = in_scope(u)
            if p is None:
                continue
            if SOURCEMAP_MAP_EXT_RE.search(p.path or ""):
                if u not in cached_maps:
                    cached_maps.append(u)
            elif SOURCEMAP_JS_EXT_RE.search(p.path or ""):
                if u not in cached_js:
                    cached_js.append(u)
    live, _stats = live_discover(domain, timeout=timeout)
    live_js = []
    for u in sorted(collect_js(live)):
        if in_scope(u) is not None and u not in live_js:
            live_js.append(u)
    out = []
    for u in cached_js + live_js + cached_maps:
        if u not in out:
            out.append(u)
    return out, {"cached_js": len(cached_js), "live_js": len(live_js),
                 "cached_maps": len(cached_maps)}


# ---------------------------------------------------------------- headers

HEADERS_MAX_COOKIES = 50
HEADERS_MAX_FINDINGS = 80
HEADERS_MAX_VALUE = 400
HEADERS_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
HEADERS_SENSITIVE_COOKIE_RE = re.compile(
    r"(?i)(?:sess|sid|token|auth|jwt|login|remember|access|refresh|csrf|xsrf|secret|passw|pwd|account|user|key)")
HEADERS_STORED = ("content-security-policy", "content-security-policy-report-only",
                  "strict-transport-security", "x-frame-options", "x-content-type-options",
                  "referrer-policy", "permissions-policy",
                  "cross-origin-opener-policy", "cross-origin-embedder-policy",
                  "cross-origin-resource-policy",
                  "cache-control", "age", "x-cache", "cf-cache-status", "vary")

# URL path fragments that usually carry per-user (session-bound) content — cached
# responses on these paths are worth flagging.
SENSITIVE_CACHE_PATHS = ("/account", "/profile", "/dashboard", "/checkout", "/cart",
                         "/order", "/admin", "/settings", "/billing", "/invoice",
                         "/wallet", "/session", "/api/", "/me", "/user")

# HTTP statuses a shared cache may store (RFC 9111 heuristically cacheable subset).
CACHEABLE_STATUSES = (200, 203, 204, 301, 302, 303, 307, 404)


def _headers_parse_csp(value):
    """Parse one CSP policy string into {directive: [sources]}; first duplicate wins."""
    pol = {}
    for part in str(value or "").split(";"):
        toks = part.strip().split()
        if not toks:
            continue
        name = toks[0].lower()
        if name in pol:
            continue
        pol[name] = toks[1:]
    return pol


def _headers_csp_source(pol):
    """Return (directive_name, sources) for the script source; (None, []) if unrestricted."""
    for name in ("script-src-elem", "script-src", "default-src"):
        if name in pol:
            return name, pol[name]
    return None, []


def _headers_policy_flags(pol):
    """Per-policy script-source flags."""
    name, src = _headers_csp_source(pol)
    low = [str(s).lower() for s in src]
    nonce = any(s.startswith("'nonce-") or s.startswith("'sha256-")
                or s.startswith("'sha384-") or s.startswith("'sha512-")
                or s == "'strict-dynamic'" for s in low)
    return {
        "directive": name,
        "nonce_or_hash": nonce,
        "unsafe_inline": ("'unsafe-inline'" in low) and not nonce,
        "unsafe_eval": "'unsafe-eval'" in low,
        "wildcard": (name is None) or any(
            s in ("*", "http:", "https:", "data:", "blob:") for s in low),
    }


def _headers_analyze_csp(policies):
    """Summarize a list of enforced CSP policy strings (already comma-split).

    Multiple CSP headers are all enforced by the browser, so a weakness is only
    surfaced when every policy allows it.
    """
    parsed = [_headers_parse_csp(p) for p in (policies or []) if str(p or "").strip()]
    out = {"present": bool(parsed), "policies": len(parsed),
           "unsafe_inline": False, "unsafe_eval": False, "wildcard": False,
           "nonce_or_hash": False, "frame_ancestors": False, "policy": ""}
    if not parsed:
        return out
    flags = [_headers_policy_flags(p) for p in parsed]
    out["nonce_or_hash"] = any(f["nonce_or_hash"] for f in flags)
    out["unsafe_inline"] = (
        any(f["unsafe_inline"] for f in flags)
        and all(f["unsafe_inline"] or f["directive"] is None for f in flags))
    out["unsafe_eval"] = (
        any(f["unsafe_eval"] for f in flags)
        and all(f["unsafe_eval"] or f["directive"] is None for f in flags))
    out["wildcard"] = any(f["wildcard"] for f in flags)
    fa = False
    for pol in parsed:
        if "frame-ancestors" in pol:
            vals = [str(v).lower() for v in pol["frame-ancestors"]]
            if vals and not any(v in ("*", "http:", "https:") for v in vals):
                fa = True
    out["frame_ancestors"] = fa
    out["policy"] = str(policies[0])[:HEADERS_MAX_VALUE]
    return out


def _headers_parse_hsts(value):
    """Parse Strict-Transport-Security -> dict (present, max_age, include_subdomains, preload)."""
    raw = str(value or "").strip()
    out = {"present": bool(raw), "max_age": None, "include_subdomains": False,
           "preload": False, "value": raw[:HEADERS_MAX_VALUE]}
    for part in raw.split(";"):
        tok = part.strip()
        if not tok:
            continue
        low = tok.lower()
        if low.startswith("max-age="):
            try:
                out["max_age"] = int(low.split("=", 1)[1].strip().strip('"'))
            except Exception:
                pass
        elif low == "includesubdomains":
            out["include_subdomains"] = True
        elif low == "preload":
            out["preload"] = True
    return out


def _headers_parse_cookie(raw):
    """Parse one Set-Cookie header into name/attributes only (the value is never stored)."""
    parts = str(raw or "").split(";")
    head = parts[0].strip()
    if not head or "=" not in head:
        return None
    name = head.split("=", 1)[0].strip()
    if not name:
        return None
    c = {"name": name[:80], "secure": False, "httponly": False, "samesite": "",
         "path": "", "domain": "", "max_age": None, "expires": "", "session": True,
         "sensitive": bool(HEADERS_SENSITIVE_COOKIE_RE.search(name)), "prefix": ""}
    for attr in parts[1:]:
        k, _sep, v = attr.strip().partition("=")
        kl = k.strip().lower()
        v = v.strip()
        if kl == "secure":
            c["secure"] = True
        elif kl == "httponly":
            c["httponly"] = True
        elif kl == "samesite":
            c["samesite"] = v.lower()[:20]
        elif kl == "path":
            c["path"] = v[:120]
        elif kl == "domain":
            c["domain"] = v[:120]
        elif kl == "max-age":
            try:
                c["max_age"] = int(v)
            except Exception:
                pass
        elif kl == "expires":
            c["expires"] = v[:60]
    c["session"] = c["max_age"] is None and not c["expires"]
    if name.startswith("__Host-"):
        c["prefix"] = "__Host-"
    elif name.startswith("__Secure-"):
        c["prefix"] = "__Secure-"
    return c


def _headers_cookie_attrs(c):
    """Compact attribute summary for logs (never includes the cookie value)."""
    bits = ["Secure" if c.get("secure") else "no-Secure",
            "HttpOnly" if c.get("httponly") else "no-HttpOnly",
            "SameSite=" + (c.get("samesite") or "missing")]
    if c.get("path"):
        bits.append("Path=" + str(c.get("path")))
    if c.get("domain"):
        bits.append("Domain=" + str(c.get("domain")))
    if c.get("session"):
        bits.append("session")
    return "; ".join(bits)


def _headers_info_disclosure(hdrs):
    """Version/banner headers worth an info finding (Server only when version-like)."""
    hdrs = hdrs or {}
    out = {}
    srv = str(hdrs.get("server") or "").strip()
    if srv and re.search(r"\d", srv):
        out["server"] = srv[:120]
    for k in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        v = str(hdrs.get(k) or "").strip()
        if v:
            out[k] = v[:120]
    return out


def _headers_get(url, timeout=12, maxbody=32 * 1024):
    """GET url -> (status, headers_lower, set_cookie_list, final_url, body_head).

    Duplicate CSP headers are joined with ', '; Set-Cookie is collected per header line
    (http() keeps only the last duplicate). Never raises for HTTP errors.

    Shares the global request governor (budget/rps) and the --scope/--exclude gate,
    honors Retry-After on 429/503, and retries transport failures up to --retries N
    times — same rules as http().
    """
    attempts = 1 + retries_configured()
    last = (0, {}, [], url, "")
    for attempt in range(attempts):
        st, hdrs, set_cookies, final_url, body, retryable = _headers_get_attempt(
            url, timeout=timeout, maxbody=maxbody)
        if st > 0 or not retryable:
            return st, hdrs, set_cookies, final_url, body
        last = (0, {}, [], final_url, body)
        if attempt < attempts - 1:
            time.sleep(_retry_backoff(attempt))
    return last


def _headers_get_attempt(url, timeout=12, maxbody=32 * 1024):
    """One GET attempt -> (status, hdrs, set_cookies, final_url, body, retryable)."""
    slot = _rate.wait()
    if slot != "ok":
        return 0, {}, [], url, "bh: request budget exhausted (--max-requests)", False
    if URL_FILTER["enabled"] and not url_allowed(url):
        _log_scope_block()
        return 0, {}, [], url, "bh: blocked by --scope/--exclude", False
    req = urllib.request.Request(url, method="GET")
    custom = _headers_apply(url)
    ua = CUSTOM_UA if (custom and CUSTOM_UA) else random.choice(UA_POOL)
    req.add_header("User-Agent", ua)
    req.add_header("Accept", "*/*")
    req.add_header("Accept-Encoding", "identity")
    req.add_header("Connection", "close")
    if custom:
        for k, v in DEFAULT_HEADERS.items():
            req.add_header(k, v)
    final_url = url
    try:
        with OPENER.open(req, timeout=timeout) as r:
            raw = r.read(maxbody)
            status = r.status
            hdr_obj = r.headers
            final_url = r.geturl() or url
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(maxbody)
        except Exception:
            raw = b""
        status = e.code
        hdr_obj = e.headers
        final_url = getattr(e, "url", None) or url
    except Exception:
        return 0, {}, [], url, "", True
    hdrs, set_cookies = {}, []
    for k, v in (hdr_obj.items() if hdr_obj else []):
        lk = str(k).lower()
        if lk == "set-cookie":
            set_cookies.append(v)
            continue
        if lk in hdrs:
            hdrs[lk] = hdrs[lk] + ", " + v
        else:
            hdrs[lk] = v
    _honor_retry_after(status, hdrs)
    return status, hdrs, set_cookies, final_url, decode(raw), False


def _headers_cache_analysis(url, hdrs, status, set_cookies):
    """Parse cache-related headers for one response and flag risky shared caching.

    Returns a JSON-safe summary dict plus a list of finding dicts. Findings are
    evidence-gated: nothing fires unless a cache indicator (Age / X-Cache /
    CF-Cache-Status / Cache-Control) or a Set-Cookie on a sensitive path is present.
    """
    hdrs = hdrs or {}
    cc = str(hdrs.get("cache-control") or "").strip()
    directives = [d.strip().lower() for d in cc.split(",") if d.strip()]
    try:
        age = int(str(hdrs.get("age") or "0").strip() or 0)
    except ValueError:
        age = 0
    x_cache = str(hdrs.get("x-cache") or "").strip()
    cf_status = str(hdrs.get("cf-cache-status") or "").strip()
    vary = str(hdrs.get("vary") or "").strip()
    try:
        path = urllib.parse.urlparse(url).path or "/"
    except Exception:
        path = "/"
    path = path.lower()
    sensitive = any(p in path for p in SENSITIVE_CACHE_PATHS)
    hit = bool(age > 0
               or re.search(r"\bhit\b", x_cache, re.I)
               or re.search(r"\bhit\b", cf_status, re.I)
               or re.search(r"\bhit\b", str(hdrs.get("x-cache-hits") or ""), re.I))
    public = "public" in directives
    restrictive = bool({"no-store", "private"} & set(directives))
    cookie_names = []
    for raw in (set_cookies or [])[:8]:
        c = _headers_parse_cookie(raw)
        if c:
            cookie_names.append(c["name"])
    cacheable = status in CACHEABLE_STATUSES

    findings = []

    def add(ftype, sev, ref, evidence):
        findings.append({"type": ftype, "severity": sev, "ref": ref,
                         "evidence": evidence})

    ind = "age=%s x-cache=%s cf-cache-status=%s" % (
        age, x_cache or "-", cf_status or "-")
    if sensitive and hit and cookie_names:
        add("cache-auth-shared", "high", "cache:auth-shared",
            "sensitive path served from a shared cache WITH Set-Cookie (%s): %s"
            % (", ".join(cookie_names), ind))
    elif sensitive and hit:
        add("cache-hit-sensitive", "medium", "cache:hit-sensitive",
            "sensitive path served from a shared cache: %s" % ind)
    elif sensitive and cookie_names and cacheable and not restrictive:
        add("cache-no-store-missing", "low", "cache:no-store-missing",
            "Set-Cookie (%s) on a sensitive path with no no-store/private "
            "(cache-control: %s)" % (", ".join(cookie_names), cc or "(absent)"))
    if public and cookie_names and not sensitive:
        add("cache-shared-private", "medium", "cache:public-cookies",
            "cache-control: public together with Set-Cookie (%s) risks caching a "
            "session-bearing response" % ", ".join(cookie_names))

    return {"cache_control": cc[:HEADERS_MAX_VALUE],
            "directives": directives[:12],
            "age": age,
            "x_cache": x_cache[:80],
            "cf_cache_status": cf_status[:80],
            "vary": vary[:HEADERS_MAX_VALUE],
            "hit": hit,
            "sensitive_path": sensitive,
            "cookies_set": cookie_names[:8],
            "findings": findings}


def _headers_build_record(url, status, hdrs, set_cookies, final_url=""):
    """Build the stored record + findings for one audited URL."""
    hdrs = hdrs or {}
    final_url = final_url or url
    scheme = (urllib.parse.urlparse(final_url).scheme
              or urllib.parse.urlparse(url).scheme or "").lower()
    csp_raw = str(hdrs.get("content-security-policy") or "").strip()
    csp_ro_raw = str(hdrs.get("content-security-policy-report-only") or "").strip()
    enforced = [x.strip() for x in csp_raw.split(",") if x.strip()]
    report_only = [x.strip() for x in csp_ro_raw.split(",") if x.strip()]
    csp = _headers_analyze_csp(enforced)
    csp["present"] = bool(enforced or report_only)
    csp["enforced"] = len(enforced)
    csp["report_only"] = len(report_only)
    csp["policy"] = str(enforced[0] if enforced else (report_only[0] if report_only else ""))[:HEADERS_MAX_VALUE]
    hsts = _headers_parse_hsts(hdrs.get("strict-transport-security"))
    info = _headers_info_disclosure(hdrs)
    cookies = []
    for raw in (set_cookies or [])[:HEADERS_MAX_COOKIES]:
        c = _headers_parse_cookie(raw)
        if c:
            cookies.append(c)

    xfo = str(hdrs.get("x-frame-options") or "").strip()
    xcto = str(hdrs.get("x-content-type-options") or "").strip()
    refpol = str(hdrs.get("referrer-policy") or "").strip()
    permpol = str(hdrs.get("permissions-policy") or "").strip()
    missing = []
    if not csp["present"]:
        missing.append("Content-Security-Policy")
    if not xfo:
        missing.append("X-Frame-Options")
    if not xcto:
        missing.append("X-Content-Type-Options")
    if not refpol:
        missing.append("Referrer-Policy")
    if scheme == "https" and not hsts["present"]:
        missing.append("Strict-Transport-Security")
    if not permpol:
        missing.append("Permissions-Policy")

    findings = []

    def add(ftype, sev, ref, evidence):
        findings.append({"type": ftype, "severity": sev, "ref": ref,
                         "evidence": evidence})

    url_ev = str(final_url)[:200]
    if not csp["present"]:
        add("header-csp-missing", "low", "header:content-security-policy",
            "no Content-Security-Policy header on %s" % url_ev)
    elif not enforced and report_only:
        add("header-csp-report-only", "info", "header:content-security-policy-report-only",
            "CSP is report-only (not enforced): %.120s" % csp_ro_raw.replace("\n", " "))
    if csp["unsafe_inline"]:
        add("header-csp-unsafe-inline", "medium", "header:csp-unsafe-inline",
            "script source allows 'unsafe-inline' (no nonce/hash/strict-dynamic): %.160s"
            % csp["policy"].replace("\n", " "))
    if csp["unsafe_eval"]:
        add("header-csp-unsafe-eval", "low", "header:csp-unsafe-eval",
            "script source allows 'unsafe-eval': %.160s" % csp["policy"].replace("\n", " "))
    if csp["wildcard"]:
        add("header-csp-wildcard", "low", "header:csp-wildcard",
            "script source uses a wildcard scheme/host or is unrestricted: %.160s"
            % csp["policy"].replace("\n", " "))
    if scheme == "https":
        if not hsts["present"]:
            add("header-hsts-missing", "low", "header:strict-transport-security",
                "no Strict-Transport-Security on HTTPS response %s" % url_ev)
        else:
            if hsts["max_age"] is not None and hsts["max_age"] < 15552000:
                add("header-hsts-short", "low", "header:hsts-max-age",
                    "HSTS max-age=%d (< 15552000 / 180 days)" % hsts["max_age"])
            if not hsts["include_subdomains"]:
                add("header-hsts-no-subdomains", "info", "header:hsts-subdomains",
                    "HSTS without includeSubDomains (max-age=%s)" % hsts["max_age"])
    if not xfo and not csp["frame_ancestors"]:
        add("header-xfo-missing", "low", "header:x-frame-options",
            "no X-Frame-Options and no CSP frame-ancestors on %s" % url_ev)
    if not xcto:
        add("header-xcto-missing", "low", "header:x-content-type-options",
            "no X-Content-Type-Options: nosniff on %s" % url_ev)
    if not refpol:
        add("header-referrer-policy-missing", "info", "header:referrer-policy",
            "no Referrer-Policy header on %s" % url_ev)
    if not permpol:
        add("header-permissions-policy-missing", "info", "header:permissions-policy",
            "no Permissions-Policy header on %s" % url_ev)
    for k in sorted(info):
        add("header-server-disclosure", "info", "header:" + k,
            "%s: %.160s" % (k, info[k]))

    for idx, c in enumerate(cookies):
        prefix = "cookie:%s#%d" % (c["name"], idx)
        sens = bool(c["sensitive"])
        if not c["secure"]:
            add("cookie-missing-secure", "medium" if sens else "low", prefix + ":secure",
                "cookie %s missing Secure%s" % (c["name"], " (sensitive name)" if sens else ""))
        if not c["httponly"]:
            add("cookie-missing-httponly", "medium" if sens else "low", prefix + ":httponly",
                "cookie %s missing HttpOnly%s" % (c["name"], " (sensitive name)" if sens else ""))
        if not c["samesite"]:
            add("cookie-samesite-missing", "low", prefix + ":samesite",
                "cookie %s missing SameSite" % c["name"])
        elif c["samesite"] == "none":
            add("cookie-samesite-none", "info", prefix + ":samesite-none",
                "cookie %s SameSite=None%s" % (c["name"], "" if c["secure"] else " without Secure"))
        if c["prefix"] == "__Host-":
            probs = []
            if not c["secure"]:
                probs.append("missing Secure")
            if c["domain"]:
                probs.append("Domain=%s" % c["domain"])
            if c["path"] != "/":
                probs.append("Path=%s" % (c["path"] or "(unset)"))
            if probs:
                add("cookie-prefix-misconfig", "low", prefix + ":prefix",
                    "__Host- cookie %s violates prefix rules: %s" % (c["name"], ", ".join(probs)))
        elif c["prefix"] == "__Secure-" and not c["secure"]:
            add("cookie-prefix-misconfig", "low", prefix + ":prefix",
                "__Secure- cookie %s missing Secure" % c["name"])

    cache = _headers_cache_analysis(final_url, hdrs, status, set_cookies)
    findings.extend(cache.pop("findings"))

    findings.sort(key=lambda f: (HEADERS_SEV_ORDER.get(f["severity"], 5), f["type"], f["ref"]))
    truncated = len(findings) > HEADERS_MAX_FINDINGS
    if truncated:
        findings = findings[:HEADERS_MAX_FINDINGS]

    stored = {}
    for k in HEADERS_STORED:
        v = str(hdrs.get(k) or "").strip()
        if v:
            stored[k] = v[:HEADERS_MAX_VALUE]
    return {
        "url": url,
        "final_url": final_url,
        "status": status,
        "scheme": scheme,
        "headers": stored,
        "missing": missing,
        "csp": csp,
        "hsts": hsts,
        "info_headers": info,
        "cookies": cookies,
        "cache": cache,
        "findings_truncated": truncated,
        "findings": findings,
    }


def audit_headers_url(url, timeout=12, delay=0.0):
    """Audit one URL's response headers/cookies (read-only GET). Returns a record or None."""
    if not url or not str(url).lower().startswith(("http://", "https://")):
        return None
    if delay:
        time.sleep(delay)
    st, hdrs, set_cookies, final_url, body = _headers_get(url, timeout=timeout)
    if st <= 0:
        return None
    if is_challenge_response(hdrs, body):
        return None
    return _headers_build_record(url, st, hdrs, set_cookies, final_url)


def _headers_candidates(domain, outdir, timeout=12, max_urls=10):
    """Collect in-scope homepage URLs: live hosts.json first, then live_discover bases."""
    domain = norm_host(domain)
    out, seen = [], set()

    def add(u):
        try:
            p = urllib.parse.urlparse(u)
        except Exception:
            return
        if p.scheme not in ("http", "https") or not p.hostname:
            return
        if not is_sub_of(p.hostname.lower(), domain):
            return
        norm = "%s://%s/" % (p.scheme, p.netloc.lower())
        if norm in seen:
            return
        seen.add(norm)
        out.append(norm)

    cached_hosts = 0
    hp = os.path.join(outdir, "hosts.json")
    hosts = _read_json_file(hp) if os.path.exists(hp) else None
    if isinstance(hosts, list):
        for h in hosts:
            if not isinstance(h, dict) or not h.get("status"):
                continue
            u = h.get("url") or (("https://%s" % h["host"]) if h.get("host") else "")
            if not u:
                continue
            before = len(out)
            add(u)
            if len(out) > before:
                cached_hosts += 1
    live_bases = 0
    try:
        live, _stats = live_discover(domain, timeout=timeout)
    except Exception:
        live = set()
    bases = set()
    for u in (live or []):
        try:
            p = urllib.parse.urlparse(u)
        except Exception:
            continue
        if p.scheme in ("http", "https") and p.hostname:
            bases.add("%s://%s/" % (p.scheme, p.netloc.lower()))
    for b in sorted(bases):
        before = len(out)
        add(b)
        if len(out) > before:
            live_bases += 1
    if not out:
        add("https://%s/" % domain)
        add("https://www.%s/" % domain)
    return out[:max(0, int(max_urls))], {"cached_hosts": cached_hosts,
                                         "live_bases": live_bases}


# --------------------------------------------------------------- redirects

REDIRECTS_STATUS = (301, 302, 303, 307, 308)
REDIRECTS_MAX_HOPS = 10
REDIRECTS_MAX_FINDINGS = 40
REDIRECTS_MAX_PROBES = 5
REDIRECTS_MAX_BODY = 64 * 1024
REDIRECTS_LONG_CHAIN = 5
REDIRECTS_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
REDIRECTS_DANGEROUS_SCHEMES = ("javascript", "data", "vbscript")
REDIRECTS_PARAM_RE = re.compile(
    r"(?i)^(?:redirect(?:_uri|_url)?|redir|return(?:_to|_url)?|next|url|uri|goto|go|"
    r"target|dest(?:ination)?|continue|callback|back|forward|link|to|out|r|u|location|view)$")
REDIRECTS_JS_ASSIGN_RE = re.compile(
    r"(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*['\"]([^'\"]{2,400})['\"]",
    re.I)
REDIRECTS_JS_CALL_RE = re.compile(
    r"location\.(?:replace|assign)\(\s*['\"]([^'\"]{2,400})['\"]\s*\)", re.I)


def _redirects_host(u):
    """Lowercase hostname of a URL string ('' on bad input)."""
    try:
        return (urllib.parse.urlparse(str(u or "")).hostname or "").lower()
    except Exception:
        return ""


def _redirects_scheme(u):
    try:
        return (urllib.parse.urlparse(str(u or "")).scheme or "").lower()
    except Exception:
        return ""


def _redirects_scope_of(url_or_host):
    """Registrable scope for a start URL/host (IPs and single labels stay exact)."""
    raw = str(url_or_host or "")
    host = _redirects_host(raw) if "://" in raw else raw.strip().lower()
    if not host:
        return ""
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host) or ":" in host or "." not in host:
        return host
    return base_domain(host)


def _redirects_related(host, scope):
    """True when host is inside scope (scope = domain / registrable base / exact host)."""
    h = str(host or "").lower().strip(".")
    s = str(scope or "").lower().strip(".")
    if not s:
        return True
    return h == s or h.endswith("." + s)


def _redirects_find_meta(body):
    """Return the first <meta http-equiv=refresh> target URL ('' when none)."""
    if not body or "<meta" not in body.lower():
        return ""
    for m in re.finditer(r"<meta\b[^>]*>", body, re.I | re.S):
        tag = m.group(0)
        if not re.search(r"http-equiv\s*=\s*['\"]?\s*refresh", tag, re.I):
            continue
        cm = re.search(r"content\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag, re.I | re.S)
        if not cm:
            continue
        content = next((g for g in cm.groups() if g is not None), "")
        um = re.search(r"url\s*=\s*['\"]?([^'\"\s;>]+)", content, re.I)
        if um and um.group(1).strip():
            return um.group(1).strip()[:300]
    return ""


def _redirects_find_js(body):
    """Return the first absolute / protocol-relative JS location redirect target."""
    if not body or "location" not in body:
        return ""
    for rx in (REDIRECTS_JS_ASSIGN_RE, REDIRECTS_JS_CALL_RE):
        for m in rx.finditer(body):
            t = (m.group(1) or "").strip()
            if t.startswith(("http://", "https://", "//")):
                return t[:300]
    return ""


def _redirects_param_names(url):
    """Query parameter names worth probing for open redirect (redirect-ish name or URL-ish value)."""
    try:
        q = urllib.parse.urlsplit(str(url or "")).query
        pairs = urllib.parse.parse_qsl(q, keep_blank_values=True)
    except Exception:
        return []
    out = []
    for k, v in pairs:
        if not k or k in out:
            continue
        lk = k.lower()
        val = (v or "").strip().lower()
        if REDIRECTS_PARAM_RE.match(lk) or val.startswith(("http://", "https://", "/", "//")):
            out.append(k)
        if len(out) >= REDIRECTS_MAX_PROBES:
            break
    return out


def _redirects_trace(url, timeout=12, max_hops=REDIRECTS_MAX_HOPS, delay=0.0, scope=""):
    """Follow a redirect chain hop-by-hop (no auto-follow, never leaves scope).

    Returns (chain, loop, truncated, stopped, body). chain entries are dicts with
    url/status/location/resolved; the last entry is the final response or the
    redirect that stopped the walk (external/loop/max-hops/non-http/challenge/error).
    body is the final non-redirect response body ('' otherwise).
    """
    cur = url
    visited = {url}
    chain = []
    final_body = ""
    hops = 0
    loop = truncated = False
    stopped = ""
    max_hops = max(1, int(max_hops or REDIRECTS_MAX_HOPS))
    while True:
        if delay:
            time.sleep(delay)
        st, hdrs, body = http(cur, timeout=timeout, follow_redirects=False,
                              maxbody=REDIRECTS_MAX_BODY)
        if st == 0:
            if not chain:
                return None, False, False, "error", ""
            stopped = "error"
            break
        if is_challenge_response(hdrs, body):
            if not chain:
                return None, False, False, "challenge", ""
            chain.append({"url": cur, "status": st, "location": "", "resolved": ""})
            stopped = "challenge"
            break
        loc = (hdrs.get("location") or "").strip()
        entry = {"url": cur, "status": st, "location": loc[:300], "resolved": ""}
        if st not in REDIRECTS_STATUS or not loc:
            chain.append(entry)
            final_body = body or ""
            break
        resolved = urllib.parse.urljoin(cur, loc)
        rp = urllib.parse.urlparse(resolved)
        rscheme = (rp.scheme or "").lower()
        rhost = (rp.hostname or "").lower()
        if rscheme not in ("http", "https") or not rhost:
            entry["resolved"] = resolved[:500]
            chain.append(entry)
            stopped = "non-http"
            break
        entry["resolved"] = resolved[:500]
        chain.append(entry)
        hops += 1
        if scope and not _redirects_related(rhost, scope):
            stopped = "external"
            break
        if resolved in visited:
            loop = True
            stopped = "loop"
            break
        if hops >= max_hops:
            truncated = True
            stopped = "max-hops"
            break
        visited.add(resolved)
        cur = resolved
    return chain, loop, truncated, stopped, final_body


def _redirects_probe_open(url, param, timeout=12, delay=0.0):
    """Replace one query param with a neutral reserved-domain URL and check for reflection.

    The probe target lives in the reserved .example TLD and is never requested
    (redirects are not followed); only the Location header / meta / JS target is inspected.
    """
    token = "bhro%06x" % random.getrandbits(24)
    host = token + ".example"
    payload = "https://" + host + "/"
    try:
        sp = urllib.parse.urlsplit(str(url or ""))
        pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
        new_pairs = [(k, payload if k == param else v) for k, v in pairs]
        nq = urllib.parse.urlencode(new_pairs, doseq=True)
        probe_url = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", nq, ""))
    except Exception:
        return None
    if delay:
        time.sleep(delay)
    st, hdrs, body = http(probe_url, timeout=timeout, follow_redirects=False,
                          maxbody=REDIRECTS_MAX_BODY)
    if st == 0:
        return None
    loc = (hdrs.get("location") or "").strip()
    resolved = urllib.parse.urljoin(probe_url, loc) if loc else ""
    rhost = _redirects_host(resolved) if resolved else ""
    open_ = False
    where = ""
    if loc and (rhost == host or host in loc):
        open_ = True
        where = "Location: " + loc[:200]
    elif st < 400 and body and host in body:
        meta = _redirects_find_meta(body)
        js = _redirects_find_js(body)
        cand = meta or js
        if cand and host in cand:
            open_ = True
            where = ("meta refresh" if meta else "JS redirect") + " -> " + cand[:200]
    return {"param": param, "payload": payload, "status": st,
            "location": loc[:300], "open": open_, "evidence": where}


def _redirects_build_record(url, chain, loop=False, truncated=False, stopped="",
                            meta_refresh="", js_redirect="", probes=None,
                            scope_domain=None):
    """Build the stored record + findings for one traced redirect chain."""
    chain = [c for c in (chain or []) if isinstance(c, dict)]
    probes = [p for p in (probes or []) if isinstance(p, dict)]
    start = chain[0].get("url") if chain else url
    start = start or url
    final_url = (chain[-1].get("url") if chain else url) or url
    final_status = chain[-1].get("status", 0) if chain else 0
    hops = sum(1 for c in chain if c.get("status") in REDIRECTS_STATUS and c.get("location"))
    scope = str(scope_domain or _redirects_scope_of(start) or "").lower()
    findings = []

    def add(ftype, sev, ref, evidence):
        findings.append({"type": ftype, "severity": sev, "ref": ref,
                         "evidence": evidence})

    for idx, c in enumerate(chain):
        st = c.get("status")
        loc = c.get("location") or ""
        resolved = c.get("resolved") or ""
        if not (st in REDIRECTS_STATUS and loc):
            continue
        scheme = _redirects_scheme(resolved)
        if scheme in ("http", "https"):
            res_host = _redirects_host(resolved)
            if _redirects_scheme(c.get("url")) == "https" and scheme == "http":
                add("redirect-downgrade", "medium", "redirect:hop:%d:downgrade" % idx,
                    "hop %d: HTTPS -> HTTP (%s)" % (idx, resolved[:220]))
            if res_host and scope and not _redirects_related(res_host, scope):
                add("redirect-external", "info", "redirect:hop:%d:external" % idx,
                    "hop %d: %s -> external host %s (%s)" % (
                        idx, _redirects_host(c.get("url")) or "?", res_host, resolved[:180]))
        elif scheme in REDIRECTS_DANGEROUS_SCHEMES:
            add("redirect-to-non-http", "low", "redirect:hop:%d:non-http" % idx,
                "hop %d: Location uses %s: scheme (%s)" % (idx, scheme, loc[:120]))
    if loop:
        add("redirect-loop", "low", "redirect:chain:loop",
            "redirect loop detected after %d hop(s) at %s" % (hops, final_url[:200]))
    if hops > REDIRECTS_LONG_CHAIN:
        add("redirect-chain-long", "low", "redirect:chain:long",
            "%d redirect hops before the final response" % hops)
    if truncated:
        add("redirect-chain-truncated", "low", "redirect:chain:truncated",
            "still redirecting after %d hop(s) (max-hops reached)" % hops)
    if meta_refresh:
        add("redirect-meta-refresh", "low", "redirect:meta-refresh",
            "HTML meta refresh -> %s" % str(meta_refresh)[:200])
    js_target = ""
    if js_redirect:
        js_target = urllib.parse.urljoin(final_url, str(js_redirect))
        jh = _redirects_host(js_target)
        if jh and scope and not _redirects_related(jh, scope):
            add("redirect-js-redirect", "low", "redirect:js-redirect",
                "client-side JS redirect to external host %s (%s)" % (
                    jh, str(js_redirect)[:160]))
    for p in probes:
        if p.get("open"):
            add("redirect-open-param", "high", "redirect:param:%s" % p.get("param"),
                "param=%s redirected to untrusted target: %s" % (
                    p.get("param"), (p.get("evidence") or p.get("location") or "-")[:200]))
    findings.sort(key=lambda f: (REDIRECTS_SEV_ORDER.get(f["severity"], 5),
                                 f["type"], f["ref"]))
    truncated_f = len(findings) > REDIRECTS_MAX_FINDINGS
    if truncated_f:
        findings = findings[:REDIRECTS_MAX_FINDINGS]
    return {
        "url": url,
        "final_url": final_url,
        "final_status": final_status,
        "hops": hops,
        "redirected": hops > 0,
        "loop": bool(loop),
        "truncated": bool(truncated),
        "stopped": stopped or "",
        "chain": chain,
        "probes": probes,
        "meta_refresh": meta_refresh or "",
        "js_redirect": js_target or str(js_redirect or ""),
        "findings_truncated": truncated_f,
        "findings": findings,
    }


def audit_redirects_url(url, timeout=12, delay=0.0, max_hops=REDIRECTS_MAX_HOPS,
                        probe_open=True, scope_domain=None):
    """Trace one URL's redirect chain (read-only GET) and return a record or None."""
    if not url or not str(url).lower().startswith(("http://", "https://")):
        return None
    scope = (scope_domain or _redirects_scope_of(url) or "").lower()
    chain, loop, truncated, stopped, body = _redirects_trace(
        url, timeout=timeout, max_hops=max_hops, delay=delay, scope=scope)
    if chain is None:
        return None
    meta = ""
    js = ""
    final = chain[-1] if chain else {}
    if stopped == "" and final.get("status") == 200 and body:
        meta = _redirects_find_meta(body)
        js = _redirects_find_js(body)
    probes = []
    if probe_open:
        for name in _redirects_param_names(url):
            try:
                p = _redirects_probe_open(url, name, timeout=timeout, delay=delay)
            except Exception:
                p = None
            if p:
                probes.append(p)
    return _redirects_build_record(
        url, chain, loop=loop, truncated=truncated, stopped=stopped,
        meta_refresh=meta, js_redirect=js, probes=probes, scope_domain=scope)


def _redirects_candidates(domain, outdir, timeout=12, max_urls=10):
    """Collect in-scope candidate URLs: cached urls.json -> hosts.json -> live discovery."""
    domain = norm_host(domain)
    out, seen = [], set()
    stats = {"cached": 0, "hosts": 0, "live": 0}
    limit = max(0, int(max_urls))

    def add(u, bucket):
        u = (u or "").strip()
        if not u or u in seen or not u.lower().startswith(("http://", "https://")):
            return False
        if STATIC_ASSET_RE.search(u):
            return False
        h = _redirects_host(u)
        if not h or not is_sub_of(h, domain):
            return False
        seen.add(u)
        out.append(u)
        if bucket:
            stats[bucket] = stats.get(bucket, 0) + 1
        return True

    obj = _load_urls_obj(outdir)
    for key in ("param_urls", "kw_urls", "urls"):
        for u in (obj.get(key) or []):
            add(u, "cached")
            if len(out) >= limit:
                break
        if len(out) >= limit:
            break
    if len(out) < limit:
        hp = os.path.join(outdir, "hosts.json")
        hosts = _read_json_file(hp) if os.path.exists(hp) else None
        if isinstance(hosts, list):
            for h in hosts:
                if not isinstance(h, dict) or not h.get("status"):
                    continue
                u = h.get("url") or (("https://%s/" % h["host"]) if h.get("host") else "")
                add(u, "hosts")
                if len(out) >= limit:
                    break
    if len(out) < limit:
        try:
            live, _stats = live_discover(domain, timeout=timeout)
        except Exception:
            live = set()
        for u in sorted(live or []):
            add(u, "live")
            if len(out) >= limit:
                break
    if not out:
        add("https://%s/" % domain, "live")
        add("https://www.%s/" % domain, "live")
    return out[:limit], stats


# ------------------------------------------------------- sensitive exposure

EXPOSURE_MAX_BODY = 512 * 1024
EXPOSURE_MAX_FINDINGS = 60
EXPOSURE_SNIPPET = 140
WELLKNOWN_MAX_BODY = 512 * 1024
WELLKNOWN_MAX_FINDINGS = 60
EXPOSURE_SENSITIVE_KEY_RE = re.compile(
    r"(?im)^\s*[A-Za-z0-9_.\-]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API[_-]?KEY|"
    r"PRIVATE[_-]?KEY|CREDENTIAL|ACCESS[_-]?KEY)[A-Za-z0-9_.\-]*\s*=")
WELLKNOWN_ROBOT_KEYWORDS = (
    "admin", "backup", "internal", "staging", "stage", "private", "config",
    ".git", ".env", ".svn", "wp-admin", "console", "manager", "actuator",
    "debug", "phpmyadmin", "upload", "secret", "old", "test", "db", "sql")


def _exposure_is_env(body, ctype=""):
    """True for a real .env: several KEY=value lines, not an HTML/JSON page."""
    lines = [l.strip() for l in (body or "").splitlines()
             if l.strip() and not l.strip().startswith("#")]
    if len(lines) < 2:
        return False
    kv = [l for l in lines if re.match(r"^[A-Za-z_][A-Za-z0-9_.\-]*\s*=\s*\S", l)]
    return len(kv) >= 2 and len(kv) * 2 >= len(lines)


def _exposure_is_git_head(body, ctype=""):
    b = (body or "").strip()
    return bool(re.match(r"(?m)^ref:\s*refs/(heads|remotes)/", b)) or \
        bool(re.match(r"^[0-9a-f]{40}$", b))


def _exposure_is_git_config(body, ctype=""):
    low = (body or "").lower()
    return "[core]" in low or "[remote \"" in low or "[remote '" in low


def _exposure_is_svn(body, ctype=""):
    b = body or ""
    if "<?xml" in b[:400] and "<svn" in b:
        return True
    first = (b.strip().splitlines() or [""])[0].strip()
    return bool(re.match(r"^\d{1,3}$", first)) and "dir" in b[:400].lower()


def _exposure_is_package_json(body, ctype=""):
    try:
        obj = json.loads(body or "")
    except Exception:
        return False
    return isinstance(obj, dict) and any(
        k in obj for k in ("name", "scripts", "dependencies", "devDependencies"))


def _exposure_is_composer_json(body, ctype=""):
    try:
        obj = json.loads(body or "")
    except Exception:
        return False
    return isinstance(obj, dict) and any(k in obj for k in ("require", "name", "autoload"))


def _exposure_is_phpinfo(body, ctype=""):
    low = (body or "").lower()
    return "phpinfo()" in low or ("<title>phpinfo" in low) or \
        ("php version" in low and "configuration" in low and "php.ini" in low)


def _exposure_is_actuator(body, ctype=""):
    try:
        obj = json.loads(body or "")
    except Exception:
        return False
    return isinstance(obj, dict) and any(
        k in obj for k in ("_links", "status", "components", "propertySources",
                           "activeProfiles", "contexts"))


def _exposure_is_server_status(body, ctype=""):
    low = (body or "").lower()
    return "apache server status" in low or ("server uptime" in low and "cpu usage" in low)


def _exposure_is_server_info(body, ctype=""):
    low = (body or "").lower()
    return "tomcat" in low and ("jvm" in low or "connector" in low or "server status" in low)


def _exposure_is_prometheus(body, ctype=""):
    return bool(re.search(r"(?m)^# HELP ", body or "")) or \
        bool(re.search(r"(?m)^# TYPE ", body or ""))


def _exposure_is_pprof(body, ctype=""):
    low = (body or "").lower()
    return bool(re.search(r"(?m)^goroutine profile:", body or "")) or \
        ("pprof" in low and "goroutine" in low)


def _exposure_is_backup_text(body, ctype=""):
    low = (body or "").lower()
    markers = ("<?php", "<%", "<html", "<!doctype", "function ", "class ",
               "def ", "import ", "package ", "#include", "module.exports",
               "require(", "require ", "from ")
    return len(body or "") >= 40 and any(m in low for m in markers)


def _exposure_is_sql_dump(body, ctype=""):
    up = (body or "").upper()
    return any(m in up for m in ("CREATE TABLE", "INSERT INTO", "DROP TABLE",
                                 "PRIMARY KEY", "-- MySQL dump"))


def _exposure_is_zip(body, ctype=""):
    if "zip" in (ctype or "").lower():
        return True
    return (body or "").startswith("PK")


_EXPOSURE_VALIDATORS = {
    "env": _exposure_is_env,
    "git_head": _exposure_is_git_head,
    "git_config": _exposure_is_git_config,
    "svn": _exposure_is_svn,
    "package_json": _exposure_is_package_json,
    "composer_json": _exposure_is_composer_json,
    "phpinfo": _exposure_is_phpinfo,
    "actuator": _exposure_is_actuator,
    "server_status": _exposure_is_server_status,
    "server_info": _exposure_is_server_info,
    "prometheus": _exposure_is_prometheus,
    "pprof": _exposure_is_pprof,
    "backup_text": _exposure_is_backup_text,
    "sql_dump": _exposure_is_sql_dump,
    "zip": _exposure_is_zip,
}

# (path, finding-type-suffix, severity, validator, baseline-check?)
EXPOSURE_PATHS = (
    (".env", "env-file", "high", "env", False),
    (".env.local", "env-file", "high", "env", False),
    (".env.production", "env-file", "high", "env", False),
    (".git/HEAD", "git-repo", "high", "git_head", False),
    (".git/config", "git-repo", "medium", "git_config", False),
    (".svn/entries", "svn-metadata", "medium", "svn", False),
    ("package.json", "dependency-file", "medium", "package_json", False),
    ("composer.json", "dependency-file", "medium", "composer_json", False),
    ("phpinfo.php", "phpinfo", "medium", "phpinfo", False),
    ("info.php", "phpinfo", "medium", "phpinfo", False),
    ("actuator", "actuator", "medium", "actuator", False),
    ("actuator/health", "actuator", "info", "actuator", False),
    ("actuator/env", "actuator-env", "high", "actuator", False),
    ("actuator/mappings", "actuator", "medium", "actuator", False),
    ("server-status", "server-status", "low", "server_status", False),
    ("server-info", "server-info", "low", "server_info", False),
    ("metrics", "metrics", "low", "prometheus", False),
    ("debug/pprof/", "pprof", "medium", "pprof", False),
    ("index.php.bak", "backup-file", "high", "backup_text", True),
    ("index.bak", "backup-file", "medium", "backup_text", True),
    ("backup.sql", "backup-file", "high", "sql_dump", True),
    ("dump.sql", "backup-file", "high", "sql_dump", True),
    ("www.zip", "backup-file", "high", "zip", True),
    ("site.zip", "backup-file", "high", "zip", True),
)

# (path, analysis-kind, validator)
WELLKNOWN_TARGETS = (
    ("robots.txt", "robots", "_wk_val_robots"),
    ("sitemap.xml", "sitemap", "_wk_val_sitemap"),
    (".well-known/security.txt", "security_txt", "_wk_val_security"),
    (".well-known/change-password", "change_password", "_wk_val_changepw"),
    ("host-meta", "host_meta", "_wk_val_hostmeta"),
    (".well-known/assetlinks.json", "assetlinks", "_wk_val_assetlinks"),
    ("apple-app-site-association", "aasa", "_wk_val_aasa"),
    (".well-known/apple-app-site-association", "aasa", "_wk_val_aasa"),
    ("manifest.json", "manifest", "_wk_val_manifest"),
)


def _wk_val_robots(body, ctype=""):
    return "user-agent" in (body or "").lower()


def _wk_val_sitemap(body, ctype=""):
    low = (body or "").lower()
    return "<urlset" in low or "<sitemapindex" in low


def _wk_val_security(body, ctype=""):
    low = (body or "").lower()
    return "contact:" in low or "expires:" in low or (body or "").lstrip().startswith("#")


def _wk_val_changepw(body, ctype=""):
    low = (body or "").lower()
    return "type=\"password\"" in low or "type='password'" in low or \
        "name=\"password\"" in low or "change password" in low or \
        "new password" in low


def _wk_val_hostmeta(body, ctype=""):
    low = (body or "").lower()
    return "<xrd" in low or "<link" in low or "webfinger" in low


def _wk_val_assetlinks(body, ctype=""):
    try:
        obj = json.loads(body or "")
    except Exception:
        return False
    return isinstance(obj, list) and any(
        isinstance(x, dict) and x.get("relation") for x in obj)


def _wk_val_aasa(body, ctype=""):
    low = (body or "").lower()
    if "applinks" in low or "webcredentials" in low or "continue" in low:
        return True
    try:
        obj = json.loads(body or "")
    except Exception:
        return False
    return isinstance(obj, dict) and any(
        k in obj for k in ("applinks", "webcredentials", "activitycontinuation"))


def _wk_val_manifest(body, ctype=""):
    try:
        obj = json.loads(body or "")
    except Exception:
        return False
    return isinstance(obj, dict) and any(
        k in obj for k in ("name", "short_name", "icons", "start_url"))


_WELLKNOWN_VALIDATORS = {
    "_wk_val_robots": _wk_val_robots,
    "_wk_val_sitemap": _wk_val_sitemap,
    "_wk_val_security": _wk_val_security,
    "_wk_val_changepw": _wk_val_changepw,
    "_wk_val_hostmeta": _wk_val_hostmeta,
    "_wk_val_assetlinks": _wk_val_assetlinks,
    "_wk_val_aasa": _wk_val_aasa,
    "_wk_val_manifest": _wk_val_manifest,
}


def _wellknown_analyze(kind, path, url, body, ctype, base_host):
    """Analyze one well-known/config file -> (findings, detail). Content-validated."""
    findings = []
    detail = ""
    b = body or ""
    low = b.lower()

    def add(ftype, sev, evidence):
        findings.append({"type": ftype, "severity": sev, "ref": path,
                         "evidence": evidence[:300]})

    if kind == "robots":
        disallows = [m.strip() for m in re.findall(r"(?im)^\s*disallow\s*:\s*(\S*)", b)]
        sitemaps = [m.strip() for m in re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", b)]
        real = [d for d in disallows if d]
        sens = [d for d in real if d != "/" and
                any(k in d.lower() for k in WELLKNOWN_ROBOT_KEYWORDS)]
        detail = "%d disallow rule(s), %d sitemap ref(s)" % (len(real), len(sitemaps))
        if sens:
            add("wellknown-robots-sensitive-path", "low",
                "robots.txt disallows sensitive path(s): %s" % ", ".join(sens[:5]))
        if real == ["/"]:
            add("wellknown-robots-all-disallow", "info",
                "robots.txt disallows everything (Disallow: /)")
    elif kind == "sitemap":
        locs = [m.strip() for m in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", b, re.I)]
        detail = "%d URL(s)" % len(locs)
        http_locs = [l for l in locs if l.lower().startswith("http://")]
        if http_locs:
            add("wellknown-sitemap-http", "low",
                "%d sitemap URL(s) use plain http: %s" % (len(http_locs), http_locs[0][:120]))
        ext = []
        for l in locs[:500]:
            try:
                h = (urllib.parse.urlparse(l).hostname or "").lower()
            except Exception:
                continue
            if h and base_host and not is_sub_of(h, base_host):
                ext.append(h)
        if ext:
            uniq = sorted(set(ext))
            add("wellknown-sitemap-external", "info",
                "sitemap references off-host URL(s): %s" % ", ".join(uniq[:4]))
    elif kind == "security_txt":
        contacts = [m.strip() for m in re.findall(r"(?im)^contact\s*:\s*(\S+)", b)]
        expires = [m.strip() for m in re.findall(r"(?im)^expires\s*:\s*(\S+)", b)]
        detail = "%d contact(s)%s" % (
            len(contacts), (", expires " + expires[0][:30]) if expires else "")
        add("wellknown-security-txt", "info",
            "security.txt present (%d contact(s))" % len(contacts))
        if not contacts:
            add("wellknown-security-txt-no-contact", "low",
                "security.txt has no Contact: field")
        if expires:
            try:
                exp = datetime.strptime(expires[0][:19], "%Y-%m-%dT%H:%M:%S")
                if exp < datetime.now():
                    add("wellknown-security-txt-expired", "low",
                        "security.txt expired on %s" % expires[0][:30])
            except Exception:
                pass
    elif kind == "change_password":
        detail = "reachable"
        add("wellknown-change-password", "info",
            "change-password endpoint reachable at %s" % url[:160])
    elif kind == "host_meta":
        detail = "XRD host-meta document"
        add("wellknown-host-meta", "info",
            "host-meta (webfinger) document exposed at %s" % url[:160])
    elif kind == "assetlinks":
        try:
            obj = json.loads(b)
        except Exception:
            obj = []
        pkgs = sorted({str(x.get("package_name")) for x in obj
                       if isinstance(x, dict) and x.get("package_name")})
        detail = "%d statement(s)" % len(obj)
        add("wellknown-assetlinks", "info",
            "assetlinks.json exposes Android app link statements%s" % (
                (": " + ", ".join(pkgs[:3])) if pkgs else ""))
    elif kind == "aasa":
        detail = "apple-app-site-association"
        add("wellknown-aasa", "info",
            "apple-app-site-association exposes iOS app link mappings")
    elif kind == "manifest":
        try:
            obj = json.loads(b)
        except Exception:
            obj = {}
        detail = "name=%s" % str(obj.get("name") or obj.get("short_name") or "?")[:60]
        add("wellknown-manifest", "info",
            "web app manifest exposed (%s)" % detail)
    return findings, detail


def _probe_origin_bases(domain, outdir, timeout=12, max_urls=10):
    """Collect scheme://host/ base origins: cached hosts.json first, then live bases."""
    return _headers_candidates(domain, outdir, timeout=timeout, max_urls=max_urls)


def _url_origin(u):
    try:
        p = urllib.parse.urlparse(str(u or ""))
    except Exception:
        return ""
    if p.scheme not in ("http", "https") or not p.hostname:
        return ""
    return "%s://%s/" % (p.scheme, p.netloc.lower())


def _run_probe_tasks(tasks, worker, threads, delay, label):
    """Run worker(task) concurrently with optional min-delay throttle -> list of results."""
    results = []
    throttle_lock = threading.Lock()
    next_slot = [0.0]

    def throttle():
        if delay <= 0:
            return
        with throttle_lock:
            now = time.time()
            wait = max(0.0, next_slot[0] - now)
            next_slot[0] = max(now, next_slot[0]) + delay
        if wait > 0:
            time.sleep(wait)

    def run_one(task):
        throttle()
        try:
            return worker(task)
        except Exception:
            return None

    prog = Progress(len(tasks), label)
    with ThreadPoolExecutor(max_workers=max(1, int(threads))) as ex:
        futs = [ex.submit(run_one, t) for t in tasks]
        for fut in as_completed(futs):
            prog.update()
            try:
                r = fut.result()
            except Exception:
                r = None
            if r:
                results.append(r)
    prog.clear()
    return results


def _exposure_build_hit(base, path, ftype, sev, st, body, ctype):
    """Build one exposure hit record + finding (content already validated)."""
    snippet = re.sub(r"\s+", " ", str(body or ""))[:EXPOSURE_SNIPPET]
    if ftype == "env-file" and EXPOSURE_SENSITIVE_KEY_RE.search(body or ""):
        sev = "critical"
    hit = {
        "path": path,
        "url": urllib.parse.urljoin(base, path),
        "status": st,
        "len": len(body or ""),
        "ctype": (ctype or "")[:80],
        "severity": sev,
        "type": "exposure-" + ftype,
        "snippet": snippet,
    }
    finding = {
        "type": "exposure-" + ftype,
        "severity": sev,
        "ref": path,
        "evidence": "GET /%s -> %d, %dB, %s | %s" % (
            path, st, hit["len"], hit["ctype"] or "-", snippet),
    }
    return hit, finding


def audit_exposure_bases(bases, timeout=12, delay=0.0, threads=25, baseline_cache=None):
    """Probe sensitive paths on each base origin (read-only GET, content-validated).

    Returns a list of per-base records: {base, checked, hits, findings, blocked}.
    """
    baseline_cache = baseline_cache if baseline_cache is not None else {}
    tasks = [(base, ent) for base in bases for ent in EXPOSURE_PATHS]
    for base in bases:
        if base in baseline_cache:
            continue
        try:
            baseline_cache[base] = soft404_len(base, timeout=timeout)
        except Exception:
            baseline_cache[base] = (0, 0, False)

    def worker(task):
        base, ent = task
        path, ftype, sev, vkey, base_check = ent
        url = urllib.parse.urljoin(base, path)
        st, hdrs, body = http(url, timeout=timeout, maxbody=EXPOSURE_MAX_BODY)
        if st == 0:
            return None
        if is_challenge_response(hdrs, body):
            return {"base": base, "challenge": True}
        if st >= 400 or st in (404, 410):
            return None
        val = _EXPOSURE_VALIDATORS.get(vkey)
        if not val or not val(body or "", hdrs.get("content-type", "")):
            return None
        bst, blen, _chal = baseline_cache.get(base) or (0, 0, False)
        if base_check and st == bst and abs(len(body or "") - blen) < 60:
            return None
        hit, finding = _exposure_build_hit(
            base, path, ftype, sev, st, body, hdrs.get("content-type", ""))
        return {"base": base, "hit": hit, "finding": finding}

    raw = _run_probe_tasks(tasks, worker, threads, delay, "checking exposure")
    by_base = {}
    blocked = set()
    for r in raw:
        if not isinstance(r, dict):
            continue
        if r.get("challenge"):
            blocked.add(r.get("base"))
            continue
        rec = by_base.setdefault(r["base"], {"base": r["base"], "hits": [],
                                             "findings": []})
        rec["hits"].append(r["hit"])
        rec["findings"].append(r["finding"])
    records = []
    for base in bases:
        rec = by_base.get(base) or {"base": base, "hits": [], "findings": []}
        rec["checked"] = len(EXPOSURE_PATHS)
        rec["blocked"] = base in blocked
        rec["findings"] = rec["findings"][:EXPOSURE_MAX_FINDINGS]
        records.append(rec)
    return records


def audit_wellknown_bases(bases, timeout=12, delay=0.0, threads=25, baseline_cache=None):
    """Probe well-known/config files on each base origin (read-only GET).

    Returns a list of per-base records: {base, checked, found, findings, blocked}.
    """
    baseline_cache = baseline_cache if baseline_cache is not None else {}
    tasks = [(base, ent) for base in bases for ent in WELLKNOWN_TARGETS]
    for base in bases:
        if base in baseline_cache:
            continue
        try:
            baseline_cache[base] = soft404_len(base, timeout=timeout)
        except Exception:
            baseline_cache[base] = (0, 0, False)

    def worker(task):
        base, ent = task
        path, kind, vkey = ent
        # dedupe dual-path targets (AASA): first hit per (base, kind) wins
        url = urllib.parse.urljoin(base, path)
        st, hdrs, body = http(url, timeout=timeout, maxbody=WELLKNOWN_MAX_BODY)
        if st == 0:
            return None
        if is_challenge_response(hdrs, body):
            return {"base": base, "challenge": True}
        if st >= 400:
            return None
        val = _WELLKNOWN_VALIDATORS.get(vkey)
        if not val or not val(body or "", hdrs.get("content-type", "")):
            return None
        bst, blen, _chal = baseline_cache.get(base) or (0, 0, False)
        if st == bst and abs(len(body or "") - blen) < 60:
            return None
        base_host = ""
        try:
            base_host = (urllib.parse.urlparse(base).hostname or "").lower()
        except Exception:
            pass
        findings, detail = _wellknown_analyze(
            kind, path, url, body, hdrs.get("content-type", ""), base_host)
        found = {
            "path": path,
            "url": url,
            "status": st,
            "len": len(body or ""),
            "ctype": (hdrs.get("content-type") or "")[:80],
            "kind": kind,
            "detail": detail,
        }
        return {"base": base, "kind": kind, "found": found, "findings": findings}

    raw = _run_probe_tasks(tasks, worker, threads, delay, "checking well-known")
    by_base = {}
    blocked = set()
    seen_kinds = set()
    for r in raw:
        if not isinstance(r, dict):
            continue
        if r.get("challenge"):
            blocked.add(r.get("base"))
            continue
        key = (r["base"], r["kind"])
        if key in seen_kinds:
            continue
        seen_kinds.add(key)
        rec = by_base.setdefault(r["base"], {"base": r["base"], "found": [],
                                             "findings": []})
        rec["found"].append(r["found"])
        rec["findings"].extend(r["findings"])
    records = []
    for base in bases:
        rec = by_base.get(base) or {"base": base, "found": [], "findings": []}
        rec["checked"] = len(WELLKNOWN_TARGETS)
        rec["blocked"] = base in blocked
        rec["findings"] = rec["findings"][:WELLKNOWN_MAX_FINDINGS]
        records.append(rec)
    return records


# ------------------------------------------------- v1.19 active modules

def _digest_text(text):
    return hashlib.sha1((text or "").encode("utf-8", "replace")).hexdigest()[:12]


def _text_similarity(a, b, limit=6000):
    """Cheap normalized text similarity in [0, 1] for short response bodies."""
    a = re.sub(r"\s+", " ", str(a or ""))[:limit].strip().lower()
    b = re.sub(r"\s+", " ", str(b or ""))[:limit].strip().lower()
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return round(difflib.SequenceMatcher(None, a, b).ratio(), 3)


def _json_top_keys(body, max_keys=25):
    try:
        obj = json.loads(body or "")
    except Exception:
        return []
    if isinstance(obj, dict):
        return sorted(str(k) for k in obj.keys())[:max_keys]
    if isinstance(obj, list):
        if obj and isinstance(obj[0], dict):
            return ["[]"] + sorted(str(k) for k in obj[0].keys())[:max_keys - 1]
        return ["[]"]
    return []


def _resp_summary(status, hdrs, body):
    hdrs = hdrs or {}
    return {
        "status": int(status or 0),
        "len": len(body or ""),
        "hash": _digest_text(body),
        "ctype": str(hdrs.get("content-type") or "")[:80],
    }


def _redact_evidence_text(text, limit=160):
    t = re.sub(r"\s+", " ", str(text or ""))
    t = re.sub(r"(?i)((?:password|passwd|secret|token|api[_-]?key|authorization)"
               r"\s*[=:]\s*)(\S+)", r"\1<redacted>", t)
    t = re.sub(r"\b[A-Za-z0-9_\-]{32,}\b", "<redacted>", t)
    return t[:limit]


# ---------------------------------------------------------- api-probe (v1.19)

API_PROBE_MAX_BODY = 64 * 1024
API_PROBE_MAX_ENDPOINTS = 25
API_PROBE_HIGH_RE = re.compile(
    r"(?i)(?:admin|internal|export|backup|token|secret|password|passwd|config|"
    r"billing|invoice|debug|credential|private|audit|role|permission)")


def api_probe_build_url(base_url, path, parameters=None):
    """Build a safe read-only probe URL from an OpenAPI base_url + path/params."""
    base = str(base_url or "").rstrip("/")
    p = "/" + str(path or "").lstrip("/")

    def sub_param(m):
        name = m.group(1).lower()
        return "1" if re.search(r"(?:id|num|index|page|count|limit)", name) else "bhprobe"

    p = re.sub(r"\{([^}/]+)\}", sub_param, p)
    url = urllib.parse.urljoin(base + "/", p.lstrip("/")) if base else p
    q = []
    for prm in (parameters or []):
        if not isinstance(prm, dict) or str(prm.get("in") or "") != "query":
            continue
        if not prm.get("required"):
            continue
        name = str(prm.get("name") or "").strip()
        if not name:
            continue
        val = "1" if re.search(r"(?i)(?:^id$|_id$|id$|page|limit|count|num)", name) else "bhprobe"
        q.append((name, val))
    if q:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(q)
    return url


def _api_probe_block_class(status, hdrs, body):
    if is_challenge_response(hdrs, body):
        return "challenge"
    if is_waf_deny(hdrs, body):
        return "waf"
    if status in (301, 302, 303, 307, 308):
        loc = str((hdrs or {}).get("location") or "").lower()
        if any(x in loc for x in ("login", "signin", "sign-in", "auth", "sso")):
            return "auth-redirect"
        return "redirect"
    if status in (401, 403):
        return "auth-required"
    if status == 404 or status == 410:
        return "not-found"
    if status == 0:
        return "error"
    if 200 <= status < 300:
        return "ok"
    return "other"


def _api_probe_looks_data(status, hdrs, body):
    """True only for a 2xx non-HTML response that looks like real endpoint data."""
    if status < 200 or status >= 300:
        return False
    if is_challenge_response(hdrs, body) or is_waf_deny(hdrs, body):
        return False
    b = str(body or "").strip()
    if not b:
        return False
    ctype = str((hdrs or {}).get("content-type") or "").lower()
    if "json" in ctype or b[:1] in ("{", "["):
        return True
    if "html" in ctype or b[:200].lower().startswith(("<!doctype html", "<html")):
        return False
    return True


def probe_api_endpoint(base_url, ep, timeout=8, delay=0.0, auth_headers=None):
    """Probe one OpenAPI endpoint read-only (GET, or OPTIONS for write methods).

    Unauth request deliberately bypasses global custom headers (no_custom=True);
    auth comparison uses only the explicit auth_headers mapping.
    """
    if delay:
        time.sleep(delay)
    method = str((ep or {}).get("method") or "GET").upper()
    path = str((ep or {}).get("path") or "")
    url = api_probe_build_url(base_url, path, (ep or {}).get("parameters"))
    probed_method = "GET" if method == "GET" else "OPTIONS"
    rec = {
        "method": method, "probed_method": probed_method, "path": path,
        "url": url, "operation_id": (ep or {}).get("operation_id"),
        "declared_auth": bool((ep or {}).get("auth")),
        "sensitive": bool((ep or {}).get("sensitive")),
        "unauth": None, "auth": None, "verdict": "error", "findings": [],
    }
    if not url:
        return rec
    st, hdrs, body = http(url, method=probed_method, timeout=timeout,
                          follow_redirects=False, maxbody=API_PROBE_MAX_BODY,
                          no_custom=True)
    unauth = _resp_summary(st, hdrs, body)
    unauth["json_keys"] = _json_top_keys(body)
    unauth["block_class"] = _api_probe_block_class(st, hdrs, body)
    unauth["accessible"] = bool(probed_method == "GET" and
                                _api_probe_looks_data(st, hdrs, body))
    rec["unauth"] = unauth

    auth = None
    if probed_method == "GET" and auth_headers:
        st2, hdrs2, body2 = http(url, timeout=timeout, follow_redirects=False,
                                 maxbody=API_PROBE_MAX_BODY,
                                 headers=dict(auth_headers), no_custom=True)
        ah = _resp_summary(st2, hdrs2, body2)
        ah["json_keys"] = _json_top_keys(body2)
        ah["block_class"] = _api_probe_block_class(st2, hdrs2, body2)
        ah["accessible"] = bool(_api_probe_looks_data(st2, hdrs2, body2))
        auth = ah
        rec["auth"] = auth

    if probed_method != "GET":
        rec["verdict"] = "write-skipped" if st > 0 else "error"
        return rec
    if unauth["accessible"]:
        rec["verdict"] = "unauth-accessible"
        high = bool(rec["declared_auth"] or API_PROBE_HIGH_RE.search(path)
                    or API_PROBE_HIGH_RE.search(str(rec["operation_id"] or "")))
        sev = "high" if high else "medium"
        evidence = "%s %s -> %s, %dB, %s | keys=%s | declared_auth=%s" % (
            probed_method, path, unauth["status"], unauth["len"],
            unauth["ctype"] or "-",
            ",".join(unauth.get("json_keys") or []) or "-",
            "yes" if rec["declared_auth"] else "no")
        rec["findings"].append({
            "type": "api-unauth-accessible", "severity": sev, "ref": path,
            "url": url, "evidence": evidence[:300],
        })
    elif auth and auth["accessible"] and not unauth["accessible"]:
        rec["verdict"] = "auth-required-ok"
    elif unauth["block_class"] in ("auth-required", "auth-redirect"):
        rec["verdict"] = unauth["block_class"]
    elif unauth["block_class"] in ("challenge", "waf"):
        rec["verdict"] = "blocked"
    elif unauth["block_class"] == "not-found":
        rec["verdict"] = "not-found"
    else:
        rec["verdict"] = unauth["block_class"]
    return rec


def build_api_probe_tasks(specs, max_endpoints=API_PROBE_MAX_ENDPOINTS,
                          include_all=False):
    """Extract bounded (spec_url, base_url, endpoint) probe tasks from api.json rows."""
    tasks, seen = [], set()
    for spec in (specs or []):
        if not isinstance(spec, dict) or not spec.get("is_spec"):
            continue
        spec_url = spec.get("url") or ""
        base = spec.get("base_url") or ""
        if not base and spec_url:
            p = urllib.parse.urlparse(spec_url)
            if p.scheme and p.netloc:
                base = "%s://%s/" % (p.scheme, p.netloc)
        for ep in (spec.get("endpoints") or []):
            if not isinstance(ep, dict) or not ep.get("path"):
                continue
            if not include_all and not ep.get("sensitive"):
                continue
            key = (spec_url, str(ep.get("method") or "GET").upper(),
                   str(ep.get("path")), base)
            if key in seen:
                continue
            seen.add(key)
            tasks.append((spec_url, base, ep))
            if len(tasks) >= max(0, int(max_endpoints or 0)):
                return tasks
    return tasks


def cmd_api_probe(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_endpoints = getattr(args, "max_endpoints", None) or API_PROBE_MAX_ENDPOINTS
    include_all = bool(getattr(args, "all_endpoints", False))
    banner("API LIVE PROBE: %s" % (url or domain or outdir))

    specs = _read_json_file(os.path.join(outdir, "api.json"))
    if not isinstance(specs, list):
        specs = []
    tasks = build_api_probe_tasks(specs, max_endpoints=max_endpoints,
                                  include_all=include_all)
    log("  [*] %d spec(s) in api.json, %d endpoint probe(s) queued (read-only GET/OPTIONS)"
        % (len([s for s in specs if isinstance(s, dict) and s.get("is_spec")]), len(tasks)))
    auth_headers = dict(DEFAULT_HEADERS) if DEFAULT_HEADERS else None
    if auth_headers:
        log("  [*] auth comparison enabled (%d custom header(s)); values hidden" % len(auth_headers))
    else:
        log("  [*] no custom headers configured -> unauthenticated probes only")
    if not tasks:
        log("  [!] no sensitive endpoints found (run `bh.py api -d %s` first, or use --all-endpoints)"
            % (domain or host))

    results, attempted = [], set()
    for spec_url, base, ep in tasks:
        try:
            rec = probe_api_endpoint(base, ep, timeout=timeout, delay=delay,
                                     auth_headers=auth_headers)
        except Exception as e:
            log("  [-] %s %s error: %s" % (ep.get("method"), ep.get("path"), e))
            continue
        rec["spec"] = spec_url
        key = (spec_url, rec.get("method"), rec.get("path"), rec.get("url"))
        attempted.add(key)
        results.append(rec)
        emit({"event": "api_probe", "module": "api-probe", "spec": spec_url,
              "url": rec["url"], "method": rec["method"],
              "probed_method": rec["probed_method"], "verdict": rec["verdict"],
              "unauth_status": (rec.get("unauth") or {}).get("status"),
              "auth_status": (rec.get("auth") or {}).get("status")})
        ua = rec.get("unauth") or {}
        log("  [%s] %-7s %-36s %s | %s" % (
            "+" if rec["findings"] else "-", rec["probed_method"],
            rec["path"], rec["verdict"],
            "unauth=%s %dB" % (ua.get("status"), ua.get("len") or 0)))
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-28s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], f.get("url") or rec["url"],
                (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "api-probe",
                  "url": f.get("url") or rec["url"], "type": f["type"],
                  "severity": sev, "ref": f.get("ref"),
                  "evidence": f.get("evidence")})

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {}
    for row in (data.get("api_probe") or []):
        if isinstance(row, dict) and row.get("url"):
            k = (row.get("spec"), row.get("method"), row.get("path"), row.get("url"))
            prev[k] = row
    for rec in results:
        k = (rec.get("spec"), rec.get("method"), rec.get("path"), rec.get("url"))
        prev[k] = rec
    for k in list(prev.keys()):
        if k in attempted and k not in {(r.get("spec"), r.get("method"), r.get("path"),
                                        r.get("url")) for r in results}:
            prev.pop(k, None)
    data["api_probe"] = sorted(prev.values(),
                               key=lambda x: (str(x.get("spec") or ""),
                                              str(x.get("path") or "")))
    save_json(outdir, "api_probe.json", data["api_probe"])
    rp = write_report(outdir, host, data)

    all_f = [f for rec in results for f in (rec.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    unauth_n = sum(1 for rec in results if rec.get("verdict") == "unauth-accessible")
    auth_ok = sum(1 for rec in results if rec.get("verdict") == "auth-required-ok")
    summary_box("API LIVE PROBE COMPLETE", [
        ("probed", len(results)),
        ("unauth accessible", unauth_n, BRED if unauth_n else GREEN),
        ("auth-required ok", auth_ok),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data

# -------------------------------------------------------------- authz (v1.19)

AUTHZ_MAX_BODY = 64 * 1024
AUTHZ_ID_PARAM_RE = re.compile(
    r"(?i)^(?:id|uid|user_?id|account_?id|order_?id|invoice_?id|profile_?id|"
    r"post_?id|msg_?id|message_?id|item_?id|object_?id|key|customer_?id|"
    r"member_?id|project_?id|document_?id|file_?id)$")
AUTHZ_UUID_RE = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
AUTHZ_OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,}$")
AUTHZ_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:admin|internal|staff|manage|billing|invoice|settings|export|"
    r"audit|roles?|permissions?|users?|accounts?|orders?|customers?)")


def parse_authz_headers(entries):
    """Parse repeatable 'Name: value' entries (or @FILE lines) -> (headers, warnings)."""
    raw_lines = []
    for raw in (entries or []):
        raw = str(raw or "").strip()
        if not raw:
            continue
        if raw.startswith("@"):
            path = raw[1:]
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    lines = f.read().splitlines()
            except Exception as e:
                raw_lines.append("!")
                continue
            for line in lines:
                line = line.strip()
                if line and not line.startswith("#"):
                    raw_lines.append(line)
        else:
            raw_lines.append(raw)
    headers, warnings = {}, []
    for raw in raw_lines:
        parsed = parse_header_arg(raw)
        if not parsed:
            warnings.append("invalid header argument ignored")
            continue
        name, value = parsed
        low = name.lower()
        existing = next((k for k in headers if k.lower() == low), None)
        if existing:
            sep = "; " if low == "cookie" else ", "
            headers[existing] = headers[existing] + sep + value
        else:
            headers[name] = value
    return headers, warnings


def url_has_object_id(url):
    """True when the URL path or query clearly carries an object identifier."""
    try:
        p = urllib.parse.urlparse(str(url or ""))
    except Exception:
        return False
    for name, val in urllib.parse.parse_qsl(p.query, keep_blank_values=False):
        if AUTHZ_ID_PARAM_RE.match(name) and val and (
                val.isdigit() or AUTHZ_UUID_RE.match(val) or
                (AUTHZ_OPAQUE_ID_RE.match(val) and any(c.isdigit() for c in val))):
            return True
    for seg in (p.path or "").split("/"):
        if not seg:
            continue
        if seg.isdigit() and len(seg) <= 12:
            return True
        if AUTHZ_UUID_RE.match(seg):
            return True
        if len(seg) >= 16 and AUTHZ_OPAQUE_ID_RE.match(seg) and \
                any(c.isdigit() for c in seg):
            return True
    return False


def _authz_summary(status, hdrs, body):
    s = _resp_summary(status, hdrs, body)
    s["json_keys"] = _json_top_keys(body)
    s["block_class"] = _api_probe_block_class(status, hdrs, body)
    return s


def evaluate_authz_pair(url, a, b, body_a="", body_b=""):
    """Classify a URL replayed under two different sessions (pure).

    a/b are response summaries (status/len/hash/ctype/json_keys/block_class).
    Never stores response bodies; only similarity and top-level JSON keys.
    """
    findings = []
    object_id = url_has_object_id(url)
    status_a = int(a.get("status") or 0)
    status_b = int(b.get("status") or 0)
    a_ok = 200 <= status_a < 300 and a.get("block_class") not in ("challenge", "waf")
    b_ok = 200 <= status_b < 300 and b.get("block_class") not in ("challenge", "waf")
    sim = _text_similarity(body_a, body_b)
    same_body = sim >= 0.95 or (a.get("hash") and a.get("hash") == b.get("hash"))

    def add(ftype, sev, evidence, ref=""):
        findings.append({"type": ftype, "severity": sev, "ref": ref,
                         "url": url, "evidence": evidence[:300]})

    if a_ok and b_ok:
        if object_id:
            sev = "medium" if same_body else "low"
            add("authz-bola-candidate", sev,
                "object-ID URL readable with both sessions: A=%s %dB B=%s %dB "
                "sim=%.2f same_body=%s json_keys=%s | verify B must not own this object"
                % (status_a, a.get("len") or 0, status_b, b.get("len") or 0,
                   sim, "yes" if same_body else "no",
                   ",".join(b.get("json_keys") or []) or "-"))
            verdict = "bola-candidate"
        elif (b.get("len") or 0) > 0 and sim < 0.8:
            add("authz-session-differential", "info",
                "response differs by session: A=%s %dB B=%s %dB sim=%.2f (no object ID; "
                "expected for /me-style endpoints)" % (
                    status_a, a.get("len") or 0, status_b, b.get("len") or 0, sim))
            verdict = "session-differential"
        else:
            verdict = "shared-response"
    elif status_a in (401, 403) and b_ok:
        add("authz-access-asymmetry", "low",
            "session A denied (%s) while session B succeeded (%s, %dB) — verify role expectations"
            % (status_a, status_b, b.get("len") or 0))
        verdict = "asymmetry-b-allowed"
    elif a_ok and status_b in (401, 403):
        verdict = "authz-enforced"
    elif status_a in (401, 403) and status_b in (401, 403):
        verdict = "both-denied"
    elif status_a == 0 or status_b == 0:
        verdict = "error"
    else:
        verdict = "unclassified"
    return {
        "url": url, "object_id": object_id, "similarity": sim,
        "same_body": bool(same_body), "verdict": verdict,
        "a": a, "b": b, "findings": findings,
    }


def audit_authz_url(url, headers_a, headers_b, timeout=12, delay=0.0):
    """Replay one URL with session A and session B (read-only GET, no redirects)."""
    if not str(url or "").lower().startswith(("http://", "https://")):
        return None
    if delay:
        time.sleep(delay)
    st_a, h_a, body_a = http(url, timeout=timeout, follow_redirects=False,
                             maxbody=AUTHZ_MAX_BODY, headers=dict(headers_a),
                             no_custom=True)
    if delay:
        time.sleep(delay)
    st_b, h_b, body_b = http(url, timeout=timeout, follow_redirects=False,
                             maxbody=AUTHZ_MAX_BODY, headers=dict(headers_b),
                             no_custom=True)
    a = _authz_summary(st_a, h_a, body_a)
    b = _authz_summary(st_b, h_b, body_b)
    return evaluate_authz_pair(url, a, b, body_a, body_b)


def _authz_read_urls_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except Exception:
        return []
    raw = raw.strip()
    if not raw:
        return []
    if raw.startswith("[") or raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except Exception:
            obj = None
        if isinstance(obj, list):
            return [str(x) for x in obj if isinstance(x, str)]
        if isinstance(obj, dict):
            out = []
            for key in ("param_urls", "kw_urls", "urls", "file_urls"):
                for u in (obj.get(key) or []):
                    if isinstance(u, str):
                        out.append(u)
            return out
    return [line.strip() for line in raw.splitlines()
            if line.strip() and not line.strip().startswith("#")]


def _authz_candidates(args, outdir, domain, max_urls):
    url = getattr(args, "url", None)
    if url:
        return [url], {"url": 1}
    urls_file = getattr(args, "urls_file", None)
    stats = {"urls_file": 0, "cached": 0}
    out, seen = [], set()
    if urls_file:
        raw = _authz_read_urls_file(urls_file)
        stats["urls_file"] = len(raw)
    else:
        obj = _load_urls_obj(outdir)
        raw = []
        for key in ("param_urls", "kw_urls", "urls", "file_urls"):
            for u in (obj.get(key) or []):
                if isinstance(u, str):
                    raw.append(u)
        stats["cached"] = len(raw)
    for u in raw:
        u = (u or "").strip()
        if not u.lower().startswith(("http://", "https://")) or u in seen:
            continue
        h = (urllib.parse.urlparse(u).hostname or "").lower()
        if domain and h and not is_sub_of(h, domain):
            continue
        if re.search(r"(?i)(?:logout|signout|delete|destroy|remove)", u):
            continue
        seen.add(u)
        out.append(u)
        if len(out) >= max_urls:
            break
    return out, stats


def cmd_authz(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_urls = getattr(args, "max_urls", None) or 15
    banner("AUTHZ DIFFERENTIAL PROBE: %s" % (url or domain or outdir))

    headers_a, warns_a = parse_authz_headers(getattr(args, "auth_a", None))
    headers_b, warns_b = parse_authz_headers(getattr(args, "auth_b", None))
    if warns_a or warns_b:
        log("  [!] %d invalid auth header argument(s) ignored" % (len(warns_a) + len(warns_b)))
    if not headers_a or not headers_b:
        log("  [!] authz requires both --auth-a and --auth-b headers (e.g. 'Cookie: sid=...')")
        data = load_previous(outdir)
        data.setdefault("domain", host)
        data.setdefault("authz", [])
        rp = write_report(outdir, host, data)
        summary_box("AUTHZ DIFFERENTIAL PROBE COMPLETE", [
            ("tested", 0, YELLOW), ("report", rp)])
        return data
    log("  [*] session A headers: %d | session B headers: %d (values hidden)"
        % (len(headers_a), len(headers_b)))

    candidates, cstats = _authz_candidates(args, outdir, domain, max_urls)
    log("  [*] %d candidate URL(s) (cached %d, urls-file %d), delay %.2fs"
        % (len(candidates), cstats.get("cached", 0), cstats.get("urls_file", 0), delay))
    if not candidates:
        log("  [!] no candidate URLs (pass -u URL, --urls-file, or run urls -d %s first)"
            % (domain or "target"))

    results, seen = [], set()
    for u in candidates:
        if u in seen:
            continue
        seen.add(u)
        try:
            rec = audit_authz_url(u, headers_a, headers_b, timeout=timeout, delay=delay)
        except Exception as e:
            log("  [-] %s error: %s" % (u, e))
            continue
        if not rec:
            continue
        results.append(rec)
        emit({"event": "authz_probe", "module": "authz", "url": u,
              "verdict": rec["verdict"], "object_id": rec["object_id"],
              "a_status": rec["a"]["status"], "b_status": rec["b"]["status"],
              "similarity": rec["similarity"],
              "findings_count": len(rec["findings"])})
        log("  [%s] A=%-3s B=%-3s sim=%.2f %-22s %s" % (
            "!" if any(f["severity"] in ("critical", "high", "medium") for f in rec["findings"])
            else "+", rec["a"]["status"], rec["b"]["status"], rec["similarity"],
            rec["verdict"], u))
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-28s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], u, (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "authz", "url": u,
                  "type": f["type"], "severity": sev,
                  "ref": f.get("ref"), "evidence": f.get("evidence")})

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["url"]: a for a in (data.get("authz") or [])
            if isinstance(a, dict) and a.get("url")}
    for rec in results:
        prev[rec["url"]] = rec
    data["authz"] = sorted(prev.values(), key=lambda x: str(x.get("url") or ""))
    save_json(outdir, "authz.json", data["authz"])
    rp = write_report(outdir, host, data)

    all_f = [f for rec in results for f in (rec.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    bola = sum(1 for rec in results if rec.get("verdict") == "bola-candidate")
    summary_box("AUTHZ DIFFERENTIAL PROBE COMPLETE", [
        ("tested", len(results)),
        ("bola candidates", bola, BRED if bola else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data

# -------------------------------------------------------------- cache (v1.19)

CACHE_MAX_BODY = 128 * 1024
CACHE_POISON_HEADERS = (
    ("X-Forwarded-Host", lambda tok: "%s.invalid" % tok),
    ("X-Forwarded-Scheme", lambda tok: tok),
    ("X-Forwarded-Proto", lambda tok: tok),
    ("X-Host", lambda tok: "%s.invalid" % tok),
    ("X-Original-URL", lambda tok: "/" + tok),
    ("X-Rewrite-URL", lambda tok: "/" + tok),
)
CACHE_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:account|profile|dashboard|admin|settings|billing|invoice|wallet|"
    r"session|checkout|cart|order|/me(?:/|$)|/user|api/|internal|private)")
CACHE_HEADER_KEYS = ("cache-control", "age", "x-cache", "x-cache-hits",
                     "cf-cache-status", "x-vercel-cache", "x-served-by",
                     "x-fastly-request-id", "x-proxy-cache", "cdn-cache",
                     "x-drupal-cache", "x-cache-status", "vary")


def _cache_headers_summary(hdrs):
    hdrs = hdrs or {}
    cc = str(hdrs.get("cache-control") or "").strip()
    try:
        age = int(str(hdrs.get("age") or "0").strip() or 0)
    except ValueError:
        age = 0
    x_cache = str(hdrs.get("x-cache") or "")
    cf = str(hdrs.get("cf-cache-status") or "")
    vc = str(hdrs.get("x-vercel-cache") or "")
    hits = bool(age > 0
                or re.search(r"\bhit\b", x_cache, re.I)
                or re.search(r"\bhit\b", cf, re.I)
                or re.search(r"\bhits?\b", vc, re.I))
    explicit_public = "public" in cc.lower()
    restrictive = bool(re.search(r"(?i)(?:no-store|private)", cc))
    return {
        "cache_control": cc[:120], "age": age,
        "x_cache": x_cache[:80], "cf_cache_status": cf[:80],
        "x_vercel_cache": vc[:80], "vary": str(hdrs.get("vary") or "")[:120],
        "hit": hits, "cacheable_hint": bool(hits or explicit_public or cc),
        "restrictive": restrictive,
    }


def _cache_resp(st, hdrs, body):
    hdrs = hdrs or {}
    d = _resp_summary(st, hdrs, body)
    d["headers"] = {str(k).lower(): str(v) for k, v in hdrs.items()}
    d["body"] = body or ""
    d["cache"] = _cache_headers_summary(hdrs)
    return d


def _cache_get(url, timeout=12, delay=0.0, headers=None, follow=False):
    if delay:
        time.sleep(delay)
    st, hdrs, body = http(url, timeout=timeout, headers=headers,
                          follow_redirects=follow, maxbody=CACHE_MAX_BODY)
    return _cache_resp(st, hdrs, body)


def _cache_bust_url(url, token):
    return with_param(url, "bhcb", token)


def _cache_token_find(resp, token):
    """Return list of locations where token appears in a response (headers/body)."""
    if not isinstance(resp, dict):
        return []
    low = token.lower()
    where = []
    for k, v in (resp.get("headers") or {}).items():
        if low in str(v or "").lower():
            where.append("header:%s" % str(k).lower())
    if low in str(resp.get("body") or "").lower():
        where.append("body")
    return where


def evaluate_cache_poison_probe(poison, verify, token, header_name="X-Forwarded-Host",
                                base=None):
    """Decide whether a unique unkeyed-header token survived into a later request.

    poison/verify are response dicts from _cache_resp/constructed with
    status/len/hash/headers/body. Returns (finding_or_None, probe_record).
    """
    token = str(token or "")
    poison_where = _cache_token_find(poison, token)
    verify_where = _cache_token_find(verify, token)
    base_where = _cache_token_find(base, token) if base else []
    rec = {
        "header": header_name,
        "token": token,
        "poison": {"status": poison.get("status"), "len": poison.get("len"),
                   "hash": poison.get("hash"), "reflected": bool(poison_where),
                   "where": poison_where},
        "verify": {"status": verify.get("status"), "len": verify.get("len"),
                   "hash": verify.get("hash"), "reflected": bool(verify_where),
                   "where": verify_where,
                   "cache_hit": bool((verify.get("cache") or {}).get("hit"))},
        "cached": bool(verify_where and not base_where),
    }
    if not verify_where or base_where:
        if poison_where:
            finding = {
                "type": "cache-unkeyed-reflection", "severity": "low",
                "ref": header_name,
                "evidence": "%s reflected in direct response (%s) but not in the "
                            "follow-up request" % (header_name, ",".join(poison_where)),
            }
            rec["finding_type"] = finding["type"]
            return finding, rec
        return None, rec
    where_txt = ",".join(verify_where)
    sec_hdr = any(w in ("header:location", "header:content-security-policy",
                        "header:strict-transport-security")
                  for w in verify_where)
    sev = "high" if sec_hdr else "medium"
    cache = verify.get("cache") or {}
    evidence = ("%s token persisted in follow-up response (%s) | cache age=%s "
                "x-cache=%s cf-cache-status=%s | poison=%s verify=%s"
                % (header_name, where_txt, cache.get("age", 0),
                   cache.get("x_cache") or "-", cache.get("cf_cache_status") or "-",
                   poison.get("status"), verify.get("status")))
    finding = {
        "type": "cache-poisoning", "severity": sev, "ref": header_name,
        "evidence": evidence[:300],
    }
    rec["finding_type"] = finding["type"]
    return finding, rec


def evaluate_cache_deception(url, original, decoy, control):
    """Decide whether a path-confusion URL serves the same sensitive body.

    original/decoy/control are response dicts with status/body. Returns
    (finding_or_None, record).
    """
    p = urllib.parse.urlparse(str(url or ""))
    sensitive = bool(CACHE_SENSITIVE_PATH_RE.search(p.path or ""))
    orig_body = original.get("body") or ""
    decoy_body = decoy.get("body") or ""
    sim_orig = _text_similarity(orig_body, decoy_body)
    sim_ctrl = _text_similarity(decoy_body, control.get("body") or "")
    orig_ok = 200 <= int(original.get("status") or 0) < 300 and bool(orig_body.strip())
    decoy_ok = 200 <= int(decoy.get("status") or 0) < 300 and bool(decoy_body.strip())
    ctrl_ok = 200 <= int(control.get("status") or 0) < 300
    no_store = bool(re.search(r"(?i)(?:no-store|private)",
                              str((original.get("headers") or {}).get("cache-control") or "")))
    hit = bool((decoy.get("cache") or {}).get("hit"))
    rec = {"variant": decoy.get("url") or "", "status": decoy.get("status"),
           "len": decoy.get("len"), "similarity": sim_orig,
           "control_similarity": sim_ctrl, "cache_hit": hit,
           "sensitive_path": sensitive}
    if (sensitive and orig_ok and decoy_ok and not no_store
            and sim_orig >= 0.9 and (not ctrl_ok or sim_ctrl < 0.8)):
        sev = "medium"
        evidence = ("sensitive path also served at %s (status %s, %dB, sim=%.2f, "
                    "control_sim=%.2f, cache_hit=%s) with missing no-store/private"
                    % (decoy.get("url") or "-", decoy.get("status"),
                       decoy.get("len") or 0, sim_orig, sim_ctrl,
                       "yes" if hit else "no"))
        finding = {"type": "cache-deception", "severity": sev,
                   "ref": "cache-deception", "evidence": evidence[:300]}
        rec["finding_type"] = finding["type"]
        return finding, rec
    return None, rec


def _cache_deception_urls(url, token):
    p = urllib.parse.urlparse(str(url or ""))
    if p.scheme not in ("http", "https") or not p.netloc:
        return []
    origin = "%s://%s" % (p.scheme, p.netloc)
    path = (p.path or "/").rstrip("/")
    if not path:
        path = ""
    return [
        ("%s%s/%s.css" % (origin, path, token), "subpath-css"),
        ("%s%s;%s.js" % (origin, path, token), "matrix-js"),
    ]


def audit_cache_url(url, timeout=12, delay=0.0, probe_deception=True):
    """Probe one URL for unkeyed-header cache poisoning and cache deception."""
    rec = {"url": url, "status": 0, "blocked": False,
           "checked": len(CACHE_POISON_HEADERS), "base": None,
           "cache": {}, "probes": [], "deception": [], "findings": []}
    if not str(url or "").lower().startswith(("http://", "https://")):
        return rec
    original = _cache_get(url, timeout=timeout, delay=delay, follow=False)
    rec["status"] = original["status"]
    rec["cache"] = original["cache"]
    rec["base"] = {"status": original["status"], "len": original["len"],
                   "hash": original["hash"], "headers": original["headers"],
                   "cache": original["cache"]}
    if original["status"] <= 0 or is_challenge_response(original["headers"],
                                                         original["body"]):
        rec["blocked"] = True
        return rec
    if is_waf_deny(original["headers"], original["body"]):
        rec["blocked"] = True
        return rec

    for hname, maker in CACHE_POISON_HEADERS:
        tok = "bhcache%08x" % random.getrandbits(32)
        hval = maker(tok)
        base_buster = "bhcb%08x" % random.getrandbits(32)
        probe_buster = "bhcb%08x" % random.getrandbits(32)
        base = _cache_get(_cache_bust_url(url, base_buster), timeout=timeout,
                          delay=delay, follow=False)
        probe_url = _cache_bust_url(url, probe_buster)
        poison = _cache_get(probe_url, timeout=timeout, delay=delay,
                            headers={hname: hval}, follow=False)
        verify = _cache_get(probe_url, timeout=timeout, delay=delay, follow=False)
        if is_challenge_response(poison["headers"], poison["body"]) or \
                is_challenge_response(verify["headers"], verify["body"]):
            rec["blocked"] = True
            continue
        finding, probe = evaluate_cache_poison_probe(
            poison, verify, tok, header_name=hname, base=base)
        rec["probes"].append(probe)
        if finding:
            finding["url"] = url
            rec["findings"].append(finding)

    if probe_deception and 200 <= int(original["status"] or 0) < 300:
        p = urllib.parse.urlparse(url)
        base_origin = "%s://%s" % (p.scheme, p.netloc)
        control_tok = "bhcache%08x" % random.getrandbits(32)
        control = _cache_get("%s/%s.css" % (base_origin.rstrip("/"), control_tok),
                             timeout=timeout, delay=delay, follow=False)
        for decoy_url, kind in _cache_deception_urls(url, control_tok):
            decoy = _cache_get(decoy_url, timeout=timeout, delay=delay, follow=False)
            if decoy["status"] <= 0:
                continue
            finding, drec = evaluate_cache_deception(url, original, decoy, control)
            if finding:
                second = _cache_get(decoy_url, timeout=timeout, delay=delay, follow=False)
                drec["second_status"] = second["status"]
                drec["second_cache_hit"] = bool((second.get("cache") or {}).get("hit"))
                if drec["second_cache_hit"]:
                    drec["cache_hit"] = True
            drec["kind"] = kind
            drec["url"] = decoy_url
            rec["deception"].append(drec)
            if finding:
                finding["url"] = url
                rec["findings"].append(finding)
    return rec


def cmd_cache(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_urls = getattr(args, "max_urls", None) or 5
    probe_deception = not bool(getattr(args, "no_deception", False))
    banner("CACHE POISONING / DECEPTION PROBE: %s" % (url or domain))

    if url:
        candidates = [url]
    elif domain:
        candidates, cstats = _redirects_candidates(domain, outdir, timeout=timeout,
                                                   max_urls=max_urls)
        log("  [*] cached urls: %d | hosts: %d | live: %d"
            % (cstats.get("cached", 0), cstats.get("hosts", 0), cstats.get("live", 0)))
        if not candidates:
            log("  [!] no candidate URLs (pass -u URL or run urls -d %s first)" % domain)
    else:
        candidates = []
    log("  [*] %d URL(s), max %d, %d header probes/URL, deception=%s, delay %.2fs"
        % (len(candidates), max_urls, len(CACHE_POISON_HEADERS),
           "on" if probe_deception else "off", delay))

    results, seen = [], set()
    for cand in candidates[:max_urls]:
        if cand in seen:
            continue
        seen.add(cand)
        try:
            rec = audit_cache_url(cand, timeout=timeout, delay=delay,
                                  probe_deception=probe_deception)
        except Exception as e:
            log("  [-] %s error: %s" % (cand, e))
            continue
        results.append(rec)
        if rec.get("blocked"):
            log("  [!] %s returns a challenge/block page — probes incomplete" % cand)
        log("  [%s] %s | probes %d | findings %d" % (
            "!" if rec["findings"] else "+", cand, len(rec["probes"]),
            len(rec["findings"])))
        emit({"event": "cache_probe", "module": "cache", "url": cand,
              "status": rec["status"], "blocked": rec["blocked"],
              "probes": len(rec["probes"]), "deception_probes": len(rec["deception"]),
              "findings_count": len(rec["findings"])})
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-26s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], cand, (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "cache", "url": cand,
                  "type": f["type"], "severity": sev,
                  "ref": f.get("ref"), "evidence": f.get("evidence")})
    if not any(r["findings"] for r in results):
        log("  [-] no cache poisoning/deception indicator confirmed")

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["url"]: a for a in (data.get("cache") or [])
            if isinstance(a, dict) and a.get("url")}
    for rec in results:
        prev[rec["url"]] = rec
    data["cache"] = sorted(prev.values(), key=lambda x: str(x.get("url") or ""))
    save_json(outdir, "cache.json", data["cache"])
    rp = write_report(outdir, host, data)

    all_f = [f for rec in results for f in (rec.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    poison_n = sum(1 for f in all_f if f.get("type") == "cache-poisoning")
    dec_n = sum(1 for f in all_f if f.get("type") == "cache-deception")
    summary_box("CACHE PROBE COMPLETE", [
        ("urls", len(results)),
        ("poisoned", poison_n, BRED if poison_n else GREEN),
        ("deception", dec_n, YELLOW if dec_n else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data

# ------------------------------------------------------------- origin (v1.19)

ORIGIN_MAX_BODY = 128 * 1024
ORIGIN_PROVIDERS = (
    ("Cloudflare", ("cf-ray", "cf-cache-status", "cf-mitigated")),
    ("Vercel", ("x-vercel-id", "x-vercel-cache", "x-vercel-mitigated")),
    ("AWS CloudFront", ("x-amz-cf-id", "x-amz-cf-pop")),
    ("Fastly", ("x-fastly-request-id", "x-served-by")),
    ("Akamai", ("x-akamai-transformed", "x-akamai-request-id",
                "x-akamai-session-id", "akamai-grn")),
    ("Azure Front Door", ("x-azure-ref", "x-msedge-ref")),
    ("Sucuri", ("x-sucuri-id", "x-sucuri-cache")),
    ("Imperva", ("x-iinfo",)),
    ("Netlify", ("x-nf-request-id",)),
)
ORIGIN_CNAME_SUFFIXES = (
    ("Cloudflare", ("cloudflare.net", "cloudflare.com", "cdn.cloudflare.net")),
    ("Akamai", ("akamai.net", "akamaiedge.net", "edgekey.net",
                "edgesuite.net", "akamaized.net")),
    ("AWS CloudFront", ("cloudfront.net",)),
    ("Fastly", ("fastly.net", "fastlylb.net")),
    ("Vercel", ("vercel-dns.com", "vercel.com", "now.sh")),
    ("Netlify", ("netlify.app", "netlify.com")),
    ("Azure Front Door", ("azurefd.net", "azureedge.net", "trafficmanager.net")),
    ("Imperva", ("incapdns.com", "impervadns.net")),
    ("Sucuri", ("sucuri.net",)),
)
ORIGIN_SERVER_NAMES = (
    ("Cloudflare", ("cloudflare",)),
    ("AWS CloudFront", ("cloudfront",)),
    ("Akamai", ("akamai", "akamaighost")),
    ("Fastly", ("fastly",)),
    ("Vercel", ("vercel",)),
    ("Netlify", ("netlify",)),
    ("Sucuri", ("sucuri",)),
    ("Imperva", ("incapsula", "imperva")),
)


def origin_detect_cdn(hdrs):
    """Detect CDN/edge fronting from response headers -> (provider, matched_headers)."""
    hdrs = {str(k).lower(): str(v) for k, v in (hdrs or {}).items()}
    for provider, keys in ORIGIN_PROVIDERS:
        matched = [k for k in keys if k in hdrs]
        if matched:
            return provider, matched
    dynamic = []
    for key in hdrs:
        if (key.startswith(("cf-", "x-vercel-", "x-amz-cf-", "x-akamai-",
                            "x-azure-", "x-msedge-", "x-sucuri-"))
                or key in ("x-cache", "via")):
            dynamic.append(key)
    if dynamic:
        return "CDN/edge", sorted(dynamic)
    blob = " ".join([str(hdrs.get("server") or ""), str(hdrs.get("via") or ""),
                     str(hdrs.get("x-cache") or ""), str(hdrs.get("x-powered-by") or "")]).lower()
    for provider, needles in ORIGIN_SERVER_NAMES:
        if any(n in blob for n in needles):
            return provider, ["server"]
    return None, []


def origin_edge_headers(hdrs):
    hdrs = {str(k).lower(): str(v) for k, v in (hdrs or {}).items()}
    out = []
    for key in hdrs:
        if (key.startswith(("cf-", "x-vercel-", "x-amz-cf-", "x-akamai-",
                            "x-azure-", "x-msedge-", "x-sucuri-"))
                or key in ("x-cache", "x-served-by", "x-fastly-request-id",
                           "x-nf-request-id", "x-iinfo", "via")):
            out.append(key)
    return sorted(out)


def origin_cname_provider(cnames):
    for name in (cnames or []):
        low = str(name or "").lower().rstrip(".")
        for provider, suffixes in ORIGIN_CNAME_SUFFIXES:
            if any(low == s or low.endswith("." + s) for s in suffixes):
                return provider
    return None


def origin_parse_spf(txt):
    """Extract ip4/ip6 and host tokens from one SPF TXT record (pure)."""
    ipaddress_ok = []
    hosts = []
    for tok in str(txt or "").split():
        low = tok.lower()
        if low.startswith(("ip4:", "ip6:")):
            val = tok.split(":", 1)[1]
            if "/" in val:
                val = val.split("/", 1)[0]
            try:
                ipaddress.ip_address(val)
                ipaddress_ok.append(val)
            except Exception:
                pass
        elif low.startswith(("include:", "a:", "mx:", "redirect=")):
            h = tok.split(":", 1)[1] if ":" in tok else tok.split("=", 1)[1]
            h = h.rstrip(".").lower()
            if h and re.match(r"^[a-z0-9_.-]+$", h):
                hosts.append(h)
    return {"ips": sorted(set(ipaddress_ok)), "hosts": sorted(set(hosts))}


def _origin_is_public_ip(ip):
    try:
        a = ipaddress.ip_address(str(ip or "").strip("[]"))
    except Exception:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or
                a.is_multicast or a.is_reserved or a.is_unspecified)


def _origin_url_for_ip(ip, scheme="http", port=None):
    host = "[%s]" % ip if ":" in str(ip) else str(ip)
    if port:
        host = "%s:%s" % (host, port)
    return "%s://%s/" % (scheme, host)


def _origin_baseline_fetch(domain, baseline_url=None, timeout=12, delay=0.0):
    urls = [baseline_url] if baseline_url else ["https://%s/" % domain,
                                                "http://%s/" % domain]
    last = None
    for u in urls:
        if delay:
            time.sleep(delay)
        st, hdrs, body = http(u, timeout=timeout, follow_redirects=True,
                              maxbody=ORIGIN_MAX_BODY)
        last = (u, st, hdrs, body)
        if st > 0:
            break
    if not last:
        return None
    u, st, hdrs, body = last
    cdn, matched = origin_detect_cdn(hdrs)
    if not cdn and st > 0:
        cdn = origin_cname_provider([domain])
    title = ""
    m = TITLE_RE.search(body or "")
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
    return {
        "url": u, "status": st, "len": len(body or ""),
        "hash": _digest_text(body), "title": title, "body": body or "",
        "cdn": cdn, "cdn_headers": matched,
        "edge_headers": origin_edge_headers(hdrs),
        "headers": {str(k).lower(): str(v) for k, v in (hdrs or {}).items()},
        "findings": [],
    }


def _origin_response_check(domain, cand_resp, baseline):
    """Compare one candidate IP response with baseline -> (strong, reason, weak)."""
    if not cand_resp or cand_resp.get("status", 0) <= 0:
        return False, "no-response", False
    status = int(cand_resp.get("status") or 0)
    if is_challenge_response(cand_resp.get("headers"), cand_resp.get("body")):
        return False, "challenge", False
    if is_waf_deny(cand_resp.get("headers"), cand_resp.get("body")):
        return False, "waf-blocked", False
    cprov, _cedge = origin_detect_cdn(cand_resp.get("headers"))
    if cprov:
        return False, "edge-provider:%s" % cprov, False
    base = baseline or {}
    if status in (301, 302, 303, 307, 308):
        loc = str((cand_resp.get("headers") or {}).get("location") or "")
        try:
            lh = (urllib.parse.urlparse(loc).hostname or "").lower()
        except Exception:
            lh = ""
        if lh and (lh == domain or is_sub_of(lh, domain)):
            return True, "redirect-to-domain", True
    b_st = int(base.get("status") or 0)
    b_body = base.get("body") or ""
    c_body = cand_resp.get("body") or ""
    if b_body.strip() and c_body.strip():
        if baseline.get("hash") and cand_resp.get("hash") == baseline.get("hash"):
            return True, "body-hash-match", True
        sim = _text_similarity(b_body, c_body)
        if sim >= 0.75:
            return True, "body-similarity=%.2f" % sim, True
    b_title = (base.get("title") or "").strip().lower()
    c_title = (cand_resp.get("title") or "").strip().lower()
    if b_title and c_title and b_title == c_title:
        return True, "title-match", True
    if status == b_st and 200 <= status < 400 and c_body.strip():
        return False, "status-match-no-content-match", True
    return False, "different-response", False


def probe_origin_candidates(domain, candidates, baseline_url=None,
                            timeout=8, delay=0.0, baseline=None, max_ips=20):
    """HTTP-probe candidate origin IPs with Host: domain and compare to baseline."""
    domain = norm_host(domain)
    baseline = baseline or _origin_baseline_fetch(domain, baseline_url=baseline_url,
                                                  timeout=timeout, delay=delay)
    if baseline is None:
        baseline = {"url": "", "status": 0, "len": 0, "hash": "", "title": "",
                    "body": "", "cdn": None, "cdn_headers": [], "edge_headers": []}
    baseline_has_cdn = bool(baseline.get("cdn"))
    out_candidates, findings = [], []
    for cand in (candidates or [])[:max(0, int(max_ips or 0))]:
        if isinstance(cand, str):
            cand = {"ip": cand, "sources": []}
        ip = str(cand.get("ip") or "").strip()
        if not ip:
            continue
        port = cand.get("port")
        probes = []
        direct, reason = False, ""
        for scheme in ("http", "https"):
            target = _origin_url_for_ip(ip, scheme=scheme, port=port)
            if delay:
                time.sleep(delay)
            st, hdrs, body = http(target, timeout=timeout, follow_redirects=False,
                                  maxbody=ORIGIN_MAX_BODY, headers={"Host": domain},
                                  no_custom=True)
            if st <= 0:
                probes.append({"scheme": scheme, "url": target, "status": 0})
                continue
            resp = _cache_resp(st, hdrs, body)
            resp["url"] = target
            cprov, cedge = origin_detect_cdn(hdrs)
            strong, why, weak = _origin_response_check(domain, resp, baseline)
            title = ""
            m = TITLE_RE.search(body or "")
            if m:
                title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
            loc = str((hdrs or {}).get("location") or "")
            probes.append({
                "scheme": scheme, "url": target, "status": st,
                "len": len(body or ""), "ctype": str(hdrs.get("content-type") or "")[:80],
                "title": title, "location": loc[:200], "strong": bool(strong),
                "reason": why, "edge_provider": cprov,
                "edge_headers": cedge,
            })
            if strong and not cprov and baseline_has_cdn and not direct:
                direct, reason = True, why
            if strong:
                break
        rec = {"ip": ip, "sources": sorted(set(cand.get("sources") or [])),
               "probes": probes, "direct": bool(direct), "reason": reason}
        out_candidates.append(rec)
        if direct:
            ev = ("candidate origin %s (sources: %s) answers Host: %s on %s -> "
                  "%s | baseline CDN=%s"
                  % (ip, ", ".join(rec["sources"]) or "-", domain,
                     probes[-1].get("url") if probes else "-", reason,
                     baseline.get("cdn") or "unknown"))
            findings.append({
                "type": "origin-direct-access", "severity": "medium", "ref": ip,
                "url": "https://%s/" % domain, "evidence": ev[:300],
                "ip": ip, "reason": reason,
            })
    return {"domain": domain, "baseline": {
        "url": baseline.get("url"), "status": baseline.get("status"),
        "len": baseline.get("len"), "hash": baseline.get("hash"),
        "title": baseline.get("title"), "cdn": baseline.get("cdn"),
        "cdn_headers": baseline.get("cdn_headers") or [],
        "edge_headers": baseline.get("edge_headers") or [],
    }, "candidates": out_candidates, "findings": findings}


def _origin_collect_dns(domain, timeout=10):
    """DoH-only candidate gathering (passive). Returns (record, candidates_map, notes)."""
    notes = []
    recs, failed = {}, []
    for rtype in ("A", "AAAA", "CNAME", "MX", "TXT", "NS"):
        ans, _ad = _doh_answers(domain, rtype, timeout=timeout)
        if ans is None:
            failed.append("%s/%s" % (domain, rtype))
            continue
        recs[rtype] = ans
    cnames = [a.rstrip(".").lower() for a in (recs.get("CNAME") or [])]
    cdn_hint = origin_cname_provider(cnames)
    sources = {}

    def add_ip(ip, src):
        ip = str(ip or "").strip()
        if not ip:
            return
        try:
            ipaddress.ip_address(ip)
        except Exception:
            return
        sources.setdefault(ip, set()).add(src)

    for a in (recs.get("A") or []) + (recs.get("AAAA") or []):
        add_ip(a, "apex")

    mx_hosts = []
    for raw in (recs.get("MX") or []):
        h = _mx_clean(raw)
        if h and h not in mx_hosts:
            mx_hosts.append(h)
    for h in mx_hosts[:5]:
        ans, _ = _doh_answers(h, "A", timeout=timeout)
        for a in (ans or []):
            add_ip(a, "mx:%s" % h)
    spf_txts = _find_spf([_txt_clean(t) for t in (recs.get("TXT") or [])])
    spf_hosts = []
    for txt in spf_txts:
        parsed = origin_parse_spf(txt)
        for ip in parsed["ips"]:
            add_ip(ip, "spf")
        spf_hosts.extend(parsed["hosts"])
    for h in list(dict.fromkeys(spf_hosts))[:5]:
        ans, _ = _doh_answers(h, "A", timeout=timeout)
        for a in (ans or []):
            add_ip(a, "spf:%s" % h)
        txt_ans, _tad = _doh_answers(h, "TXT", timeout=timeout)
        for t in (txt_ans or []):
            for ip in origin_parse_spf(_txt_clean(t))["ips"]:
                add_ip(ip, "spf:%s" % h)
    if failed:
        notes.append("DoH lookup failed: %s" % ", ".join(failed))
    candidates = []
    for ip, srcs in sorted(sources.items()):
        srcs = sorted(srcs)
        aux = all(s.startswith(("spf", "mx:")) for s in srcs)
        candidates.append({"ip": ip, "sources": srcs, "aux": aux})
    return {
        "records": {k: v for k, v in recs.items()}, "cnames": cnames,
        "cdn_hint": cdn_hint, "spf": spf_txts, "mx_hosts": mx_hosts,
        "notes": notes, "failed": failed,
    }, candidates


def cmd_origin(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    if not domain and getattr(args, "url", None):
        domain = norm_host(urllib.parse.urlparse(args.url).hostname or "")
    if not domain:
        log("  [!] origin requires -d DOMAIN or -u URL")
        return {}
    outdir = getattr(args, "out", None) or os.path.join("bh_out", domain)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_ips = getattr(args, "max_ips", None) or 20
    no_probe = bool(getattr(args, "no_probe", False))
    probe_aux = bool(getattr(args, "probe_aux", False))
    banner("CDN / ORIGIN DISCOVERY: %s" % domain)

    dns_rec, candidates = _origin_collect_dns(domain, timeout=timeout)
    for n in dns_rec.get("notes") or []:
        log("  [!] %s" % n)
    log("  [*] DNS: A=%d AAAA=%d CNAME=%d MX=%d SPF=%d | cdn hint=%s"
        % (len(dns_rec.get("records", {}).get("A") or []),
           len(dns_rec.get("records", {}).get("AAAA") or []),
           len(dns_rec.get("cnames") or []),
           len(dns_rec.get("mx_hosts") or []),
           len(dns_rec.get("spf") or []),
           dns_rec.get("cdn_hint") or "-"))

    hosts_data = _read_json_file(os.path.join(outdir, "hosts.json"))
    host_entries = []
    if isinstance(hosts_data, list):
        for h in hosts_data:
            if not isinstance(h, dict) or not h.get("host"):
                continue
            for ip in (h.get("ips") or []):
                try:
                    ipaddress.ip_address(str(ip))
                except Exception:
                    continue
                host_entries.append({"ip": str(ip),
                                     "sources": ["host:%s" % h["host"]], "aux": False})
    merged = {}
    for cand in candidates + host_entries:
        cur = merged.setdefault(cand["ip"], {"ip": cand["ip"], "sources": set(),
                                             "aux": True})
        cur["sources"] |= set(cand.get("sources") or [])
        cur["aux"] = cur["aux"] and bool(cand.get("aux"))
    all_cands = []
    for ip, cur in sorted(merged.items()):
        all_cands.append({"ip": ip, "sources": sorted(cur["sources"]),
                          "aux": bool(cur["aux"]),
                          "public": _origin_is_public_ip(ip)})
    aux_cands = [c for c in all_cands if c["aux"]]
    primary = [c for c in all_cands if not c["aux"]]
    log("  [*] %d candidate IP(s): %d primary, %d aux (SPF/MX)"
        % (len(all_cands), len(primary), len(aux_cands)))

    baseline_url = getattr(args, "url", None) or "https://%s/" % domain
    baseline = _origin_baseline_fetch(domain, baseline_url=baseline_url,
                                      timeout=timeout, delay=delay)
    if baseline and baseline.get("cdn"):
        log("  [+ ] baseline edge/CDN: %s (%s)"
            % (baseline["cdn"], ", ".join(baseline.get("cdn_headers") or []) or "hint"))

    probe_list = []
    if not no_probe:
        probe_list = [c for c in primary if c.get("public")]
        if probe_aux:
            probe_list += [c for c in aux_cands if c.get("public")]
    else:
        log("  [*] --no-probe: skipping Host-header HTTP probes")
    rec = {"domain": domain, "url": "https://%s/" % domain,
           "dns": {"cnames": dns_rec.get("cnames") or [],
                   "cdn_hint": dns_rec.get("cdn_hint"),
                   "mx_hosts": dns_rec.get("mx_hosts") or [],
                   "spf": dns_rec.get("spf") or [],
                   "failed": dns_rec.get("failed") or []},
           "baseline": None, "candidates": [], "aux_candidates": aux_cands,
           "findings": []}
    if baseline:
        rec["baseline"] = {
            "url": baseline.get("url"), "status": baseline.get("status"),
            "len": baseline.get("len"), "hash": baseline.get("hash"),
            "title": baseline.get("title"), "cdn": baseline.get("cdn"),
            "cdn_headers": baseline.get("cdn_headers") or [],
            "edge_headers": baseline.get("edge_headers") or [],
        }
    probed = probe_origin_candidates(domain, probe_list, timeout=timeout,
                                     delay=delay, baseline=baseline,
                                     max_ips=max_ips) if probe_list else {
        "candidates": [], "findings": []}
    rec["candidates"] = probed.get("candidates") or []
    rec["findings"] = probed.get("findings") or []
    emit({"event": "origin_probe", "module": "origin", "domain": domain,
          "cdn": (baseline or {}).get("cdn"),
          "candidate_ips": len(all_cands), "probed_ips": len(rec["candidates"]),
          "direct_origins": len(rec["findings"])})
    for f in rec["findings"]:
        log("  [!] %-5s %-24s %s | %s" % (
            f.get("severity", "info").upper(), f["type"], f.get("ip"),
            (f.get("evidence") or "")[:140]))
        emit({"event": "finding", "module": "origin",
              "url": f.get("url") or rec["url"], "type": f["type"],
              "severity": f.get("severity", "info"),
              "ref": f.get("ref") or f.get("ip"),
              "evidence": f.get("evidence")})
    if not rec["findings"]:
        log("  [-] no direct origin candidate confirmed")

    data = load_previous(outdir)
    data.setdefault("domain", domain)
    prev = {a["domain"]: a for a in (data.get("origin") or [])
            if isinstance(a, dict) and a.get("domain")}
    prev[domain] = rec
    data["origin"] = sorted(prev.values(), key=lambda x: str(x.get("domain") or ""))
    save_json(outdir, "origin.json", data["origin"])
    rp = write_report(outdir, domain, data)

    all_f = rec["findings"]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    summary_box("CDN / ORIGIN DISCOVERY COMPLETE", [
        ("candidate IPs", len(all_cands)),
        ("probed", len(rec["candidates"])),
        ("direct origins", len(all_f), BRED if all_f else GREEN),
        ("cdn", (baseline or {}).get("cdn") or "-"),
        ("report", rp),
    ])
    return data

# ------------------------------------------------------------ backups (v1.19)

BACKUPS_MAX_BODY = 512 * 1024
BACKUPS_MAX_SOURCES = 20
BACKUPS_MAX_CANDIDATES = 250
BACKUPS_SEED_PATHS = ("index.php", "index.html", "config.php", "app.js")
BACKUP_SUFFIXES = (".bak", ".old", ".orig", "~", ".save", ".swp", ".tmp", ".backup")
BACKUP_CODE_MARKERS = ("<?php", "<%", "function ", "class ", "def ", "import ",
                       "package ", "#include", "module.exports", "require(",
                       "require ", "from ")


def backup_mutation_paths(path):
    """Return [(mutated_path, label)] for one URL path (pure)."""
    p = str(path or "/")
    if "?" in p:
        p = p.split("?", 1)[0]
    if not p.startswith("/"):
        p = "/" + p
    if p == "/" or not p.strip("/"):
        return []
    out, seen = [], set()

    def add(cand, label):
        if cand and cand not in seen:
            seen.add(cand)
            out.append((cand, label))

    for suf in BACKUP_SUFFIXES:
        add(p + suf, "append " + suf)
    dirn, _, fname = p.rpartition("/")
    stem, dot, ext = fname.rpartition(".")
    if dot and stem and ext and len(ext) <= 8 and re.match(r"^[A-Za-z0-9]+$", ext):
        for suf in (".bak", ".old", ".zip", ".tar.gz"):
            add(dirn + "/" + stem + suf, "stem " + suf)
        add(dirn + "/." + fname + ".swp", "vim swp")
    return out


def backup_candidate_urls(url):
    p = urllib.parse.urlparse(str(url or ""))
    if p.scheme not in ("http", "https") or not p.netloc:
        return []
    origin = "%s://%s" % (p.scheme, p.netloc)
    return [(origin + cpath, label)
            for cpath, label in backup_mutation_paths(p.path or "/")]


def backup_validate_body(body, ctype=""):
    """Return a validated backup content kind or None (content-validated)."""
    b = str(body or "")
    if len(b.strip()) < 12:
        return None
    if _exposure_is_zip(b, ctype):
        return "zip"
    if _exposure_is_sql_dump(b):
        return "sql"
    if _exposure_is_env(b, ctype):
        return "env"
    if _exposure_is_package_json(b, ctype) or _exposure_is_composer_json(b, ctype):
        return "config"
    low = b.lower()
    if any(m in low for m in BACKUP_CODE_MARKERS):
        return "code"
    if "json" in str(ctype or "").lower():
        try:
            obj = json.loads(b)
        except Exception:
            obj = None
        if isinstance(obj, (dict, list)) and obj:
            return "json"
    if EXPOSURE_SENSITIVE_KEY_RE.search(b):
        return "secrets"
    return None


def backup_severity(kind, body):
    if kind == "env":
        return "critical" if EXPOSURE_SENSITIVE_KEY_RE.search(body or "") else "high"
    if kind in ("sql", "zip", "secrets"):
        return "high"
    if kind in ("code", "config", "json"):
        if EXPOSURE_SENSITIVE_KEY_RE.search(body or "") or \
                re.search(r"(?i)(?:password|secret|api[_-]?key|private key|token)", body or ""):
            return "high"
        return "medium"
    return "medium"


def _backups_soft_baseline(base, timeout=12):
    rnd = "bh404%08x" % random.getrandbits(32)
    st, _h, body = http(base.rstrip("/") + "/" + rnd, timeout=timeout,
                        follow_redirects=False, maxbody=32 * 1024)
    return {"status": st, "len": len(body or ""), "hash": _digest_text(body)}


def scan_backups_sources(sources, timeout=12, delay=0.0, threads=10,
                         max_candidates=BACKUPS_MAX_CANDIDATES, baseline_cache=None,
                         source_cache=None):
    """Mutate source URLs into backup paths, probe read-only GET, validate content."""
    baseline_cache = baseline_cache if baseline_cache is not None else {}
    source_cache = source_cache if source_cache is not None else {}
    sources = [u for u in (sources or []) if str(u).lower().startswith(("http://", "https://"))]
    tasks, seen_cand = [], set()
    for src in sources:
        if src not in source_cache:
            st, _h, body = http(src, timeout=timeout, follow_redirects=True,
                                maxbody=BACKUPS_MAX_BODY)
            if delay:
                time.sleep(delay)
            source_cache[src] = {"status": st, "hash": _digest_text(body)}
        for cand_url, label in backup_candidate_urls(src):
            if cand_url in seen_cand:
                continue
            seen_cand.add(cand_url)
            tasks.append((src, cand_url, label))
            if len(tasks) >= max(0, int(max_candidates or 0)):
                break
        if len(tasks) >= max(0, int(max_candidates or 0)):
            break
    origins = sorted({_url_origin(s) for s in sources if _url_origin(s)})
    for base in origins:
        if base not in baseline_cache:
            baseline_cache[base] = _backups_soft_baseline(base, timeout=timeout)

    def worker(task):
        src, cand_url, label = task
        base = _url_origin(src)
        st, hdrs, body = http(cand_url, timeout=timeout, follow_redirects=False,
                              maxbody=BACKUPS_MAX_BODY)
        if st <= 0 or st not in (200, 206):
            return None
        if is_challenge_response(hdrs, body):
            return {"base": base, "challenge": True}
        if is_waf_deny(hdrs, body):
            return None
        b = baseline_cache.get(base) or {}
        if b.get("status") == st and (b.get("hash") == _digest_text(body)
                                      or abs(len(body or "") - int(b.get("len") or 0)) < 60):
            return None
        sinfo = source_cache.get(src) or {}
        if sinfo.get("status") == 200 and sinfo.get("hash") == _digest_text(body):
            return None
        ctype = str((hdrs or {}).get("content-type") or "")
        kind = backup_validate_body(body, ctype)
        if not kind:
            return None
        sev = backup_severity(kind, body)
        snippet = _redact_evidence_text(body, limit=140)
        hit = {
            "source": src, "url": cand_url, "path": urllib.parse.urlparse(cand_url).path,
            "mutation": label, "kind": kind, "status": st, "len": len(body or ""),
            "ctype": ctype[:80], "hash": _digest_text(body), "severity": sev,
            "type": "backup-file", "snippet": snippet,
        }
        finding = {
            "type": "backup-file", "severity": sev, "ref": hit["path"],
            "url": cand_url,
            "evidence": "GET %s -> %d, %dB, %s | kind=%s | source=%s | %s" % (
                hit["path"], st, hit["len"], hit["ctype"] or "-", kind,
                urllib.parse.urlparse(src).path, snippet),
        }
        return {"base": base, "hit": hit, "finding": finding}

    raw = _run_probe_tasks(tasks, worker, threads, delay, "checking backup mutations")
    by_base, blocked = {}, set()
    for r in raw:
        if not isinstance(r, dict):
            continue
        if r.get("challenge"):
            blocked.add(r.get("base"))
            continue
        rec = by_base.setdefault(r["base"], {"base": r["base"], "hits": [],
                                             "findings": []})
        rec["hits"].append(r["hit"])
        rec["findings"].append(r["finding"])
    records = []
    for base in origins:
        rec = by_base.get(base) or {"base": base, "hits": [], "findings": []}
        rec["checked"] = len([t for t in tasks if _url_origin(t[0]) == base])
        rec["blocked"] = base in blocked
        records.append(rec)
    return records


def _backups_discover_sources(domain, outdir, timeout, max_urls):
    """Collect source URLs from urls.json/dirs.json + root seed paths."""
    out, seen = [], set()

    def add(u):
        u = str(u or "").strip()
        if not u.lower().startswith(("http://", "https://")):
            return
        h = (urllib.parse.urlparse(u).hostname or "").lower()
        if domain and h and not is_sub_of(h, domain):
            return
        u = u.split("#", 1)[0]
        if u in seen:
            return
        seen.add(u)
        out.append(u)

    obj = _load_urls_obj(outdir)
    for key in ("file_urls", "kw_urls", "param_urls", "urls"):
        for u in (obj.get(key) or []):
            add(u)
            if len(out) >= max_urls:
                break
        if len(out) >= max_urls:
            break
    dirs = _read_json_file(os.path.join(outdir, "dirs.json"))
    if isinstance(dirs, list):
        for d in dirs:
            if isinstance(d, dict) and d.get("url"):
                add(d["url"])
            if len(out) >= max_urls:
                break
    if domain and len(out) < max_urls:
        try:
            bases, _stats = _probe_origin_bases(domain, outdir, timeout=timeout,
                                                 max_urls=2)
        except Exception:
            bases = []
        for base in bases[:2]:
            for seed in BACKUPS_SEED_PATHS:
                add(base.rstrip("/") + "/" + seed)
                if len(out) >= max_urls:
                    break
    return out[:max_urls]


def cmd_backups(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    threads = min(getattr(args, "threads", None) or 10, 20)
    max_urls = getattr(args, "max_urls", None) or BACKUPS_MAX_SOURCES
    max_candidates = getattr(args, "max_candidates", None) or BACKUPS_MAX_CANDIDATES
    banner("BACKUP MUTATION SCAN: %s" % (url or domain))

    if url:
        origin = _url_origin(url)
        p = urllib.parse.urlparse(url).path or "/"
        if p in ("", "/"):
            sources = [origin.rstrip("/") + "/" + s for s in BACKUPS_SEED_PATHS]
        else:
            sources = [url]
        sources = sources[:max_urls]
    elif domain:
        log("  [*] collecting source URLs from urls.json / dirs.json / live origins...")
        sources = _backups_discover_sources(domain, outdir, timeout, max_urls)
        if not sources:
            log("  [!] no source URLs found (pass -u URL or run recon/urls -d %s first)" % domain)
    else:
        sources = []
    log("  [*] %d source URL(s), max %d candidate mutations, %d thread(s), delay %.2fs"
        % (len(sources), max_candidates, threads, delay))
    records = scan_backups_sources(sources, timeout=timeout, delay=delay,
                                   threads=threads, max_candidates=max_candidates)
    for rec in records:
        if rec.get("blocked"):
            log("  [!] %s returns a challenge page — backup checks incomplete" % rec["base"])
        for hit in rec["hits"]:
            log("  [+] BACKUP %-8s %s | %s" % (
                hit["severity"].upper(), hit["url"],
                (hit.get("snippet") or "")[:100]))
            emit({"event": "backup", "module": "backups", "url": hit["url"],
                  "source": hit["source"], "mutation": hit["mutation"],
                  "status": hit["status"], "len": hit["len"], "kind": hit["kind"],
                  "severity": hit["severity"]})
        for f in rec["findings"]:
            emit({"event": "finding", "module": "backups",
                  "url": f.get("url") or rec["base"], "type": f["type"],
                  "severity": f["severity"], "ref": f.get("ref"),
                  "evidence": f.get("evidence")})

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["base"]: a for a in (data.get("backups") or [])
            if isinstance(a, dict) and a.get("base")}
    for rec in records:
        prev[rec["base"]] = rec
    data["backups"] = sorted(prev.values(), key=lambda x: str(x.get("base") or ""))
    save_json(outdir, "backups.json", data["backups"])
    rp = write_report(outdir, host, data)

    hits_n = sum(len(r.get("hits") or []) for r in records)
    all_f = [f for r in records for f in (r.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    summary_box("BACKUP MUTATION SCAN COMPLETE", [
        ("sources", len(sources)),
        ("hits", hits_n, BRED if hits_n else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data

# -------------------------------------------------------------- crawl (v1.19)

CRAWL_MAX_BODY = 512 * 1024
CRAWL_MAX_PAGES = 30
CRAWL_MAX_DEPTH = 2
CRAWL_MAX_URLS = 5000
CRAWL_STATIC_RE = re.compile(
    r"(?i)\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|ico|bmp|woff2?|ttf|eot|otf|"
    r"mp4|webm|mp3|wav|ogg|avi|mov|pdf|zip|gz|tar|rar|7z|docx?|xlsx?|pptx?|"
    r"csv|xls|ppt|map|wasm)(?:$|\?)")
CRAWL_FETCH_SKIP_RE = re.compile(
    r"(?i)(?:logout|signout|sign-out|log-out|delete|destroy|unsubscribe|"
    r"(?:^|[/?&])remove(?:[/?&=]|$))")


def crawl_extract_links(html, base_url, domain):
    """Same-domain links from one HTML page (anchors + script/link assets), deduped."""
    links = extract_page_urls(html or "", base_url, domain, include_links=True)
    return sorted(urllib.parse.urldefrag(u)[0] for u in links if u)


def crawl_parse_sitemap(xml, base_url, domain):
    """Extract same-domain <loc> URLs from a sitemap/sitemap-index document (pure)."""
    out = set()
    for m in re.finditer(r"(?is)<loc>\s*(.*?)\s*</loc>", xml or ""):
        raw = m.group(1).strip()
        raw = raw.replace("&amp;", "&").replace("&#038;", "&")
        u = _same_domain_url(raw, base_url, domain)
        if u:
            out.add(urllib.parse.urldefrag(u)[0])
    return sorted(out)


def crawl_is_page_url(url):
    """True when a same-domain URL is worth fetching as an HTML page (pure)."""
    try:
        p = urllib.parse.urlparse(str(url or ""))
    except Exception:
        return False
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    path = p.path or "/"
    if CRAWL_STATIC_RE.search(path):
        return False
    if CRAWL_FETCH_SKIP_RE.search(path) or CRAWL_FETCH_SKIP_RE.search(p.query or ""):
        return False
    return True


def crawl_site(start_urls, domain, timeout=12, delay=0.0, max_pages=CRAWL_MAX_PAGES,
               max_depth=CRAWL_MAX_DEPTH):
    """Bounded same-origin BFS crawl. Returns a dict with pages, urls, stats.

    Fetch-only GETs. Logout/delete/destructive-looking URLs and static assets are
    never fetched as pages (assets are still recorded in the discovered URL set).
    robots.txt/sitemap.xml are harvested at the start origin.
    """
    domain = norm_host(domain)
    start_urls = [u for u in (start_urls or [])
                  if str(u).lower().startswith(("http://", "https://"))]
    pages, discovered = [], set()
    stats = {"queued": 0, "fetched": 0, "skipped_static": 0, "skipped_unsafe": 0,
             "challenge": 0, "errors": 0, "robots": 0, "sitemaps": 0, "sitemap_urls": 0,
             "max_pages": max(0, int(max_pages or 0)),
             "max_depth": max(0, int(max_depth or 0))}
    if not start_urls or stats["max_pages"] <= 0:
        return {"domain": domain, "start": start_urls[:1], "pages": pages,
                "urls": [], "stats": stats}

    origins = []
    for u in start_urls:
        o = _url_origin(u)
        if o and o not in origins:
            origins.append(o)

    # Harvest robots.txt + sitemap.xml per start origin (bounded).
    sitemap_queue = []
    for origin in origins[:2]:
        if delay:
            time.sleep(delay)
        st, hdrs, body = http(origin.rstrip("/") + "/robots.txt", timeout=timeout,
                              follow_redirects=True, maxbody=200 * 1024)
        if st == 200 and body and not is_challenge_response(hdrs, body):
            stats["robots"] += 1
            r_urls, _paths, _notes = parse_robots(body, origin.rstrip("/") + "/", domain)
            for u in sorted(r_urls):
                if u not in sitemap_queue:
                    sitemap_queue.append(u)
        for sm in (origin.rstrip("/") + "/sitemap.xml",):
            if sm not in sitemap_queue:
                sitemap_queue.append(sm)
    seen_sitemaps = set()
    while sitemap_queue and stats["sitemaps"] < 4:
        sm = sitemap_queue.pop(0)
        if sm in seen_sitemaps:
            continue
        seen_sitemaps.add(sm)
        if delay:
            time.sleep(delay)
        st, hdrs, body = http(sm, timeout=timeout, follow_redirects=True,
                              maxbody=CRAWL_MAX_BODY)
        if st != 200 or not body or is_challenge_response(hdrs, body):
            continue
        low = body[:4000].lower()
        if "<sitemapindex" in low:
            for child in crawl_parse_sitemap(body, sm, domain):
                if child not in seen_sitemaps and child not in sitemap_queue:
                    sitemap_queue.append(child)
            stats["sitemaps"] += 1
            continue
        if "<urlset" not in low and "<loc>" not in low:
            continue
        stats["sitemaps"] += 1
        locs = crawl_parse_sitemap(body, sm, domain)
        stats["sitemap_urls"] += len(locs)
        for u in locs:
            discovered.add(u)

    queue, seen = [], set()
    for u in start_urls:
        if u not in seen:
            seen.add(u)
            queue.append((u, 0))
    stats["queued"] = len(queue)
    fetched = 0
    while queue and fetched < stats["max_pages"]:
        url, depth = queue.pop(0)
        if not crawl_is_page_url(url):
            if CRAWL_FETCH_SKIP_RE.search(url):
                stats["skipped_unsafe"] += 1
            else:
                stats["skipped_static"] += 1
            continue
        if delay:
            time.sleep(delay)
        st, hdrs, body = http(url, timeout=timeout, follow_redirects=True,
                              maxbody=CRAWL_MAX_BODY)
        fetched += 1
        stats["fetched"] = fetched
        if st <= 0:
            stats["errors"] += 1
            pages.append({"url": url, "status": 0, "depth": depth, "links": 0})
            continue
        if is_challenge_response(hdrs, body) or is_waf_deny(hdrs, body):
            stats["challenge"] += 1
            pages.append({"url": url, "status": st, "depth": depth, "links": 0,
                          "blocked": True})
            continue
        title = ""
        m = TITLE_RE.search(body or "")
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        ctype = str((hdrs or {}).get("content-type") or "")
        links = []
        if "html" in ctype.lower() or "<a" in (body or "")[:20000].lower() or \
                "<script" in (body or "")[:20000].lower():
            links = crawl_extract_links(body, url, domain)
        page_links = 0
        for lu in links:
            discovered.add(lu)
            if lu in seen:
                continue
            if not crawl_is_page_url(lu):
                continue
            if depth + 1 > stats["max_depth"]:
                continue
            seen.add(lu)
            queue.append((lu, depth + 1))
            page_links += 1
        pages.append({
            "url": url, "final_url": url, "status": st, "depth": depth,
            "len": len(body or ""), "title": title, "ctype": ctype[:80],
            "links": page_links,
        })
    stats["queued"] = len(seen)
    stats["discovered"] = len(discovered)
    stats["pending"] = max(0, len(queue))
    urls = sorted(u for u in discovered
                  if is_sub_of((urllib.parse.urlparse(u).hostname or "").lower(), domain))
    return {"domain": domain, "start": start_urls[:1], "pages": pages,
            "urls": urls, "stats": stats}


def _crawl_merge_into_urls(outdir, domain, crawl_urls, max_urls=CRAWL_MAX_URLS):
    """Merge crawled URLs into urls.json (re-triage existing + new); returns counts."""
    data = load_previous(outdir)
    existing = [u for u in (data.get("urls") or []) if isinstance(u, str)]
    merged = sorted(set(existing) | set(crawl_urls))
    if len(merged) > max_urls:
        merged = merged[:max_urls]
    params, files, kw = triage_urls(merged)
    data.update({
        "domain": domain,
        "urls": merged,
        "param_urls": params,
        "file_urls": files,
        "kw_urls": kw,
        "js_files": collect_js(merged),
    })
    save_json(outdir, "urls.json", data)
    return {"urls": len(merged), "new_urls": len(set(merged) - set(existing)),
            "params": len(params), "files": len(files), "kw": len(kw),
            "js_files": len(data["js_files"])}


def cmd_crawl(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
        if not domain:
            domain = norm_host(host)
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_pages = getattr(args, "max_pages", None) or CRAWL_MAX_PAGES
    max_depth = getattr(args, "max_depth", None)
    if max_depth is None:
        max_depth = CRAWL_MAX_DEPTH
    banner("SAME-ORIGIN CRAWL: %s" % (url or domain or outdir))

    seeds = []
    if url:
        seeds = [url]
    elif domain:
        cached = _load_urls_obj(outdir)
        cached_urls = [u for u in (cached.get("urls") or []) if isinstance(u, str)]
        seeds = ["https://%s/" % domain, "http://%s/" % domain]
        # Try https root first; crawl_site treats each seed as depth-0.
        # If https fails to answer, keep http as fallback seed too.
        for u in cached_urls[:5]:
            if crawl_is_page_url(u) and u not in seeds:
                seeds.append(u)
    if not seeds:
        log("  [!] crawl requires -d DOMAIN or -u URL")
        return {}

    # Root fallback: if the first https root doesn't respond at all, drop it from seeds
    # so the crawl budget goes to the http fallback instead of burning a page slot.
    if not url and domain and seeds and seeds[0] == "https://%s/" % domain:
        if delay:
            time.sleep(delay)
        st0, _h0, _b0 = http(seeds[0], timeout=timeout, follow_redirects=True,
                             maxbody=64 * 1024)
        if st0 <= 0 and len(seeds) > 1 and seeds[1] == "http://%s/" % domain:
            seeds = seeds[1:]

    log("  [*] %d seed(s), max %d page(s), depth %d, delay %.2fs"
        % (len(seeds), max_pages, max_depth, delay))
    result = crawl_site(seeds, domain or host, timeout=timeout, delay=delay,
                        max_pages=max_pages, max_depth=max_depth)
    st = result["stats"]
    log("  [*] fetched %d page(s) | discovered %d url(s) | robots %d | sitemaps %d (%d urls)"
        % (st.get("fetched", 0), st.get("discovered", 0), st.get("robots", 0),
           st.get("sitemaps", 0), st.get("sitemap_urls", 0)))
    if st.get("challenge"):
        log("  [!] %d page(s) returned a bot-challenge/block page — crawl incomplete"
            % st["challenge"])
    if st.get("errors"):
        log("  [!] %d page fetch error(s)" % st["errors"])
    for pg in result["pages"]:
        log("  [%s] %-3s depth=%d links=%-3d %s" % (
            "!" if pg.get("blocked") else "+", pg.get("status"),
            pg.get("depth", 0), pg.get("links", 0), pg.get("url")))

    merge = _crawl_merge_into_urls(outdir, domain or host, result.get("urls") or [])
    log("  [+] urls.json: %d total (%d new) | params %d | files %d | js %d"
        % (merge["urls"], merge["new_urls"], merge["params"], merge["files"],
           merge["js_files"]))

    record = {
        "domain": domain or host, "start": result.get("start") or seeds[:1],
        "pages": result.get("pages") or [], "urls": result.get("urls") or [],
        "stats": st, "merged": merge,
        "findings": [],
    }
    data = load_previous(outdir)
    data.setdefault("domain", domain or host)
    data["crawl"] = record
    save_json(outdir, "crawl.json", record)
    emit({"event": "crawl", "module": "crawl", "domain": domain or host,
          "pages": len(record["pages"]), "urls": len(record["urls"]),
          "new_urls": merge["new_urls"], "fetched": st.get("fetched", 0),
          "challenges": st.get("challenge", 0)})
    rp = write_report(outdir, domain or host, data)
    summary_box("SAME-ORIGIN CRAWL COMPLETE", [
        ("pages", len(record["pages"]), GREEN if record["pages"] else YELLOW),
        ("urls found", len(record["urls"])),
        ("new urls", merge["new_urls"], YELLOW if merge["new_urls"] else ""),
        ("js files", merge["js_files"]),
        ("report", rp),
    ])
    return data


# ----------------------------------------------------------------- commands

def cmd_recon(args):
    domain = norm_host(args.domain)
    outdir = args.out or os.path.join("bh_out", domain)
    banner("RECON: %s" % domain)

    wild = detect_wildcard(domain)
    if wild:
        log("  [!] wildcard DNS detected -> %s (filtering later)" % ", ".join(sorted(wild)))

    log("  [*] enumerating passive sources...")
    subs = enumerate_subdomains(domain, threads=args.threads)
    log("  [*] total unique subdomains: %d" % len(subs))

    if wild:
        filtered = []
        for h in subs:
            ips = set(resolve(h))
            if ips and ips.issubset(wild):
                continue
            filtered.append(h)
        log("  [*] after wildcard filter: %d" % len(filtered))
        subs = filtered

    log("  [*] probing live hosts...")
    hosts = []
    prog = Progress(len(subs), "probing hosts")
    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        futs = {ex.submit(probe_host, h, args.timeout): h for h in subs}
        for fut in as_completed(futs):
            try:
                r = fut.result()
            except Exception:
                r = None
            prog.update()
            if r:
                prog.clear()
                hosts.append(r)
                log("  [+] %s %-45s %s" % (
                    paint("%-3s" % r["status"], BOLD, status_color(r["status"])),
                    r["host"], paint(", ".join(r["tech"][:3]) or "-", DIM)))
                emit({"event": "host", "module": "recon", "host": r["host"],
                      "status": r["status"], "url": r.get("url"),
                      "server": r.get("server"), "tech": r.get("tech") or [],
                      "missing_headers": r.get("headers_missing") or []})
    prog.clear()

    all_hosts = []
    seen = {h["host"] for h in hosts}
    for h in subs:
        if h not in seen:
            all_hosts.append({"host": h, "status": 0, "ips": resolve(h)})
    all_hosts = hosts + all_hosts

    data = load_previous(outdir)
    data["domain"] = domain
    data["hosts"] = all_hosts
    jp = save_json(outdir, "hosts.json", all_hosts)
    rp = write_report(outdir, domain, data)
    missing_hdrs = sum(len(h.get("headers_missing") or []) for h in hosts)
    summary_box("RECON COMPLETE", [
        ("live hosts", "%d / %d" % (len(hosts), len(subs)), GREEN if hosts else YELLOW),
        ("tech stack", " | ".join(sorted({t for h in hosts for t in (h.get("tech") or [])})[:4]) or "-"),
        ("sec headers", "%d missing" % missing_hdrs, YELLOW if missing_hdrs else GREEN),
        ("json", jp),
        ("report", rp),
    ])
    return data


def cmd_urls(args):
    domain = norm_host(args.domain)
    outdir = args.out or os.path.join("bh_out", domain)
    banner("URL HARVEST: %s" % domain)

    urls = set()
    log("  [*] wayback...")
    wb = urls_wayback(domain, args.limit)
    log("  [+] wayback: %d" % len(wb))
    urls |= wb

    log("  [*] commoncrawl...")
    cc = urls_commoncrawl(domain, args.limit)
    log("  [+] commoncrawl: %d" % len(cc))
    urls |= cc

    log("  [*] alienvault otx...")
    otx = urls_otx(domain, args.limit)
    log("  [+] otx: %d" % len(otx))
    urls |= otx

    log("  [*] urlscan...")
    us = urls_urlscan(domain, args.limit)
    log("  [+] urlscan: %d" % len(us))
    urls |= us

    log("  [*] live html assets...")
    live, lstats = live_discover(domain, timeout=args.timeout)
    for note in lstats.get("notes") or []:
        log("  [!] %s" % note)
    log("  [+] live html: %d urls (%d pages)" % (len(live), lstats.get("pages", 0)))
    urls |= live

    urls = sorted(u for u in urls if is_sub_of((urllib.parse.urlparse(u).hostname or "").lower(), domain))[: args.limit]
    params, files, kw = triage_urls(urls)
    log("  [*] total %d | params %d | files %d | keyword %d" % (len(urls), len(params), len(files), len(kw)))

    data = load_previous(outdir)
    data.update({
        "domain": domain,
        "urls": urls,
        "param_urls": params,
        "file_urls": files,
        "kw_urls": kw,
        "js_files": collect_js(urls),
    })
    save_json(outdir, "urls.json", data)
    rp = write_report(outdir, domain, data)
    summary_box("URL HARVEST COMPLETE", [
        ("urls", len(urls)),
        ("params", len(params), YELLOW if params else ""),
        ("files", len(files), YELLOW if files else ""),
        ("keywords", len(kw), YELLOW if kw else ""),
        ("js files", len(collect_js(urls))),
        ("report", rp),
    ])
    return data


def cmd_secrets(args):
    domain = norm_host(args.domain) if args.domain else None
    outdir = args.out or os.path.join("bh_out", domain or "js_scan")
    banner("JS SECRET HUNT: %s" % (domain or args.url))

    urls = []
    if args.url:
        urls = [args.url]
    elif domain:
        uj = os.path.join(outdir, "urls.json")
        if os.path.exists(uj):
            try:
                with open(uj, encoding="utf-8") as f:
                    urls = json.load(f).get("js_files", []) or []
            except Exception:
                urls = []
        log("  [*] discovering live JS from HTML...")
        live, lstats = live_discover(domain, timeout=args.timeout)
        live_js = collect_js(live)
        if live_js:
            log("  [+] live discovery: %d JS file(s)" % len(live_js))
        urls = sorted(set(urls) | set(live_js))
        if not urls:
            log("  [!] no live JS files; trying archive sources")
            urls = collect_js(urls_wayback(domain, args.limit) | urls_commoncrawl(domain, args.limit))
    if not urls:
        log("  [-] no JS files found")
        data = load_previous(outdir)
        data["domain"] = domain
        data["js_files"] = []
        save_json(outdir, "secrets.json", data.get("js_hits") or [])
        rp = write_report(outdir, domain or "js_scan", data)
        summary_box("JS SECRET HUNT COMPLETE", [
            ("scanned", 0),
            ("with findings", 0),
            ("secret hits", 0, GREEN),
            ("report", rp),
        ])
        return data

    urls = urls[: args.max_js]
    log("  [*] scanning %d JS files..." % len(urls))
    hits = hunt_js(urls, threads=args.threads, timeout=args.timeout)
    total = sum(len(h["secrets"]) for h in hits)
    log("  [+] %d files with findings, %d secret hits" % (len(hits), total))

    for h in hits[:20]:
        for name, val in h["secrets"][:5]:
            log("  [!] %-22s %s" % (name, val[:90]))
    for h in hits:
        for name, val in h["secrets"]:
            emit({"event": "secret", "module": "secrets", "url": h["url"],
                  "name": name, "value": val})

    data = load_previous(outdir)
    merged = {r["url"]: r for r in (data.get("js_hits") or []) if isinstance(r, dict) and r.get("url")}
    for r in hits:
        merged[r["url"]] = r
    data.update({"domain": domain, "js_files": urls, "js_hits": list(merged.values())})
    save_json(outdir, "secrets.json", data["js_hits"])
    rp = write_report(outdir, domain or "js_scan", data)
    summary_box("JS SECRET HUNT COMPLETE", [
        ("scanned", len(urls)),
        ("with findings", len(hits), YELLOW if hits else ""),
        ("secret hits", total, BRED if total else GREEN),
        ("report", rp),
    ])
    return data


DIR_PRESETS = {
    "backup": ("index.php.bak", "index.bak", "index.old", "backup.bak", "www.zip",
               "site.zip", "backup.zip", "backup.tar.gz", "dump.sql", "backup.sql",
               "db.sql", "old", "backup", "dump", "copy", "orig", "archive"),
    "config": (".env", ".env.local", ".env.backup", "config.php", "config.php.bak",
               "settings.py", "wp-config.php", "wp-config.php.bak",
               "configuration.php", "appsettings.json", "web.config",
               "application.yml", "application.properties", "database.yml",
               "credentials.json", "secrets.json"),
    "cms": ("wp-admin", "wp-config.php", "wp-content", "xmlrpc.php", "administrator",
            "joomla", "sites/all", "sites/default/files", "typo3", "adminer.php",
            "user/login", "core/misc/drupal.js", "media/js"),
    "api": ("api", "v1", "v2", "swagger", "swagger.json", "openapi.json", "graphql",
            "graphiql", "playground", "api-docs", "redoc", "api/v1", "rest",
            "api/health", "api/status", "graphql/console"),
    "dev": (".git", ".git/config", ".git/HEAD", ".svn", ".svn/entries", ".hg",
            "server-status", "server-info", "debug", "console", "actuator",
            "actuator/env", "actuator/health", "trace", "phpinfo.php", "info.php",
            ".DS_Store", ".idea", ".vscode", "metrics", "debug/pprof/"),
}
EXT_PRESETS = {
    "backup": "bak,old,orig,save,swp,bkp,copy,zip,tar,gz,sql,dump",
    "web": "html,htm,txt,bak,old",
    "src": "php,asp,aspx,jsp,js,ts,py,rb,java,go",
}


def cmd_dirs(args):
    base = args.url.rstrip("/")
    host = urllib.parse.urlparse(base).hostname or "target"
    outdir = args.out or os.path.join("bh_out", host)
    banner("DIR BRUTE: %s" % base)

    words = DEFAULT_WORDLIST
    if args.wordlist:
        with open(args.wordlist, encoding="utf-8", errors="replace") as f:
            words = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    preset = (getattr(args, "preset", None) or "").strip().lower()
    if preset:
        extra = DIR_PRESETS.get(preset)
        if not extra:
            log("  [!] unknown --preset %r (allowed: %s)"
                % (preset, ", ".join(sorted(DIR_PRESETS))))
        else:
            before = len(words)
            words = list(words) + [w for w in extra if w not in words]
            log("  [*] preset %s: +%d word(s)" % (preset, len(words) - before))
    log("  [*] %d words, %d threads" % (len(words), args.threads))

    ext = None
    if args.ext:
        key = str(args.ext).strip().lower()
        ext_src = EXT_PRESETS.get(key, args.ext)
        if key in EXT_PRESETS:
            log("  [*] ext preset %s: %s" % (key, ext_src))
        ext = ext_src.split(",")
    found = brute_dirs(base, words, threads=args.threads, timeout=args.timeout,
                       extra_ext=ext, delay=args.delay)
    for r in found:
        emit({"event": "path", "module": "dirs", "url": r["url"],
              "status": r["status"], "len": r["len"],
              "redirect": r.get("redirect")})

    data = load_previous(outdir)
    data.setdefault("domain", host)
    data["dirs"] = found
    save_json(outdir, "dirs.json", found)
    rp = write_report(outdir, host, data)
    summary_box("DIR BRUTE COMPLETE", [
        ("found", len(found), GREEN if found else YELLOW),
        ("words", len(words)),
        ("report", rp),
    ])
    return data


def _load_urls_obj(outdir):
    uj = os.path.join(outdir, "urls.json")
    if os.path.exists(uj):
        try:
            with open(uj, encoding="utf-8") as f:
                obj = json.load(f)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return {}


def cmd_fuzz(args):
    domain = norm_host(args.domain) if args.domain else None
    if args.url:
        host = urllib.parse.urlparse(args.url).hostname or "target"
    else:
        host = domain or "target"
    outdir = args.out or os.path.join("bh_out", host)
    banner("PARAM FUZZ: %s" % (args.url or domain))

    findings = []

    def record(f, u):
        findings.append(f)
        sev = f.get("severity", "info")
        loc = f.get("location")
        extra = "" if (not loc or loc == "query") else " [%s]" % loc
        log("  [%s] %-9s %-20s %s param=%s%s" % (
            "!" if sev in ("high", "medium") else "+", sev.upper(),
            f["type"], u, f["param"], extra))
        emit({"event": "finding", "module": "fuzz", "url": u, "param": f["param"],
              "location": loc, "type": f["type"], "severity": sev,
              "payload": f.get("payload"), "evidence": f.get("evidence")})

    post_json = getattr(args, "post_json", None)
    post_form = getattr(args, "post_form", None)
    body_mode = bool(post_json or post_form)

    urls = []
    if body_mode:
        urls = [args.url] if args.url else []
        if not urls:
            log("  [!] --post-json / --post-form require -u URL")
        else:
            u = urls[0]
            if post_json:
                tpl = post_json
                if tpl.startswith("@"):
                    try:
                        with open(tpl[1:], encoding="utf-8") as f:
                            tpl = f.read()
                    except Exception as e:
                        log("  [-] cannot read JSON template: %s" % e)
                        tpl = None
                if tpl is not None:
                    log("  [*] POST JSON body fuzzing (opt-in): %s | max %d fields | delay %.2fs"
                        % (u, args.max_params, args.delay))
                    try:
                        res = fuzz_json_body(u, tpl, timeout=args.timeout,
                                             delay=args.delay,
                                             max_params=args.max_params)
                    except Exception as e:
                        log("  [-] %s error: %s" % (u, e))
                        res = []
                    for f in res:
                        record(f, u)
            else:
                log("  [*] POST form body fuzzing (opt-in): %s | max %d fields | delay %.2fs"
                    % (u, args.max_params, args.delay))
                try:
                    res = fuzz_form_body(u, post_form, timeout=args.timeout,
                                         delay=args.delay,
                                         max_params=args.max_params)
                except Exception as e:
                    log("  [-] %s error: %s" % (u, e))
                    res = []
                for f in res:
                    record(f, u)
    else:
        if args.url:
            urls = [args.url]
        else:
            obj = _load_urls_obj(outdir)
            for key in ("param_urls", "kw_urls", "urls"):
                for u in obj.get(key) or []:
                    if "?" in u and u not in urls:
                        urls.append(u)
            if not urls and domain:
                live, _ = live_discover(domain, timeout=args.timeout)
                urls = [u for u in sorted(live) if "?" in u]
        urls = urls[: args.max_urls]
        if not urls:
            log("  [!] no parameterized URLs found (run `bh.py urls -d %s` first, or pass -u 'URL?p=1')"
                % (domain or "target"))

        log("  [*] fuzzing %d URL(s), max %d params each, delay %.2fs"
            % (len(urls), args.max_params, args.delay))
        crlf_on = not getattr(args, "no_crlf", False)
        idor_on = not getattr(args, "no_idor", False)
        for u in urls:
            try:
                res = fuzz_url(u, timeout=args.timeout, delay=args.delay,
                               max_params=args.max_params,
                               crlf=crlf_on, idor=idor_on)
            except Exception as e:
                log("  [-] %s error: %s" % (u, e))
                continue
            for f in res:
                record(f, u)

    probe_url = args.url or ("https://%s/" % domain if domain else None)
    host_header = []
    if probe_url and not args.no_host_header:
        log("  [*] host-header probes on %s" % probe_url)
        host_header = check_host_header(probe_url, timeout=args.timeout)
        for h in host_header:
            if h.get("reflected"):
                log("  [!] HOST-HEADER %s reflected via %s" % (probe_url, h["header"]))
                emit({"event": "finding", "module": "fuzz", "subtype": "host-header",
                      "url": probe_url, "header": h["header"], "severity": "medium",
                      "evidence": h.get("evidence")})

    method_findings = []
    if probe_url and not getattr(args, "no_methods", False):
        log("  [*] HTTP method probes (OPTIONS/TRACE) on %s" % probe_url)
        try:
            method_findings = probe_http_methods(probe_url, timeout=args.timeout)
        except Exception as e:
            log("  [-] method probe error: %s" % e)
        for f in method_findings:
            record(f, probe_url)

    data = load_previous(outdir)
    data.setdefault("domain", host)
    old = [f for f in (data.get("fuzz") or []) if f.get("url") not in set(urls)]
    merged = old + findings
    data["fuzz"] = merged
    data["host_header"] = host_header or (data.get("host_header") or [])
    save_json(outdir, "fuzz.json", {"findings": merged, "host_header": data["host_header"]})
    rp = write_report(outdir, host, data)
    high = len([f for f in findings if f.get("severity") in ("high", "medium")])
    hh_hits = len([h for h in host_header if h.get("reflected")])
    meth_hits = len(method_findings)
    summary_box("PARAM FUZZ COMPLETE", [
        ("urls", len(urls)),
        ("findings", "%d (%d med/high)" % (len(findings), high), BRED if high else GREEN),
        ("host header", "%d reflected" % hh_hits, BRED if hh_hits else GREEN),
        ("methods", "%d finding(s)" % meth_hits, BRED if meth_hits else GREEN),
        ("report", rp),
    ])
    return data


def cmd_cors(args):
    domain = norm_host(args.domain) if args.domain else None
    if args.url:
        host = urllib.parse.urlparse(args.url).hostname or "target"
    else:
        host = domain or "target"
    outdir = args.out or os.path.join("bh_out", host)
    banner("CORS CHECK: %s" % (args.url or domain))

    urls = []
    if args.url:
        urls = [args.url]
    else:
        home = "https://%s/" % domain
        obj = _load_urls_obj(outdir)
        urls = [home]
        for u in (obj.get("param_urls") or []) + (obj.get("urls") or []):
            if u not in urls and ("?" in u or "/api" in u or "/rest" in u):
                urls.append(u)
        if len(urls) == 1:
            live, _ = live_discover(domain, timeout=args.timeout)
            for u in sorted(live):
                if u not in urls and ("?" in u or "/api" in u or "/rest" in u):
                    urls.append(u)
    urls = urls[: args.max_urls]
    log("  [*] checking %d URL(s)" % len(urls))

    results, hits = [], 0
    for u in urls:
        try:
            r = check_cors(u, timeout=args.timeout)
        except Exception as e:
            log("  [-] %s error: %s" % (u, e))
            continue
        results.append(r)
        for f in r["findings"]:
            hits += 1
            log("  [!] %-6s %-24s %s | %s" % (
                f["severity"].upper(), f["type"], u, f["evidence"]))
            emit({"event": "finding", "module": "cors", "url": u,
                  "type": f["type"], "severity": f["severity"],
                  "evidence": f.get("evidence")})

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {c["url"]: c for c in (data.get("cors") or [])
            if isinstance(c, dict) and c.get("url")}
    for r in results:
        prev[r["url"]] = r
    data["cors"] = list(prev.values())
    save_json(outdir, "cors.json", data["cors"])
    rp = write_report(outdir, host, data)
    high = sum(1 for r in results for f in r["findings"] if f["severity"] == "high")
    summary_box("CORS CHECK COMPLETE", [
        ("urls", len(results)),
        ("findings", hits, BRED if high else (YELLOW if hits else GREEN)),
        ("high", high),
        ("report", rp),
    ])
    return data


def cmd_takeover(args):
    if args.url:
        targets = [norm_host(urllib.parse.urlparse(args.url).hostname or args.url)]
        host = targets[0]
        outdir = args.out or os.path.join("bh_out", host)
    else:
        domain = norm_host(args.domain)
        host = domain
        outdir = args.out or os.path.join("bh_out", host)
        targets = []
        hj = os.path.join(outdir, "hosts.json")
        if os.path.exists(hj):
            try:
                with open(hj, encoding="utf-8") as f:
                    rows = json.load(f)
                targets = [r["host"] for r in rows
                           if isinstance(r, dict) and r.get("host")]
            except Exception:
                targets = []
        if not targets:
            targets = [domain, "www." + domain]
        targets = list(dict.fromkeys(targets))
    banner("TAKEOVER CHECK: %s" % host)
    log("  [*] checking %d host(s) via DoH CNAME + fingerprints" % len(targets))

    results = []
    workers = max(1, min(args.threads, 10))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(check_takeover, h, args.timeout): h for h in targets}
        for fut in as_completed(futs):
            h = futs[fut]
            try:
                r = fut.result()
            except Exception as e:
                log("  [-] %s error: %s" % (h, e))
                continue
            results.append(r)
            v = r["verdict"]
            if v == "confirmed":
                log("  [!] CONFIRMED   %-40s %s | %s" % (h, r.get("provider") or "-", r["evidence"]))
            elif v == "dangling-dns":
                log("  [!] DANGLING    %-40s -> %s (no A/AAAA)" % (h, (r.get("cname") or ["-"])[-1]))
            elif v == "potential":
                log("  [!] POTENTIAL   %-40s %s" % (h, r["evidence"]))
            elif v == "safe":
                log("  [*] safe        %-40s -> %s" % (h, ", ".join(r.get("cname") or [])))
            if v in ("confirmed", "dangling-dns", "potential"):
                emit({"event": "finding", "module": "takeover", "host": h,
                      "verdict": v, "provider": r.get("provider"),
                      "cname": r.get("cname") or [], "evidence": r.get("evidence"),
                      "severity": "high" if v == "confirmed" else "medium"})

    results.sort(key=lambda x: x["host"])
    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {t["host"]: t for t in (data.get("takeover") or [])
            if isinstance(t, dict) and t.get("host")}
    for r in results:
        prev[r["host"]] = r
    data["takeover"] = list(prev.values())
    save_json(outdir, "takeover.json", data["takeover"])
    rp = write_report(outdir, host, data)
    conf = sum(1 for r in results if r["verdict"] == "confirmed")
    dang = sum(1 for r in results if r["verdict"] == "dangling-dns")
    pot = sum(1 for r in results if r["verdict"] == "potential")
    summary_box("TAKEOVER CHECK COMPLETE", [
        ("checked", len(results)),
        ("confirmed", conf, BRED if conf else GREEN),
        ("dangling dns", dang, YELLOW if dang else ""),
        ("potential", pot, YELLOW if pot else ""),
        ("report", rp),
    ])
    return data


def cmd_graphql(args):
    domain = norm_host(args.domain) if args.domain else None
    if args.url:
        host = urllib.parse.urlparse(args.url).hostname or "target"
    else:
        host = domain or "target"
    outdir = args.out or os.path.join("bh_out", host)
    banner("GRAPHQL CHECK: %s" % (args.url or domain))

    if args.url:
        targets = [args.url]
    elif domain:
        targets = graphql_candidates(domain, outdir, timeout=args.timeout,
                                     max_urls=args.max_urls)
        log("  [*] %d candidate endpoint(s) from cache/live discovery" % len(targets))
    else:
        targets = []

    results, hits, schemas = [], 0, {}
    for u in targets:
        try:
            r = probe_graphql(u, timeout=args.timeout, delay=args.delay,
                              max_probes=args.max_probes,
                              probe_queries=not args.no_query_probe)
        except Exception as e:
            log("  [-] %s error: %s" % (u, e))
            continue
        schema = r.pop("schema", None)
        if schema is not None:
            schemas[u] = schema
        results.append(r)
        intro = r.get("introspection") or {}
        ide_txt = " | IDE: %s" % r["ide"] if r.get("ide") else ""
        if r["is_graphql"]:
            if intro.get("enabled"):
                log("  [+] GraphQL %s | introspection: on (%d types, %d queries, %d mutations)%s"
                    % (u, intro.get("types", 0), intro.get("queries", 0),
                       intro.get("mutations", 0), ide_txt))
            else:
                log("  [+] GraphQL %s | introspection: off%s" % (u, ide_txt))
        elif r.get("ide"):
            log("  [+] Graph IDE %s | %s" % (u, r["ide"]))
        for f in r["findings"]:
            hits += 1
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-32s %s | %s" % (
                "!" if sev in ("high", "medium", "low") else "+", sev.upper(),
                f["type"], u, f.get("evidence", "")))
            emit({"event": "finding", "module": "graphql", "url": u,
                  "type": f["type"], "severity": sev, "evidence": f.get("evidence")})

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {g["url"]: g for g in (data.get("graphql") or [])
            if isinstance(g, dict) and g.get("url")}
    for r in results:
        prev[r["url"]] = r
    data["graphql"] = list(prev.values())
    save_json(outdir, "graphql.json", data["graphql"])
    if schemas:
        sp = os.path.join(outdir, "graphql_schemas.json")
        merged = {}
        if os.path.exists(sp):
            try:
                with open(sp, encoding="utf-8") as f:
                    old = json.load(f)
                if isinstance(old, dict):
                    merged.update(old)
            except Exception:
                pass
        merged.update(schemas)
        save_json(outdir, "graphql_schemas.json", merged)
    rp = write_report(outdir, host, data)
    found = [r for r in results if r["is_graphql"]]
    high = sum(1 for r in results for f in r["findings"]
               if f.get("severity") in ("high", "medium"))
    ide_n = sum(1 for r in results if r.get("ide"))
    summary_box("GRAPHQL CHECK COMPLETE", [
        ("endpoints", len(results)),
        ("graphql", len(found), YELLOW if found else ""),
        ("IDE exposed", ide_n, YELLOW if ide_n else ""),
        ("findings", hits, BRED if high else (YELLOW if hits else GREEN)),
        ("report", rp),
    ])
    return data


def cmd_api(args):
    domain = norm_host(args.domain) if args.domain else None
    if args.url:
        host = urllib.parse.urlparse(args.url).hostname or "target"
    else:
        host = domain or "target"
    outdir = args.out or os.path.join("bh_out", host)
    banner("OPENAPI / SWAGGER CHECK: %s" % (args.url or domain))
    max_urls = getattr(args, "max_urls", None) or 16
    pending = openapi_candidates(domain=domain, outdir=outdir, url=args.url,
                                 timeout=args.timeout, max_urls=max_urls)
    log("  [*] %d candidate URL(s), max %d, delay %.2fs"
        % (len(pending), max_urls, args.delay))
    if not pending:
        log("  [!] no candidate URLs found (pass -u URL or run recon/urls -d %s first)"
            % (domain or "target"))

    seen = set()
    probed, results, specs = [], [], []
    while pending and len(probed) < max_urls:
        u = pending.pop(0)
        if u in seen:
            continue
        seen.add(u)
        try:
            r = probe_openapi(u, timeout=args.timeout, delay=args.delay)
        except Exception as e:
            log("  [-] %s error: %s" % (u, e))
            probed.append(u)
            continue
        refs = r.pop("_refs", None) or []
        probed.append(u)
        ui = r.get("format") == "ui"
        if not r.get("is_spec") and not ui:
            continue
        if ui:
            log("  [*] API docs UI %s | spec refs: %d" % (u, len(refs)))
        results.append(r)
        if refs:
            fresh = [x for x in refs if x not in seen and x not in pending]
            pending = fresh + pending
        if not r.get("is_spec"):
            continue
        specs.append(r)
        log("  [+] OpenAPI spec %s | v%s | %s | %d endpoint(s) | %d sensitive | %d unauth"
            % (u, r.get("spec_version") or "?", r.get("title") or "-",
               r.get("endpoints_total") or 0, r.get("sensitive_count") or 0,
               r.get("unauth_total") or 0))
        emit({"event": "api_spec", "module": "api", "url": u,
              "format": r.get("format"),
              "spec_version": r.get("spec_version"),
              "title": r.get("title"), "base_url": r.get("base_url"),
              "endpoints_total": r.get("endpoints_total"),
              "sensitive_count": r.get("sensitive_count"),
              "unauth_total": r.get("unauth_total"),
              "unauth_sensitive_count": r.get("unauth_sensitive_count"),
              "auth_schemes": r.get("auth_schemes") or []})
        for f in (r.get("findings") or []):
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-36s %s | %s" % (
                "!" if sev in ("high", "medium", "low") else "+",
                sev.upper(), f["type"], u, f.get("evidence", "")))
            emit({"event": "finding", "module": "api", "url": u,
                  "type": f["type"], "severity": sev,
                  "evidence": f.get("evidence")})
    if not specs:
        log("  [-] no OpenAPI/Swagger spec found (%d URL(s) probed)" % len(probed))

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["url"]: a for a in (data.get("api") or [])
            if isinstance(a, dict) and a.get("url")}
    for r in results:
        prev[r["url"]] = r
    hit_urls = {r["url"] for r in results}
    for u in probed:
        if u not in hit_urls:
            prev.pop(u, None)
    data["api"] = list(prev.values())
    save_json(outdir, "api.json", data["api"])
    rp = write_report(outdir, host, data)
    all_f = [f for s in specs for f in (s.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("high", "medium"))
    sens = sum(s.get("sensitive_count") or 0 for s in specs)
    unauth_sens = sum(s.get("unauth_sensitive_count") or 0 for s in specs)
    summary_box("OPENAPI / SWAGGER CHECK COMPLETE", [
        ("probed", len(probed)),
        ("specs", len(specs), YELLOW if specs else ""),
        ("sensitive", "%d (%d unauth)" % (sens, unauth_sens),
         BRED if unauth_sens else (YELLOW if sens else GREEN)),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data


def cmd_jwt(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    if getattr(args, "url", None):
        host = urllib.parse.urlparse(args.url).hostname or "jwt_scan"
    else:
        host = domain or "jwt_scan"
    explicit_source = getattr(args, "dir", None)
    out_opt = getattr(args, "out", None)
    source = explicit_source or out_opt or os.path.join("bh_out", host)
    outdir = out_opt or source
    banner("JWT ANALYSIS: %s" % (explicit_source or getattr(args, "url", None)
                                 or domain or "tokens"))

    now = time.time()
    max_tokens = getattr(args, "max_tokens", None) or JWT_MAX_TOKENS
    wordlist = None
    wl_path = getattr(args, "wordlist", None)
    if wl_path:
        try:
            wordlist = load_jwt_wordlist(wl_path)
        except Exception as e:
            log("  [!] cannot read wordlist %s: %s" % (wl_path, e))
            wordlist = None
    crack = not getattr(args, "no_crack", False)
    token_args = getattr(args, "token", None) or []
    file_path = getattr(args, "file", None)

    # (raw_token, source, source_url)
    candidates = [(str(t), "token", "") for t in token_args]
    if file_path:
        try:
            with open(file_path, encoding="utf-8", errors="replace") as f:
                txt = f.read()
            found = extract_jwt_tokens(txt)
            if not found:
                log("  [!] no JWT-looking token found in %s" % file_path)
            for t in found:
                candidates.append((t, "file", file_path))
        except Exception as e:
            log("  [!] cannot read file %s: %s" % (file_path, e))

    secrets_path = os.path.join(source, "secrets.json")
    scanned_secrets = False
    if os.path.isfile(secrets_path):
        scanned_secrets = True
        rows = []
        try:
            with open(secrets_path, encoding="utf-8") as f:
                rows = json.load(f)
        except Exception as e:
            log("  [!] cannot parse %s: %s" % (secrets_path, e))
        if not isinstance(rows, list):
            rows = []
        n_sec_jwt = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            u = row.get("url") or ""
            for pair in (row.get("secrets") or []):
                if not (isinstance(pair, (list, tuple)) and len(pair) >= 2):
                    continue
                name, val = str(pair[0]), str(pair[1]).strip()
                if not val:
                    continue
                if name.upper() == "JWT" or val.startswith("eyJ"):
                    if decode_jwt(val):
                        candidates.append((val, "secrets.json", u))
                        n_sec_jwt += 1
                    else:
                        for t in extract_jwt_tokens(val):
                            candidates.append((t, "secrets.json", u))
                            n_sec_jwt += 1
        log("  [*] secrets.json: %d JWT token candidate(s)" % n_sec_jwt)
    elif not candidates and not token_args and not file_path:
        log("  [!] secrets.json not found in %s (run `bh.py secrets -d %s` first, "
            "or pass --token/--file)" % (source, domain or host))

    seen_ids = set()
    results, skipped, over = [], 0, 0
    for raw_tok, src, src_url in candidates:
        rec = analyze_jwt(raw_tok, now=now, wordlist=wordlist, crack=crack,
                          source=src, source_url=src_url)
        if not rec:
            skipped += 1
            continue
        if rec["id"] in seen_ids:
            continue
        if len(results) >= max_tokens:
            over += 1
            continue
        seen_ids.add(rec["id"])
        results.append(rec)
    if skipped:
        log("  [!] %d token candidate(s) skipped (not a decodable JWT)" % skipped)
    if over:
        log("  [!] %d token(s) over --max-tokens %d ignored" % (over, max_tokens))

    total_findings = 0
    medhigh = 0
    weak_count = 0
    alg_none = 0
    for r in results:
        claims_preview = ", ".join(list(r["claims"].keys())[:8])
        log("  [+] %s alg=%s | source=%s | claims=%s | findings=%d" % (
            r["id"], r.get("alg") or "-", r["source"],
            claims_preview or "-", len(r["findings"])))
        if r.get("weak_secret"):
            weak_count += 1
        emit({"event": "jwt_token", "module": "jwt", "id": r["id"],
              "token_hint": r["token_hint"], "alg": r.get("alg"),
              "typ": r.get("typ"), "kid": r.get("kid"),
              "has_signature": r.get("has_signature"),
              "weak_secret": r.get("weak_secret"), "source": r["source"],
              "source_url": r.get("source_url") or "",
              "claims": r.get("claims") or {}})
        for f in (r.get("findings") or []):
            sev = f.get("severity", "info")
            total_findings += 1
            if f.get("type") == "jwt-alg-none":
                alg_none += 1
            if sev in ("critical", "high", "medium"):
                medhigh += 1
            log("  [%s] %-8s %-26s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], f.get("url") or r["id"],
                f.get("evidence", "")))
            emit({"event": "finding", "module": "jwt",
                  "url": f.get("url") or r.get("url"), "type": f["type"],
                  "severity": sev, "evidence": f.get("evidence")})

    data = load_previous(outdir)
    had_prev = bool(data.get("jwt"))
    prev = {a["id"]: a for a in (data.get("jwt") or [])
            if isinstance(a, dict) and a.get("id")}
    for r in results:
        prev[r["id"]] = r
    if scanned_secrets:
        for tid in list(prev.keys()):
            row = prev[tid]
            if isinstance(row, dict) and row.get("source") == "secrets.json" \
                    and tid not in seen_ids:
                prev.pop(tid, None)
    data["jwt"] = sorted(prev.values(), key=lambda x: str(x.get("id") or ""))
    data.setdefault("domain", host)
    # redact JWT values from the cumulative JS-secrets section (raw tokens stay in secrets.json only;
    # the jwt module reports metadata + bounded claims, never the raw token)
    if isinstance(data.get("js_hits"), list):
        red = []
        for row in data["js_hits"]:
            if not isinstance(row, dict):
                continue
            row2 = dict(row)
            pairs = []
            for pair in (row.get("secrets") or []):
                if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                    nm, vl = str(pair[0]), str(pair[1])
                    if nm.upper() == "JWT" or vl.strip().startswith("eyJ"):
                        pairs.append([nm, _jwt_hint(vl) + " (redacted)"])
                        continue
                    pairs.append([nm, vl])
                else:
                    pairs.append(pair)
            row2["secrets"] = pairs
            red.append(row2)
        data["js_hits"] = red
    if results or token_args or file_path or scanned_secrets or had_prev:
        save_json(outdir, "jwt.json", data["jwt"])
    else:
        data.pop("jwt", None)
        log("  [-] no JWT data to analyze and nothing written")
    rp = write_report(outdir, host, data)
    summary_box("JWT ANALYSIS COMPLETE", [
        ("tokens", len(results)),
        ("weak secrets", weak_count, BRED if weak_count else GREEN),
        ("alg=none", alg_none, BRED if alg_none else GREEN),
        ("findings", "%d (%d med/high)" % (total_findings, medhigh),
         BRED if medhigh else (YELLOW if total_findings else GREEN)),
        ("report", rp),
    ])
    return data


def cmd_sourcemaps(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_files = getattr(args, "max_files", None) or 25
    guess = not getattr(args, "no_guess", False)
    banner("SOURCE MAP AUDIT: %s" % (url or domain))

    if url:
        candidates = [url]
    elif domain:
        log("  [*] collecting JS/map candidates from urls.json + live HTML...")
        candidates, cstats = _sourcemap_candidates(domain, outdir, timeout=timeout)
        log("  [*] cached JS: %d | live JS: %d | direct .map: %d"
            % (cstats["cached_js"], cstats["live_js"], cstats["cached_maps"]))
        if not candidates:
            log("  [!] no JS/map URLs found (pass -u URL or run recon/urls -d %s first)" % domain)
    else:
        candidates = []

    log("  [*] %d candidate URL(s), max %d, delay %.2fs%s"
        % (len(candidates), max_files, delay, "" if guess else ", .map guessing off"))

    results, probed, seen = [], 0, set()
    for cand in candidates:
        if probed >= max_files:
            break
        if cand in seen:
            continue
        seen.add(cand)
        probed += 1
        try:
            rec = audit_sourcemap_url(cand, timeout=timeout, delay=delay, guess_map=guess)
        except Exception as e:
            log("  [-] %s error: %s" % (cand, e))
            continue
        if not rec:
            continue
        results.append(rec)
        log("  [+] %s | %s | %d source(s) | %d with source | %d secret(s) | %d finding(s)" % (
            rec["url"], "inline map" if rec["inline"] else ("map via " + (rec["via"] or "?")),
            rec["sources_count"], rec["sources_content_count"],
            len(rec["secrets"]), len(rec["findings"])))
        emit({"event": "sourcemap", "module": "sourcemaps", "url": rec["url"],
              "js_url": rec["js_url"], "map_url": rec["map_url"],
              "inline": rec["inline"], "via": rec["via"],
              "map_status": rec["map_status"], "map_size": rec["map_size"],
              "sources_count": rec["sources_count"],
              "sources_content_count": rec["sources_content_count"],
              "secret_count": len(rec["secrets"])})
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-26s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], rec["url"], (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "sourcemaps", "url": rec["url"],
                  "type": f["type"], "severity": sev,
                  "evidence": f.get("evidence")})
    if not results:
        log("  [-] no exposed source maps found (%d candidate(s) checked)" % probed)

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["url"]: a for a in (data.get("sourcemaps") or [])
            if isinstance(a, dict) and a.get("url")}
    hit_urls = {r["url"] for r in results}
    for r in results:
        prev[r["url"]] = r
    for k in list(prev.keys()):
        row = prev[k]
        if not isinstance(row, dict) or k in hit_urls:
            continue
        ju = row.get("js_url") or (row["url"] if row.get("inline") else "")
        if k in seen or (ju and ju in seen):
            prev.pop(k, None)
    data["sourcemaps"] = sorted(prev.values(), key=lambda x: str(x.get("url") or ""))
    save_json(outdir, "sourcemaps.json", data["sourcemaps"])
    rp = write_report(outdir, host, data)

    all_f = [f for r in results for f in (r.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    exposed = sum(1 for r in results if not r.get("inline"))
    inlined = sum(1 for r in results if r.get("inline"))
    sec_n = sum(len(r.get("secrets") or []) for r in results)
    summary_box("SOURCE MAP AUDIT COMPLETE", [
        ("checked", probed),
        ("maps", "%d exposed, %d inline" % (exposed, inlined),
         YELLOW if results else GREEN),
        ("secret hits", sec_n, BRED if sec_n else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data


def cmd_headers(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_urls = getattr(args, "max_urls", None) or 10
    banner("HEADER AUDIT: %s" % (url or domain))

    if url:
        candidates = [url]
    elif domain:
        log("  [*] collecting homepage candidates from hosts.json + live discovery...")
        candidates, cstats = _headers_candidates(domain, outdir, timeout=timeout,
                                                 max_urls=max_urls)
        log("  [*] cached hosts: %d | live bases: %d"
            % (cstats["cached_hosts"], cstats["live_bases"]))
        if not candidates:
            log("  [!] no target URLs found (pass -u URL or run recon -d %s first)" % domain)
    else:
        candidates = []

    log("  [*] %d candidate URL(s), max %d, delay %.2fs" % (len(candidates), max_urls, delay))

    results, probed, seen = [], 0, set()
    for cand in candidates:
        if probed >= max_urls:
            break
        if cand in seen:
            continue
        seen.add(cand)
        probed += 1
        try:
            rec = audit_headers_url(cand, timeout=timeout, delay=delay)
        except Exception as e:
            log("  [-] %s error: %s" % (cand, e))
            continue
        if not rec:
            continue
        results.append(rec)
        log("  [+] %s | status %d | %d finding(s)" % (
            rec["final_url"] or rec["url"], rec["status"], len(rec["findings"])))
        emit({"event": "header_audit", "module": "headers", "url": rec["url"],
              "final_url": rec["final_url"], "status": rec["status"],
              "scheme": rec["scheme"], "missing": rec["missing"],
              "csp": rec["csp"], "hsts": rec["hsts"],
              "cookie_count": len(rec["cookies"]),
              "findings_count": len(rec["findings"])})
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-32s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], rec["final_url"] or rec["url"],
                (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "headers", "url": rec["url"],
                  "type": f["type"], "severity": sev,
                  "evidence": f.get("evidence")})
    if not results:
        log("  [-] no responses audited (%d candidate(s) checked)" % probed)

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["url"]: a for a in (data.get("headers") or [])
            if isinstance(a, dict) and a.get("url")}
    hit_urls = {r["url"] for r in results}
    for r in results:
        prev[r["url"]] = r
    for k in list(prev.keys()):
        row = prev[k]
        if not isinstance(row, dict) or k in hit_urls:
            continue
        if k in seen:
            prev.pop(k, None)
    data["headers"] = sorted(prev.values(), key=lambda x: str(x.get("url") or ""))
    save_json(outdir, "headers.json", data["headers"])
    rp = write_report(outdir, host, data)

    all_f = [f for r in results for f in (r.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    miss_n = sum(len(r.get("missing") or []) for r in results)
    cookie_n = sum(len(r.get("cookies") or []) for r in results)
    summary_box("HEADER AUDIT COMPLETE", [
        ("checked", probed),
        ("audited", len(results), YELLOW if results else GREEN),
        ("missing hdrs", miss_n, YELLOW if miss_n else GREEN),
        ("cookies", cookie_n),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data


def cmd_redirects(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_urls = getattr(args, "max_urls", None) or 10
    max_hops = getattr(args, "max_hops", None) or REDIRECTS_MAX_HOPS
    probe_open = not bool(getattr(args, "no_probe", False))
    banner("REDIRECT CHAIN: %s" % (url or domain))

    if url:
        candidates = [url]
        cstats = {"cached": 0, "hosts": 0, "live": 0}
    elif domain:
        log("  [*] collecting candidate URLs from urls.json / hosts.json / live discovery...")
        candidates, cstats = _redirects_candidates(domain, outdir, timeout=timeout,
                                                   max_urls=max_urls)
        log("  [*] cached urls: %d | hosts: %d | live: %d"
            % (cstats.get("cached", 0), cstats.get("hosts", 0), cstats.get("live", 0)))
        if not candidates:
            log("  [!] no target URLs found (pass -u URL or run recon/urls -d %s first)" % domain)
    else:
        candidates = []

    log("  [*] %d candidate URL(s), max %d, max hops %d, probe-open=%s, delay %.2fs"
        % (len(candidates), max_urls, max_hops, "on" if probe_open else "off", delay))

    results, probed, seen = [], 0, set()
    for cand in candidates:
        if probed >= max_urls:
            break
        if cand in seen:
            continue
        seen.add(cand)
        probed += 1
        try:
            rec = audit_redirects_url(cand, timeout=timeout, delay=delay, max_hops=max_hops,
                                      probe_open=probe_open, scope_domain=domain)
        except Exception as e:
            log("  [-] %s error: %s" % (cand, e))
            continue
        if not rec:
            continue
        results.append(rec)
        log("  [+] %s | status %s | %d hop(s) -> %s | %d finding(s)" % (
            rec["url"], rec["final_status"], rec["hops"],
            rec["final_url"], len(rec["findings"])))
        emit({"event": "redirect_audit", "module": "redirects", "url": rec["url"],
              "final_url": rec["final_url"], "final_status": rec["final_status"],
              "hops": rec["hops"], "redirected": rec["redirected"],
              "loop": rec["loop"], "truncated": rec["truncated"],
              "stopped": rec["stopped"], "probes": len(rec["probes"]),
              "findings_count": len(rec["findings"])})
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-30s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], rec["url"],
                (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "redirects", "url": rec["url"],
                  "type": f["type"], "severity": sev,
                  "ref": f.get("ref"), "evidence": f.get("evidence")})
    if not results:
        log("  [-] no redirect chains traced (%d candidate(s) checked)" % probed)

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["url"]: a for a in (data.get("redirects") or [])
            if isinstance(a, dict) and a.get("url")}
    hit_urls = {r["url"] for r in results}
    for r in results:
        prev[r["url"]] = r
    for k in list(prev.keys()):
        row = prev[k]
        if not isinstance(row, dict) or k in hit_urls:
            continue
        if k in seen:
            prev.pop(k, None)
    data["redirects"] = sorted(prev.values(), key=lambda x: str(x.get("url") or ""))
    save_json(outdir, "redirects.json", data["redirects"])
    rp = write_report(outdir, host, data)

    all_f = [f for r in results for f in (r.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    redir_n = sum(1 for r in results if r.get("redirected"))
    open_n = sum(1 for f in all_f if f.get("type") == "redirect-open-param")
    summary_box("REDIRECT CHAIN COMPLETE", [
        ("checked", probed),
        ("audited", len(results), YELLOW if results else GREEN),
        ("redirected", redir_n),
        ("open params", open_n, BRED if open_n else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data


def cmd_params(args):
    domain = norm_host(args.domain) if args.domain else None
    if args.url:
        host = urllib.parse.urlparse(args.url).hostname or "target"
    else:
        host = domain or "target"
    outdir = args.out or os.path.join("bh_out", host)
    banner("HIDDEN PARAM DISCOVERY: %s" % (args.url or domain))

    words = load_param_words(getattr(args, "wordlist", None),
                             getattr(args, "max_words", 0))
    if args.url:
        urls = [args.url]
    elif domain:
        urls = params_targets(domain, outdir, timeout=args.timeout,
                              max_urls=args.max_urls)
        log("  [*] %d candidate URL(s) from cache/live discovery" % len(urls))
    else:
        urls = []
    if not urls:
        log("  [!] no target URLs found (pass -u URL or run `bh.py urls -d %s` first)"
            % (domain or "target"))
    log("  [*] %d param name(s), max %d URL(s), probe=%s, delay %.2fs"
        % (len(words), args.max_urls, "on" if args.probe else "off", args.delay))

    results = []
    for u in urls:
        try:
            r = discover_params(u, words, timeout=args.timeout, delay=args.delay,
                                threads=min(args.threads, 10), probe=args.probe,
                                max_fuzz=args.max_fuzz)
        except Exception as e:
            log("  [-] %s error: %s" % (u, e))
            continue
        results.append(r)
        if r.get("echo_target"):
            log("  [!] %s echoes query input — hash/len echo signals suppressed; review manually" % u)
        for x in r["accepted"]:
            log("  [+] PARAM %-24s %s | %s" % (x["param"], u, x["evidence"]))
            emit({"event": "param", "module": "params", "url": u,
                  "param": x["param"], "status": x["status"], "len": x["len"],
                  "signals": x["signals"], "evidence": x["evidence"]})
        for f in r["findings"]:
            if f["type"] == "param-found":
                continue
            sev = f.get("severity", "info")
            log("  [%s] %-9s %-20s %s param=%s | %s" % (
                "!" if sev in ("high", "medium") else "+", sev.upper(),
                f["type"], u, f.get("param"), f.get("evidence", "")))
            emit({"event": "finding", "module": "params", "url": u,
                  "param": f.get("param"), "type": f["type"], "severity": sev,
                  "payload": f.get("payload"), "evidence": f.get("evidence")})

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {p["url"]: p for p in (data.get("params") or [])
            if isinstance(p, dict) and p.get("url")}
    merged = []
    for r in results:
        old = prev.pop(r["url"], None)
        if old:
            fmap = {}
            for f in (old.get("findings") or []) + (r.get("findings") or []):
                if isinstance(f, dict) and f.get("type"):
                    fmap[(f.get("param"), f.get("type"))] = f
            r["findings"] = list(fmap.values())
            amap = {}
            for a in (old.get("accepted") or []) + (r.get("accepted") or []):
                if isinstance(a, dict) and a.get("param"):
                    amap[a["param"]] = a
            r["accepted"] = list(amap.values())
            r["tried"] = max(old.get("tried") or 0, r.get("tried") or 0)
        merged.append(r)
    merged.extend(prev.values())
    data["params"] = merged
    save_json(outdir, "params.json", merged)
    rp = write_report(outdir, host, data)
    acc_n = sum(len(r["accepted"]) for r in merged)
    all_f = [f for r in merged for f in (r.get("findings") or [])]
    high = len([f for f in all_f if f.get("severity") in ("high", "medium")])
    summary_box("HIDDEN PARAM DISCOVERY COMPLETE", [
        ("urls", len(results)),
        ("accepted params", acc_n, BRED if high else (YELLOW if acc_n else GREEN)),
        ("findings", "%d (%d med/high)" % (len(all_f), high),
         BRED if high else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ])
    return data


def cmd_exposure(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    threads = min(getattr(args, "threads", None) or 25, 20)
    max_urls = getattr(args, "max_urls", None) or 10
    banner("SENSITIVE EXPOSURE: %s" % (url or domain))

    if url:
        origin = _url_origin(url)
        bases = [origin] if origin else []
        bstats = {"cached_hosts": 1 if bases else 0, "live_bases": 0}
    elif domain:
        log("  [*] collecting base origins from hosts.json + live discovery...")
        bases, bstats = _probe_origin_bases(domain, outdir, timeout=timeout,
                                            max_urls=max_urls)
        log("  [*] cached hosts: %d | live bases: %d"
            % (bstats["cached_hosts"], bstats["live_bases"]))
        if not bases:
            log("  [!] no base origins found (pass -u URL or run recon -d %s first)" % domain)
    else:
        bases = []

    total = len(bases) * len(EXPOSURE_PATHS)
    log("  [*] %d base origin(s) x %d path(s) = %d GET(s), %d thread(s), delay %.2fs"
        % (len(bases), len(EXPOSURE_PATHS), total, threads, delay))
    records = audit_exposure_bases(bases, timeout=timeout, delay=delay, threads=threads)

    for rec in records:
        if rec.get("blocked"):
            log("  [!] %s returns a bot-challenge page — path checks skipped there" % rec["base"])
        for hit in rec["hits"]:
            log("  [+] EXPOSED %-18s %s | %s" % (
                hit["type"].replace("exposure-", ""), hit["url"],
                (hit["snippet"] or "")[:110]))
            emit({"event": "exposure", "module": "exposure", "base": rec["base"],
                  "path": hit["path"], "url": hit["url"], "status": hit["status"],
                  "len": hit["len"], "ctype": hit["ctype"],
                  "type": hit["type"], "severity": hit["severity"]})
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-8s %-24s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], rec["base"],
                (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "exposure", "url": rec["base"],
                  "type": f["type"], "severity": sev,
                  "ref": f.get("ref"), "evidence": f.get("evidence")})
    if not any(r["hits"] for r in records):
        log("  [-] no sensitive files/surfaces confirmed (%d path(s) checked)" % total)

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["base"]: a for a in (data.get("exposure") or [])
            if isinstance(a, dict) and a.get("base")}
    for r in records:
        prev[r["base"]] = r
    data["exposure"] = sorted(prev.values(), key=lambda x: str(x.get("base") or ""))
    save_json(outdir, "exposure.json", data["exposure"])
    rp = write_report(outdir, host, data)

    hits_n = sum(len(r.get("hits") or []) for r in records)
    all_f = [f for r in records for f in (r.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    blocked_n = sum(1 for r in records if r.get("blocked"))
    rows = [
        ("bases", len(bases)),
        ("paths/base", len(EXPOSURE_PATHS)),
        ("exposed", hits_n, BRED if hits_n else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
    ]
    if blocked_n:
        rows.append(("challenge-blocked", blocked_n, YELLOW))
    rows.append(("report", rp))
    summary_box("SENSITIVE EXPOSURE COMPLETE", rows)
    return data


def cmd_wellknown(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        host = urllib.parse.urlparse(url).hostname or "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    threads = min(getattr(args, "threads", None) or 25, 20)
    max_urls = getattr(args, "max_urls", None) or 10
    banner("WELL-KNOWN FILES: %s" % (url or domain))

    if url:
        origin = _url_origin(url)
        bases = [origin] if origin else []
        bstats = {"cached_hosts": 1 if bases else 0, "live_bases": 0}
    elif domain:
        log("  [*] collecting base origins from hosts.json + live discovery...")
        bases, bstats = _probe_origin_bases(domain, outdir, timeout=timeout,
                                            max_urls=max_urls)
        log("  [*] cached hosts: %d | live bases: %d"
            % (bstats["cached_hosts"], bstats["live_bases"]))
        if not bases:
            log("  [!] no base origins found (pass -u URL or run recon -d %s first)" % domain)
    else:
        bases = []

    total = len(bases) * len(WELLKNOWN_TARGETS)
    log("  [*] %d base origin(s) x %d target(s) = %d GET(s), %d thread(s), delay %.2fs"
        % (len(bases), len(WELLKNOWN_TARGETS), total, threads, delay))
    records = audit_wellknown_bases(bases, timeout=timeout, delay=delay, threads=threads)

    for rec in records:
        if rec.get("blocked"):
            log("  [!] %s returns a bot-challenge page — checks skipped there" % rec["base"])
        for fnd in rec["found"]:
            log("  [+] %-42s %s | %s" % (fnd["path"], fnd["url"], fnd["detail"] or "-"))
            emit({"event": "wellknown", "module": "wellknown", "base": rec["base"],
                  "path": fnd["path"], "url": fnd["url"], "status": fnd["status"],
                  "len": fnd["len"], "kind": fnd["kind"], "detail": fnd["detail"]})
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-5s %-34s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], rec["base"],
                (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "wellknown", "url": rec["base"],
                  "type": f["type"], "severity": sev,
                  "ref": f.get("ref"), "evidence": f.get("evidence")})
    if not any(r["found"] for r in records):
        log("  [-] no well-known/config files confirmed (%d target(s) checked)" % total)

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["base"]: a for a in (data.get("wellknown") or [])
            if isinstance(a, dict) and a.get("base")}
    for r in records:
        prev[r["base"]] = r
    data["wellknown"] = sorted(prev.values(), key=lambda x: str(x.get("base") or ""))
    save_json(outdir, "wellknown.json", data["wellknown"])
    rp = write_report(outdir, host, data)

    found_n = sum(len(r.get("found") or []) for r in records)
    all_f = [f for r in records for f in (r.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    rows = [
        ("bases", len(bases)),
        ("targets/base", len(WELLKNOWN_TARGETS)),
        ("files found", found_n, YELLOW if found_n else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ]
    summary_box("WELL-KNOWN FILES COMPLETE", rows)
    return data


# ------------------------------------------------------- DNS record audit (v1.15)

DNS_QUERY_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA", "CAA", "DS")
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail",
                  "s1", "s2", "dkim")


def _doh_answers(name, rtype, timeout=10):
    """DoH lookup -> (answers, AD) with answers=None on transport failure."""
    data = doh_json(name, rtype, timeout=timeout)
    if not isinstance(data, dict):
        return None, False
    out = []
    for a in (data.get("Answer") or []):
        if isinstance(a, dict) and a.get("data") is not None:
            out.append(str(a.get("data")))
    return out, bool(data.get("AD"))


def _txt_clean(s):
    """Normalize a TXT answer: strip quotes, join 'part1' 'part2' splits."""
    s = str(s or "").strip()
    s = re.sub(r'"\s*"', "", s)
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    return s.strip()


def _mx_clean(s):
    """'10 mail.example.com.' -> 'mail.example.com' (host only, lower, no dot)."""
    m = re.match(r"^(\d+)\s+(\S+)$", str(s or "").strip())
    host = m.group(2) if m else str(s or "").strip()
    return host.rstrip(".").lower()


def _ns_clean(s):
    return str(s or "").strip().rstrip(".").lower()


def _find_spf(txts):
    return [t for t in txts if t.lower().startswith("v=spf1")]


def analyze_dns(rec):
    """DNS audit findings from an audit_dns record (pure).

    Guarded by rec["failed"] (DoH query keys that had transport failures) so a
    dead DoH resolver never produces false 'record missing' findings.
    """
    findings = []

    def add(ftype, sev, evidence, ref=""):
        findings.append({"type": ftype, "severity": sev, "ref": ref,
                         "evidence": re.sub(r"\s+", " ", str(evidence))[:300]})

    domain = rec.get("domain") or ""
    records = rec.get("records") or {}
    failed = set(rec.get("failed") or [])

    def ok(key):
        return key not in failed

    mx = records.get("MX") or []
    ns = records.get("NS") or []
    spf = rec.get("spf") or []
    dmarc = rec.get("dmarc") or ""
    txt_ok = ok("%s/TXT" % domain)

    if mx and not spf and txt_ok:
        add("dns-spf-missing", "low",
            "MX present (%d target(s)) but no SPF TXT record — anyone can spoof this domain"
            % len(mx))
    if len(spf) > 1:
        add("dns-spf-multiple", "medium",
            "%d SPF records published (receivers return permerror): %s"
            % (len(spf), spf[0][:120]))
    if txt_ok:
        for s in spf:
            toks = s.split()
            if not toks:
                continue
            last = toks[-1].lower()
            if last in ("+all", "all"):
                add("dns-spf-all", "medium",
                    "SPF ends with '%s' — any sender may use this domain: %s"
                    % (last, s[:140]))
                break
            if last == "?all":
                add("dns-spf-all", "low",
                    "SPF ends with '?all' (no policy): %s" % s[:140])
                break
    if not dmarc and (mx or spf) and txt_ok and ok("_dmarc.%s/TXT" % domain):
        add("dns-dmarc-missing", "low",
            "no _dmarc TXT record — receivers ignore sender alignment for this domain")
    if dmarc:
        pm = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", dmarc, re.I)
        if pm and pm.group(1).lower() == "none":
            add("dns-dmarc-none", "low",
                "DMARC policy is p=none (monitor only): %s" % dmarc[:140])
    selectors = rec.get("selectors") or list(DKIM_SELECTORS)
    dkim_ok = not any(("%s._domainkey.%s/TXT" % (s, domain)) in failed
                      for s in selectors)
    if mx and not rec.get("dkim") and dkim_ok:
        add("dns-dkim-not-found", "info",
            "no DKIM record found for %d common selectors (%s…)"
            % (len(selectors), ", ".join(selectors[:5])))
    has_apex = bool(records.get("A") or records.get("AAAA") or records.get("MX")
                    or records.get("NS"))
    if has_apex and not records.get("CAA") and ok("%s/CAA" % domain):
        add("dns-caa-missing", "info",
            "no CAA records — any public CA may issue certificates for this domain")
    if mx and not rec.get("mta_sts") and ok("_mta-sts.%s/TXT" % domain):
        add("dns-mta-sts-missing", "low",
            "no _mta-sts TXT policy — SMTP TLS downgrade is not enforced")
    if mx and not rec.get("tls_rpt") and ok("_smtp._tls.%s/TXT" % domain):
        add("dns-tls-rpt-missing", "info",
            "no _smtp._tls TXT (TLS-RPT) — TLS delivery failures are unmonitored")
    for h in (rec.get("ns_dangling") or []):
        add("dns-ns-dangling", "medium",
            "nameserver %s has no A/AAAA record (broken/dangling delegation)" % h, ref=h)
    for h in (rec.get("mx_dangling") or []):
        add("dns-mx-dangling", "medium",
            "MX target %s has no A/AAAA record (mail for this domain is dropped)" % h,
            ref=h)
    if ns and len(ns) < 2:
        add("dns-ns-single", "low",
            "single nameserver %s — no DNS failover" % ns[0])
    if rec.get("wildcard"):
        add("dns-wildcard", "info",
            "wildcard DNS: random label resolves to %s"
            % ", ".join(str(x) for x in rec["wildcard"][:4]))
    return findings


def audit_dns(domain, timeout=10, delay=0.0, threads=10, selectors=None):
    """Read-only DoH audit of a domain's DNS records -> record dict with findings."""
    domain = norm_host(domain)
    sels = [s.strip().lower() for s in str(selectors or "").split(",") if s.strip()] \
        or list(DKIM_SELECTORS)
    rec = {"domain": domain, "records": {}, "spf": [], "dmarc": "", "dkim": [],
           "mta_sts": "", "tls_rpt": "", "ns_dangling": [], "mx_dangling": [],
           "wildcard": [], "dnssec": False, "ad": False, "selectors": sels,
           "queries": 0, "failed": [], "findings": []}

    # phase 1: static queries (apex types, policy TXTs, DKIM selectors, wildcard)
    tasks = [(domain, t) for t in DNS_QUERY_TYPES]
    tasks.append(("_dmarc." + domain, "TXT"))
    tasks.append(("_mta-sts." + domain, "TXT"))
    tasks.append(("_smtp._tls." + domain, "TXT"))
    for sel in sels:
        tasks.append(("%s._domainkey.%s" % (sel, domain), "TXT"))
    rnd = "bh%x" % random.getrandbits(32)
    tasks.append((rnd + "." + domain, "A"))

    def worker(task):
        name, rtype = task
        answers, ad = _doh_answers(name, rtype, timeout=timeout)
        return (name, rtype, answers, ad)

    log("  [*] %d DoH lookup(s), %d thread(s), delay %.2fs"
        % (len(tasks), threads, delay))
    results = _run_probe_tasks(tasks, worker, threads, delay, "dns queries")
    rec["queries"] = len(tasks)

    by_name, failed = {}, []
    for r in results:
        if not r:
            continue
        name, rtype, answers, ad = r
        if answers is None:
            failed.append("%s/%s" % (name, rtype))
            continue
        by_name[(name, rtype)] = answers
        if ad:
            rec["ad"] = True

    recs = {}
    for t in DNS_QUERY_TYPES:
        ans = by_name.get((domain, t))
        if ans is None:
            continue
        if t in ("MX", "NS"):
            vals = []
            for a in ans:
                h = (_mx_clean(a) if t == "MX" else _ns_clean(a))
                if h and h not in vals:
                    vals.append(h)
            recs[t] = vals
        elif t == "TXT":
            recs[t] = [_txt_clean(a) for a in ans][:20]
        else:
            recs[t] = [str(a) for a in ans][:20]
    rec["records"] = recs

    txts = recs.get("TXT") or []
    if (domain, "TXT") in by_name:
        rec["spf"] = _find_spf(txts)
    for key, field, prefix in (
            (("_dmarc." + domain, "TXT"), "dmarc", "V=DMARC1"),
            (("_mta-sts." + domain, "TXT"), "mta_sts", "V=STSV1"),
            (("_smtp._tls." + domain, "TXT"), "tls_rpt", "V=TLSRPTV1")):
        for a in (by_name.get(key) or []):
            v = _txt_clean(a)
            if v.upper().startswith(prefix):
                rec[field] = v
                break
    for sel in sels:
        for a in (by_name.get(("%s._domainkey.%s" % (sel, domain), "TXT")) or []):
            v = _txt_clean(a).lower()
            if v.startswith("v=dkim1") or "p=" in v:
                rec["dkim"].append(sel)
                break
    rec["dnssec"] = bool(recs.get("DS"))
    rec["wildcard"] = [str(x) for x in (by_name.get((rnd + "." + domain, "A")) or [])][:6]

    # phase 2: dangling NS / MX targets (A + AAAA + CNAME must all be empty)
    def dangling_tasks(kind, hosts):
        out = []
        for h in hosts:
            if h and h != domain and (kind, h) not in out:
                out.append((kind, h))
        return out

    uniq = dangling_tasks("ns", recs.get("NS") or []) \
        + dangling_tasks("mx", recs.get("MX") or [])

    def worker2(task):
        kind, h = task
        a4, _ = _doh_answers(h, "A", timeout=timeout)
        a6, _ = _doh_answers(h, "AAAA", timeout=timeout)
        c5, _ = _doh_answers(h, "CNAME", timeout=timeout)
        if a4 is None and a6 is None and c5 is None:
            return None                      # transport failure: unknown, not dangling
        return (kind, h, bool(a4 or a6 or c5))

    if uniq:
        log("  [*] checking %d NS/MX target(s) for dangling records..." % len(uniq))
        for r in _run_probe_tasks(uniq, worker2, threads, delay, "dangling checks"):
            if not r:
                continue
            kind, h, resolved = r
            if not resolved:
                (rec["ns_dangling"] if kind == "ns" else rec["mx_dangling"]).append(h)
        rec["queries"] += len(uniq) * 3

    rec["failed"] = sorted(set(failed))
    rec["findings"] = analyze_dns(rec)
    return rec


def cmd_dns(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if not domain and url:
        try:
            domain = norm_host(urllib.parse.urlparse(url).hostname or "")
        except Exception:
            domain = None
    host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 10
    delay = getattr(args, "delay", None) or 0.0
    threads = min(getattr(args, "threads", None) or 10, 20)
    selectors = getattr(args, "selectors", None)
    banner("DNS RECORD AUDIT: %s" % (domain or "?"))
    if not domain:
        log("  [!] no domain to audit (pass -d DOMAIN or -u URL)")
        return {}

    rec = audit_dns(domain, timeout=timeout, delay=delay, threads=threads,
                    selectors=selectors)
    recs = rec.get("records") or {}
    log("  [*] %d query(s) | A %d | AAAA %d | MX %d | NS %d | TXT %d | SPF %s | "
        "DMARC %s | CAA %s%s"
        % (rec.get("queries", 0), len(recs.get("A") or []), len(recs.get("AAAA") or []),
           len(recs.get("MX") or []), len(recs.get("NS") or []),
           len(recs.get("TXT") or []), "yes" if rec.get("spf") else "no",
           "yes" if rec.get("dmarc") else "no",
           "yes" if recs.get("CAA") else "no",
           " | DNSSEC" if rec.get("dnssec") else ""))
    if rec.get("failed"):
        log("  [!] %d DoH lookup(s) failed (transport) — related checks skipped: %s"
            % (len(rec["failed"]), ", ".join(rec["failed"][:4])))
    for rtype, vals in sorted(recs.items()):
        emit({"event": "dns", "module": "dns", "domain": domain, "rtype": rtype,
              "count": len(vals), "values": vals[:10]})
    for f in rec["findings"]:
        sev = f.get("severity", "info")
        log("  [%s] %-8s %-24s %s | %s" % (
            "!" if sev in ("critical", "high", "medium", "low") else "+",
            sev.upper(), f["type"], domain, (f.get("evidence") or "")[:140]))
        emit({"event": "finding", "module": "dns", "url": domain,
              "type": f["type"], "severity": sev,
              "ref": f.get("ref"), "evidence": f.get("evidence")})
    if not rec["findings"]:
        log("  [+] no DNS policy findings for %s" % domain)

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["domain"]: a for a in (data.get("dns") or [])
            if isinstance(a, dict) and a.get("domain")}
    prev[rec["domain"]] = rec
    data["dns"] = sorted(prev.values(), key=lambda x: str(x.get("domain") or ""))
    save_json(outdir, "dns.json", data["dns"])
    rp = write_report(outdir, host, data)

    all_f = rec["findings"]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    rows = [
        ("domain", domain),
        ("queries", rec.get("queries", 0)),
        ("ns targets dangling", len(rec.get("ns_dangling") or []),
         BRED if rec.get("ns_dangling") else GREEN),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ]
    summary_box("DNS AUDIT COMPLETE", rows)
    return data


# ----------------------------------------------------- OIDC discovery audit (v1.15)

OIDC_DOC_PATH = ".well-known/openid-configuration"
OIDC_ENDPOINT_KEYS = ("authorization_endpoint", "token_endpoint", "userinfo_endpoint",
                      "jwks_uri", "end_session_endpoint", "registration_endpoint",
                      "device_authorization_endpoint", "revocation_endpoint",
                      "introspection_endpoint", "pushed_authorization_request_endpoint")


def _oidc_candidates(url=None, domain=None, max_cand=4):
    """Issuer base URLs to probe for /.well-known/openid-configuration (deduped)."""
    out = []

    def add(u):
        if u and u not in out:
            out.append(u)

    if url:
        try:
            p = urllib.parse.urlparse(url)
        except Exception:
            p = None
        if p and p.scheme and p.hostname:
            origin = "%s://%s%s" % (p.scheme, p.hostname,
                                   (":" + str(p.port)) if p.port else "")
            add(origin + "/")
            segs = [s for s in (p.path or "").split("/") if s]
            if segs:
                add(origin + "/" + segs[0] + "/")
                if len(segs) > 1:
                    add(origin + "/" + segs[0] + "/" + segs[1] + "/")
    elif domain:
        d = norm_host(domain)
        add("https://%s/" % d)
        if not d.startswith("www."):
            add("https://www.%s/" % d)
        add("https://%s/auth/" % d)
        add("https://%s/oauth/" % d)
    return out[:max(1, int(max_cand or 4))]


def analyze_oidc_doc(issuer_url, doc):
    """Findings for one openid-configuration document (pure)."""
    findings = []

    def add(ftype, sev, evidence, ref=""):
        findings.append({"type": ftype, "severity": sev, "ref": ref,
                         "evidence": re.sub(r"\s+", " ", str(evidence))[:300]})

    if not isinstance(doc, dict):
        return findings
    iss = str(doc.get("issuer") or "").strip()
    add("oidc-doc-exposed", "info",
        "discovery document served (issuer: %s)" % (iss or "unset"))
    want = str(issuer_url or "").rstrip("/")
    got = iss.rstrip("/")
    if iss and got != want:
        add("oidc-issuer-mismatch", "medium",
            "issuer field '%s' does not match the URL it was fetched from '%s'"
            % (iss[:120], want[:120]))
    endpoints = {}
    for k in OIDC_ENDPOINT_KEYS:
        v = doc.get(k)
        if isinstance(v, str) and v:
            endpoints[k] = v
    http_eps = []
    for k, v in endpoints.items():
        if v.lower().startswith("http://"):
            h = (urllib.parse.urlparse(v).hostname or "").lower()
            if h not in ("localhost", "127.0.0.1", "::1", "[::1]"):
                http_eps.append("%s=%s" % (k, v[:80]))
    if http_eps:
        add("oidc-http-endpoint", "high",
            "plain-http endpoint(s): %s" % "; ".join(http_eps[:4]))
    if endpoints.get("authorization_endpoint"):
        ccms = doc.get("code_challenge_methods_supported")
        methods = [str(m) for m in ccms] if isinstance(ccms, list) else []
        if not methods:
            add("oidc-no-pkce", "medium",
                "authorization_endpoint advertised but code_challenge_methods_supported "
                "is absent")
        elif "S256" not in methods:
            add("oidc-no-pkce", "medium",
                "PKCE methods without S256: %s" % ", ".join(methods[:6]))
    rts = [str(r) for r in (doc.get("response_types_supported") or [])
           if isinstance(r, str)]
    impl = [r for r in rts if "token" in r.split()]
    if impl:
        add("oidc-implicit-grant", "low",
            "response types issuing tokens outside the code flow: %s"
            % ", ".join(impl[:5]))
    if endpoints.get("registration_endpoint"):
        methods = [str(m) for m in
                   (doc.get("registration_endpoint_auth_methods_supported") or [])]
        if "none" in methods:
            add("oidc-open-registration", "low",
                "dynamic client registration accepts unauthenticated clients "
                "(auth method 'none')")
        else:
            add("oidc-registration-open", "info",
                "dynamic client registration endpoint advertised")
    return findings


def analyze_oidc_jwks(jwks_url, jwks):
    """Findings for one JWKS document (pure)."""
    findings = []

    def add(ftype, sev, evidence, ref=""):
        findings.append({"type": ftype, "severity": sev, "ref": ref,
                         "evidence": re.sub(r"\s+", " ", str(evidence))[:300]})

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        add("oidc-jwks-empty", "medium",
            "JWKS at %s contains no keys" % str(jwks_url)[:120])
        return findings
    oct_n = sum(1 for k in keys
                if isinstance(k, dict) and str(k.get("kty") or "") == "oct")
    if oct_n:
        add("oidc-jwks-symmetric", "high",
            "JWKS publishes %d symmetric (oct) key(s) — the signing secret is exposed"
            % oct_n)
    none_n = sum(1 for k in keys
                 if isinstance(k, dict) and str(k.get("alg") or "").lower() == "none")
    if none_n:
        add("oidc-jwks-alg-none", "high",
            "JWKS contains %d key(s) with alg=none (tokens can be forged)" % none_n)
    for k in keys:
        if not isinstance(k, dict) or str(k.get("kty") or "") != "RSA":
            continue
        n = str(k.get("n") or "")
        if not n:
            continue
        try:
            raw = base64.urlsafe_b64decode(n + "=" * (-len(n) % 4))
            bits = len(raw) * 8
        except Exception:
            continue
        if bits < 2048:
            add("oidc-jwks-weak-key", "medium",
                "RSA key with only %d bits (kid %s) — rotate to >= 2048 bits"
                % (bits, str(k.get("kid") or "?")))
            break
    if len(keys) > 1 and all(isinstance(k, dict) and not k.get("kid")
                             for k in keys):
        add("oidc-jwks-no-kid", "low",
            "%d keys, none with a kid — key selection/rotation is ambiguous"
            % len(keys))
    return findings


def audit_oidc(candidates, timeout=12, delay=0.0):
    """Fetch openid-configuration + JWKS for each issuer candidate (read-only GET)."""
    records = []
    for cand in candidates:
        doc_url = urllib.parse.urljoin(cand, OIDC_DOC_PATH)
        rec = {"issuer_url": cand, "doc_url": doc_url, "found": False, "status": 0,
               "issuer": "", "endpoints": {}, "features": {}, "jwks": None,
               "findings": []}
        st, _h, body = http(doc_url, timeout=timeout, maxbody=256 * 1024)
        rec["status"] = st
        if delay:
            time.sleep(delay)
        doc = None
        if st == 200 and body:
            try:
                doc = json.loads(body)
            except Exception:
                doc = None
        if not isinstance(doc, dict):
            records.append(rec)
            continue
        rec["found"] = True
        rec["issuer"] = str(doc.get("issuer") or "")
        for k in OIDC_ENDPOINT_KEYS:
            v = doc.get(k)
            if isinstance(v, str) and v:
                rec["endpoints"][k] = v
        rec["features"] = {
            "scopes": [str(s) for s in (doc.get("scopes_supported") or [])][:20],
            "grant_types": [str(s) for s in (doc.get("grant_types_supported") or [])][:12],
            "response_types": [str(s) for s in
                               (doc.get("response_types_supported") or [])][:12],
            "pkce": [str(s) for s in
                     (doc.get("code_challenge_methods_supported") or [])][:8],
        }
        rec["findings"] = analyze_oidc_doc(cand, doc)
        jwks_url = rec["endpoints"].get("jwks_uri") or ""
        if jwks_url:
            if jwks_url.startswith("/"):
                jwks_url = urllib.parse.urljoin(cand, jwks_url)
            jst, _jh, jbody = http(jwks_url, timeout=timeout, maxbody=256 * 1024)
            if delay:
                time.sleep(delay)
            jwks = None
            if jst == 200 and jbody:
                try:
                    jwks = json.loads(jbody)
                except Exception:
                    jwks = None
            keys = jwks.get("keys") if isinstance(jwks, dict) else None
            rec["jwks"] = {"url": jwks_url, "status": jst,
                           "key_count": len(keys) if isinstance(keys, list) else 0,
                           "algs": sorted({str(k.get("alg") or "?") for k in keys
                                           if isinstance(k, dict)})[:8],
                           "kids": [str(k.get("kid") or "") for k in keys
                                    if isinstance(k, dict)][:8]}
            if jst != 200 or jwks is None:
                rec["findings"].append({
                    "type": "oidc-jwks-unreachable", "severity": "medium",
                    "ref": "jwks_uri",
                    "evidence": "GET %s -> status %s" % (jwks_url[:150], jst)})
            else:
                rec["findings"] += analyze_oidc_jwks(jwks_url, jwks)
        records.append(rec)
    return records


def cmd_oidc(args):
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url = getattr(args, "url", None)
    if url:
        try:
            host = urllib.parse.urlparse(url).hostname or "target"
        except Exception:
            host = "target"
    else:
        host = domain or "target"
    outdir = getattr(args, "out", None) or os.path.join("bh_out", host)
    timeout = getattr(args, "timeout", None) or 12
    delay = getattr(args, "delay", None) or 0.0
    max_cand = getattr(args, "max_candidates", None) or 4
    banner("OIDC DISCOVERY: %s" % (url or domain))

    cands = _oidc_candidates(url=url, domain=domain, max_cand=max_cand)
    if not cands:
        log("  [!] no issuer candidates (pass -u URL or -d DOMAIN)")
        return {}
    log("  [*] %d issuer candidate(s): %s" % (len(cands), ", ".join(cands)))
    records = audit_oidc(cands, timeout=timeout, delay=delay)

    for rec in records:
        if not rec["found"]:
            log("  [-] no discovery document at %s (status %s)"
                % (rec["doc_url"], rec["status"]))
            continue
        log("  [+] issuer %-44s | %d endpoint(s), jwks keys %s"
            % ((rec["issuer"] or rec["issuer_url"])[:44], len(rec["endpoints"]),
               (rec["jwks"] or {}).get("key_count", "-")))
        emit({"event": "oidc", "module": "oidc", "issuer_url": rec["issuer_url"],
              "issuer": rec["issuer"], "doc_url": rec["doc_url"],
              "endpoints": rec["endpoints"], "features": rec["features"],
              "jwks": rec["jwks"]})
        for f in rec["findings"]:
            sev = f.get("severity", "info")
            log("  [%s] %-8s %-26s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), f["type"], rec["issuer_url"],
                (f.get("evidence") or "")[:140]))
            emit({"event": "finding", "module": "oidc", "url": rec["issuer_url"],
                  "type": f["type"], "severity": sev,
                  "ref": f.get("ref"), "evidence": f.get("evidence")})
    if not any(r["found"] for r in records):
        log("  [-] no openid-configuration document found (%d candidate(s) checked)"
            % len(cands))

    data = load_previous(outdir)
    data.setdefault("domain", host)
    prev = {a["issuer_url"]: a for a in (data.get("oidc") or [])
            if isinstance(a, dict) and a.get("issuer_url")}
    for r in records:
        prev[r["issuer_url"]] = r
    data["oidc"] = sorted(prev.values(), key=lambda x: str(x.get("issuer_url") or ""))
    save_json(outdir, "oidc.json", data["oidc"])
    rp = write_report(outdir, host, data)

    found_n = sum(1 for r in records if r.get("found"))
    all_f = [f for r in records for f in (r.get("findings") or [])]
    medhigh = sum(1 for f in all_f if f.get("severity") in ("critical", "high", "medium"))
    rows = [
        ("candidates", len(cands)),
        ("docs found", found_n, GREEN if found_n else YELLOW),
        ("jwks keys", sum((r.get("jwks") or {}).get("key_count", 0)
                          for r in records if r.get("jwks"))),
        ("findings", "%d (%d med/high)" % (len(all_f), medhigh),
         BRED if medhigh else (YELLOW if all_f else GREEN)),
        ("report", rp),
    ]
    summary_box("OIDC AUDIT COMPLETE", rows)
    return data


def cmd_all(args):
    d = cmd_recon(args)
    u = cmd_urls(args)
    d.update(u)
    s = cmd_secrets(args)
    d["js_hits"] = s.get("js_hits", [])
    d["js_files"] = s.get("js_files", d.get("js_files", []))
    ns_jwt = argparse.Namespace(**vars(args))
    j = cmd_jwt(ns_jwt)
    d["jwt"] = j.get("jwt") or []
    outdir = args.out or os.path.join("bh_out", norm_host(args.domain))
    active = bool(getattr(args, "active", False))
    if active:
        ns = argparse.Namespace(**vars(args))
        ns.url = None
        ns.max_urls = getattr(args, "max_urls", 10)
        ns.max_params = getattr(args, "max_params", 8)
        ns.no_host_header = getattr(args, "no_host_header", False)
        ns.no_crlf = getattr(args, "no_crlf", False)
        ns.no_idor = getattr(args, "no_idor", False)
        ns.no_methods = getattr(args, "no_methods", False)
        ns.max_probes = getattr(args, "max_probes", 5)
        ns.no_query_probe = getattr(args, "no_query_probe", False)
        cmd_crawl(ns)
        cmd_takeover(ns)
        cmd_cors(ns)
        cmd_fuzz(ns)
        cmd_graphql(ns)
        cmd_api(ns)
        cmd_api_probe(ns)
        cmd_cache(ns)
        cmd_backups(ns)
        cmd_origin(ns)
        cmd_sourcemaps(ns)
        cmd_headers(ns)
        cmd_redirects(ns)
        cmd_exposure(ns)
        cmd_wellknown(ns)
        cmd_dns(ns)
        cmd_oidc(ns)
        d = load_previous(outdir)
        d["domain"] = norm_host(args.domain)
    rp = write_report(outdir, norm_host(args.domain), d)
    hosts_live = [h for h in (d.get("hosts") or []) if h.get("status")]
    secrethits = sum(len(r.get("secrets") or []) for r in (d.get("js_hits") or []) if isinstance(r, dict))
    jwt_find = sum(len(j.get("findings") or []) for j in (d.get("jwt") or []) if isinstance(j, dict))
    jwt_hi = sum(1 for j in (d.get("jwt") or []) if isinstance(j, dict)
                 for f in (j.get("findings") or [])
                 if f.get("severity") in ("critical", "high", "medium"))
    rows = [
        ("live hosts", len(hosts_live), GREEN if hosts_live else YELLOW),
        ("urls", len(d.get("urls") or [])),
        ("js files", len(d.get("js_files") or [])),
        ("secret hits", secrethits, BRED if secrethits else GREEN),
        ("jwt findings", "%d (%d med/high)" % (jwt_find, jwt_hi),
         BRED if jwt_hi else (YELLOW if jwt_find else GREEN)),
    ]
    if active:
        fuzz_hi = len([f for f in (d.get("fuzz") or [])
                       if f.get("severity") in ("high", "medium")])
        cors_hi = sum(1 for c in (d.get("cors") or []) if isinstance(c, dict)
                      for f in (c.get("findings") or [])
                      if f.get("severity") in ("high", "medium"))
        take_hi = len([t for t in (d.get("takeover") or [])
                       if t.get("verdict") in ("confirmed", "dangling-dns")])
        gql_hi = sum(1 for g in (d.get("graphql") or []) if isinstance(g, dict)
                     for f in (g.get("findings") or [])
                     if f.get("severity") in ("high", "medium"))
        api_hi = sum(1 for a in (d.get("api") or []) if isinstance(a, dict)
                     for f in (a.get("findings") or [])
                     if f.get("severity") in ("high", "medium"))
        sm_hi = sum(1 for a in (d.get("sourcemaps") or []) if isinstance(a, dict)
                    for f in (a.get("findings") or [])
                    if f.get("severity") in ("high", "medium"))
        hdr_hi = sum(1 for a in (d.get("headers") or []) if isinstance(a, dict)
                     for f in (a.get("findings") or [])
                     if f.get("severity") in ("high", "medium"))
        rdr_hi = sum(1 for a in (d.get("redirects") or []) if isinstance(a, dict)
                     for f in (a.get("findings") or [])
                     if f.get("severity") in ("high", "medium"))
        rows.append(("active hits", "fuzz %d | cors %d | takeover %d"
                     % (fuzz_hi, cors_hi, take_hi),
                     BRED if (fuzz_hi or cors_hi or take_hi) else GREEN))
        rows.append(("active specs", "graphql %d | api %d | sourcemaps %d"
                     % (gql_hi, api_hi, sm_hi),
                     BRED if (gql_hi or api_hi or sm_hi) else GREEN))
        rows.append(("active headers", "headers %d" % hdr_hi,
                     BRED if hdr_hi else GREEN))
        rows.append(("active redirects", "redirects %d" % rdr_hi,
                     BRED if rdr_hi else GREEN))
        exp_hi = sum(1 for a in (d.get("exposure") or []) if isinstance(a, dict)
                     for f in (a.get("findings") or [])
                     if f.get("severity") in ("critical", "high", "medium"))
        wk_hi = sum(1 for a in (d.get("wellknown") or []) if isinstance(a, dict)
                    for f in (a.get("findings") or [])
                    if f.get("severity") in ("critical", "high", "medium"))
        rows.append(("active exposure", "exposure %d | wellknown %d" % (exp_hi, wk_hi),
                     BRED if (exp_hi or wk_hi) else GREEN))
        dns_hi = sum(1 for a in (d.get("dns") or []) if isinstance(a, dict)
                     for f in (a.get("findings") or [])
                     if f.get("severity") in ("critical", "high", "medium"))
        oidc_hi = sum(1 for a in (d.get("oidc") or []) if isinstance(a, dict)
                      for f in (a.get("findings") or [])
                      if f.get("severity") in ("critical", "high", "medium"))
        rows.append(("active dns/oidc", "dns %d | oidc %d" % (dns_hi, oidc_hi),
                     BRED if (dns_hi or oidc_hi) else GREEN))
        ap_hi = sum(1 for a in (d.get("api_probe") or []) if isinstance(a, dict)
                    for f in (a.get("findings") or [])
                    if f.get("severity") in ("critical", "high", "medium"))
        ca_hi = sum(1 for a in (d.get("cache") or []) if isinstance(a, dict)
                    for f in (a.get("findings") or [])
                    if f.get("severity") in ("critical", "high", "medium"))
        az_hi = sum(1 for a in (d.get("authz") or []) if isinstance(a, dict)
                    for f in (a.get("findings") or [])
                    if f.get("severity") in ("critical", "high", "medium"))
        og_hi = sum(1 for a in (d.get("origin") or []) if isinstance(a, dict)
                    for f in (a.get("findings") or [])
                    if f.get("severity") in ("critical", "high", "medium"))
        bk_hi = sum(1 for a in (d.get("backups") or []) if isinstance(a, dict)
                    for f in (a.get("findings") or [])
                    if f.get("severity") in ("critical", "high", "medium"))
        rows.append(("active live", "api-probe %d | cache %d | authz %d | origin %d | backups %d"
                     % (ap_hi, ca_hi, az_hi, og_hi, bk_hi),
                     BRED if (ap_hi or ca_hi or az_hi or og_hi or bk_hi) else GREEN))
    rows.append(("report", rp))
    summary_box("FULL PIPELINE COMPLETE", rows)
    return d


# ---------------------------------------------------------- diff / retest

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
DIFF_FIELD_KEYS = ("module", "type", "severity", "url", "param", "location", "evidence")


def _sev_rank(sev):
    return SEV_ORDER.get(str(sev or "info").lower(), 5)


def _read_json_file(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _norm_record(module, ftype, severity, url, evidence, param=None, location=None,
                 key_extra=None):
    ev = re.sub(r"\s+", " ", str(evidence or "")).strip()
    key = "|".join([module, str(ftype), str(url or ""), str(param or ""),
                    str(location or ""), str(key_extra or "")])
    return {
        "module": module, "key": key, "type": ftype,
        "severity": str(severity or "info").lower(),
        "url": str(url or ""), "param": param, "location": location,
        "evidence": ev[:300],
    }


def collect_outdir_findings(outdir):
    """Read module JSON files from a bh.py output dir -> (records, modules present)."""
    records, present = [], set()
    if not outdir or not os.path.isdir(outdir):
        return records, present

    # recon: live hosts only (dead subdomains are not findings)
    p = os.path.join(outdir, "hosts.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("recon")
        if isinstance(obj, list):
            for h in obj:
                if isinstance(h, dict) and h.get("host") and h.get("status"):
                    records.append(_norm_record(
                        "recon", "live-host", "info", "https://%s" % h["host"],
                        "status %s | %s" % (h.get("status"),
                                            ", ".join(h.get("tech") or []) or "no tech"),
                        key_extra=h.get("host")))

    # secrets: one record per secret with value digest so rotation shows up
    p = os.path.join(outdir, "secrets.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("secrets")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for pair in (row.get("secrets") or []):
                    if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                        name, val = str(pair[0]), str(pair[1])
                        digest = hashlib.sha1(val.encode("utf-8", "replace")).hexdigest()[:12]
                        records.append(_norm_record(
                            "secrets", "secret", "high", u,
                            "%s = %s" % (name, val[:120]), param=name,
                            key_extra="%s:%s" % (name, digest)))

    # dirs: exposed paths; status is part of the key so status flips flag as new
    p = os.path.join(outdir, "dirs.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("dirs")
        if isinstance(obj, list):
            for d in obj:
                if not isinstance(d, dict) or not d.get("url"):
                    continue
                st = d.get("status")
                ev = "status %s | len %s%s | %s" % (
                    st, d.get("len"),
                    (" | -> " + str(d.get("redirect"))) if d.get("redirect") else "",
                    (d.get("ctype") or "")[:40])
                records.append(_norm_record("dirs", "path", "info", d["url"], ev,
                                            key_extra=str(st)))

    # fuzz: query/json/form findings + reflected host headers
    p = os.path.join(outdir, "fuzz.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("fuzz")
        items = obj.get("findings") if isinstance(obj, dict) else obj
        for f in items or []:
            if isinstance(f, dict) and f.get("type"):
                records.append(_norm_record(
                    "fuzz", f.get("type"), f.get("severity", "info"), f.get("url", ""),
                    f.get("evidence", ""), param=f.get("param"),
                    location=f.get("location") or "query"))
        hh = (obj.get("host_header") if isinstance(obj, dict) else None) or []
        for h in hh:
            if isinstance(h, dict) and h.get("reflected"):
                records.append(_norm_record(
                    "fuzz", "host-header", "medium", h.get("url") or "-",
                    "header %s reflected: %s" % (h.get("header"), h.get("evidence") or ""),
                    param=h.get("header")))

    # cors: per-URL findings
    p = os.path.join(outdir, "cors.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("cors")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "cors", f["type"], f.get("severity", "info"), u,
                            f.get("evidence", "")))

    # takeover: confirmed / dangling / potential only
    p = os.path.join(outdir, "takeover.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("takeover")
        if isinstance(obj, list):
            for t in obj:
                if not isinstance(t, dict) or not t.get("host"):
                    continue
                v = t.get("verdict")
                if v not in ("confirmed", "dangling-dns", "potential"):
                    continue
                records.append(_norm_record(
                    "takeover", "takeover-" + v,
                    "high" if v == "confirmed" else "medium", t["host"],
                    t.get("evidence") or (" -> ".join(t.get("cname") or []))))

    # graphql: per-endpoint findings
    p = os.path.join(outdir, "graphql.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("graphql")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "graphql", f["type"], f.get("severity", "info"), u,
                            f.get("evidence", "")))

    # api: OpenAPI / Swagger spec findings
    p = os.path.join(outdir, "api.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("api")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "api", f["type"], f.get("severity", "info"), u,
                            f.get("evidence", "")))

    # jwt: offline token audit findings
    p = os.path.join(outdir, "jwt.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("jwt")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                tid = row.get("id") or ""
                u = row.get("url") or row.get("source_url") or ("jwt:" + str(tid))
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "jwt", f["type"], f.get("severity", "info"),
                            f.get("url") or u, f.get("evidence", ""),
                            key_extra=tid))

    # sourcemaps: exposed map + embedded-source secret findings
    p = os.path.join(outdir, "sourcemaps.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("sourcemaps")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "sourcemaps", f["type"], f.get("severity", "info"), u,
                            f.get("evidence", ""), key_extra=f.get("ref") or ""))

    # headers: security header / CSP / HSTS / cookie-flag findings
    p = os.path.join(outdir, "headers.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("headers")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "headers", f["type"], f.get("severity", "info"), u,
                            f.get("evidence", ""), key_extra=f.get("ref") or ""))

    # redirects: redirect chain + open-redirect param findings
    p = os.path.join(outdir, "redirects.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("redirects")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "redirects", f["type"], f.get("severity", "info"), u,
                            f.get("evidence", ""), key_extra=f.get("ref") or ""))

    # params: hidden-param discovery findings (accepted params + probes)
    p = os.path.join(outdir, "params.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("params")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "params", f["type"], f.get("severity", "info"), u,
                            f.get("evidence", ""), param=f.get("param")))

    # exposure: content-validated sensitive file / surface hits
    p = os.path.join(outdir, "exposure.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("exposure")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                base = row.get("base") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "exposure", f["type"], f.get("severity", "info"),
                            f.get("url") or base, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # wellknown: robots/sitemap/security.txt/app-link manifest findings
    p = os.path.join(outdir, "wellknown.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("wellknown")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                base = row.get("base") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "wellknown", f["type"], f.get("severity", "info"),
                            f.get("url") or base, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # dns: DoH record audit findings (keyed by domain + ref)
    p = os.path.join(outdir, "dns.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("dns")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                dom = row.get("domain") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "dns", f["type"], f.get("severity", "info"),
                            dom, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # oidc: discovery document + JWKS findings (keyed by issuer URL + ref)
    p = os.path.join(outdir, "oidc.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("oidc")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                iu = row.get("issuer_url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "oidc", f["type"], f.get("severity", "info"),
                            iu, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # nuclei: imported scanner hits (offline ingest, see cmd_ingest)
    p = os.path.join(outdir, "nuclei.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("nuclei")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "nuclei", f["type"], f.get("severity", "info"),
                            f.get("url") or u, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # httpx: imported probe results (offline ingest, see cmd_ingest)
    p = os.path.join(outdir, "httpx.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("httpx")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                u = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "httpx", f["type"], f.get("severity", "info"),
                            f.get("url") or u, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # api-probe: live unauth endpoint accessibility findings
    p = os.path.join(outdir, "api_probe.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("api-probe")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                ru = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "api-probe", f["type"], f.get("severity", "info"),
                            f.get("url") or ru, f.get("evidence", ""),
                            key_extra=f.get("ref") or row.get("path") or ""))

    # cache: poisoning / deception probes
    p = os.path.join(outdir, "cache.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("cache")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                ru = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "cache", f["type"], f.get("severity", "info"),
                            f.get("url") or ru, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # authz: two-session differential probes
    p = os.path.join(outdir, "authz.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("authz")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                ru = row.get("url") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "authz", f["type"], f.get("severity", "info"),
                            f.get("url") or ru, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # origin: direct-origin candidates behind CDN
    p = os.path.join(outdir, "origin.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("origin")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                ru = row.get("url") or ("https://%s/" % (row.get("domain") or ""))
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "origin", f["type"], f.get("severity", "info"),
                            f.get("url") or ru, f.get("evidence", ""),
                            key_extra=f.get("ip") or f.get("ref") or ""))

    # backups: mutated backup/source files
    p = os.path.join(outdir, "backups.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("backups")
        if isinstance(obj, list):
            for row in obj:
                if not isinstance(row, dict):
                    continue
                base = row.get("base") or ""
                for f in (row.get("findings") or []):
                    if isinstance(f, dict) and f.get("type"):
                        records.append(_norm_record(
                            "backups", f["type"], f.get("severity", "info"),
                            f.get("url") or base, f.get("evidence", ""),
                            key_extra=f.get("ref") or ""))

    # crawl: URL inventory (findings list reserved; usually empty)
    p = os.path.join(outdir, "crawl.json")
    if os.path.exists(p):
        obj = _read_json_file(p)
        present.add("crawl")
        if isinstance(obj, dict):
            for f in (obj.get("findings") or []):
                if isinstance(f, dict) and f.get("type"):
                    records.append(_norm_record(
                        "crawl", f["type"], f.get("severity", "info"),
                        f.get("url") or obj.get("domain") or "",
                        f.get("evidence", ""), key_extra=f.get("ref") or ""))
    return records, present


def compute_diff(old_recs, new_recs, old_modules=None, new_modules=None, only=None):
    """Compare normalized finding records from two runs. Pure function."""
    old_modules = set(old_modules if old_modules is not None
                      else {r["module"] for r in old_recs})
    new_modules = set(new_modules if new_modules is not None
                      else {r["module"] for r in new_recs})
    if only:
        wanted = {m.strip() for m in str(only).split(",") if m.strip()}
        old_recs = [r for r in old_recs if r["module"] in wanted]
        new_recs = [r for r in new_recs if r["module"] in wanted]
        old_modules &= wanted
        new_modules &= wanted

    common = old_modules & new_modules
    new_only = sorted(new_modules - old_modules)
    skipped_old = sorted(old_modules - new_modules)
    compared = sorted(common | set(new_only))

    old_map = {r["key"]: r for r in old_recs if r["module"] in common}
    new_map = {r["key"]: r for r in new_recs if r["module"] in (common | set(new_only))}

    def sort_key(r):
        return (_sev_rank(r["severity"]), r["module"], r["type"], r["url"],
                str(r.get("param") or ""))

    new_items = sorted([r for k, r in new_map.items() if k not in old_map], key=sort_key)
    resolved_items = sorted([r for k, r in old_map.items() if k not in new_map], key=sort_key)
    unchanged = len(set(old_map) & set(new_map))
    by_sev = {}
    for r in new_items:
        by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
    summary = {
        "new": len(new_items),
        "new_high_medium": sum(1 for r in new_items if _sev_rank(r["severity"]) <= 2),
        "resolved": len(resolved_items),
        "unchanged": unchanged,
        "by_severity": by_sev,
        "modules_compared": compared,
        "modules_new_only": new_only,
        "modules_skipped_old_only": skipped_old,
    }
    return {"summary": summary, "new_findings": new_items,
            "resolved_findings": resolved_items}


def write_diff_report(outdir, old_dir, new_dir, diff):
    os.makedirs(outdir, exist_ok=True)
    summary = diff["summary"]
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = []
    a = lines.append
    a("# bh.py Retest Diff")
    a("")
    a("- Generated: %s" % ts)
    a("- Tool: bh.py v%s" % VERSION)
    a("- Baseline: `%s`" % old_dir)
    a("- Current: `%s`" % new_dir)
    a("- Modules compared: %s" % (", ".join(summary["modules_compared"]) or "-"))
    if summary["modules_skipped_old_only"]:
        a("- Ignored (not in current run): %s" % ", ".join(summary["modules_skipped_old_only"]))
    if summary["modules_new_only"]:
        a("- New modules (no baseline): %s" % ", ".join(summary["modules_new_only"]))
    a("")
    a("## Summary")
    a("")
    a("| Metric | Count |")
    a("|---|---|")
    a("| New findings | %d |" % summary["new"])
    a("| New (medium/high/critical) | %d |" % summary["new_high_medium"])
    a("| Resolved / no longer present | %d |" % summary["resolved"])
    a("| Unchanged | %d |" % summary["unchanged"])
    a("")
    for title, rows in (("New Findings", diff["new_findings"]),
                        ("Resolved Findings", diff["resolved_findings"])):
        a("## %s" % title)
        a("")
        if not rows:
            a("_none_")
            a("")
            continue
        a("| Severity | Module | Type | URL | Param | Evidence |")
        a("|---|---|---|---|---|---|")
        for r in rows:
            a("| %s | %s | %s | %s | %s | %s |" % (
                r["severity"], r["module"], r["type"], r["url"],
                ("`%s`" % r["param"]) if r.get("param") else "-",
                (r.get("evidence") or "-").replace("|", "\\|")[:140]))
        a("")
    md_path = os.path.join(outdir, "diff.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    js_path = save_json(outdir, "diff.json", {
        "generated": ts, "tool_version": VERSION,
        "old": old_dir, "new": new_dir, "summary": summary,
        "new_findings": diff["new_findings"],
        "resolved_findings": diff["resolved_findings"],
    })
    return md_path, js_path


def cmd_diff(args):
    old_dir, new_dir = args.old, args.new
    outdir = args.out or os.path.join(new_dir, "diff")
    banner("RETEST DIFF")
    if not os.path.isdir(old_dir):
        log("  [!] baseline directory not found: %s" % old_dir)
    if not os.path.isdir(new_dir):
        log("  [!] current directory not found: %s" % new_dir)

    old_recs, old_mods = collect_outdir_findings(old_dir)
    new_recs, new_mods = collect_outdir_findings(new_dir)
    diff = compute_diff(old_recs, new_recs, old_mods, new_mods,
                        only=getattr(args, "only", None))
    summary = diff["summary"]
    log("  [*] baseline: %s (%d module(s), %d record(s))" % (old_dir, len(old_mods), len(old_recs)))
    log("  [*] current : %s (%d module(s), %d record(s))" % (new_dir, len(new_mods), len(new_recs)))
    if summary["modules_skipped_old_only"]:
        log("  [!] ignored (not in current run): %s" % ", ".join(summary["modules_skipped_old_only"]))
    if summary["modules_new_only"]:
        log("  [*] new module(s) without baseline: %s" % ", ".join(summary["modules_new_only"]))
    if not summary["modules_compared"]:
        log("  [!] no comparable findings (run recon/urls/secrets/dirs/fuzz/cors/takeover/graphql/api/jwt/sourcemaps/headers/redirects/params first)")

    for change, rows in (("new", diff["new_findings"]),
                         ("resolved", diff["resolved_findings"])):
        for r in rows:
            rec = {"event": "diff", "change": change}
            for k in DIFF_FIELD_KEYS:
                rec[k] = r.get(k)
            emit(rec)
            log("  [%s] %-7s %-6s %-8s %-30s %s%s | %s" % (
                "!" if (change == "new" and _sev_rank(r["severity"]) <= 2) else "+",
                "NEW" if change == "new" else "FIXED",
                str(r["severity"]).upper(), r["module"], r["type"], r["url"],
                (" param=%s" % r["param"]) if r.get("param") else "",
                r["evidence"][:100]))
    log("  [*] unchanged: %d" % summary["unchanged"])
    emit({"event": "diff_summary", "module": "diff",
          "new": summary["new"], "new_high_medium": summary["new_high_medium"],
          "resolved": summary["resolved"], "unchanged": summary["unchanged"],
          "by_severity": summary["by_severity"],
          "modules_compared": summary["modules_compared"]})

    md_path, js_path = write_diff_report(outdir, old_dir, new_dir, diff)
    summary_box("RETEST DIFF COMPLETE", [
        ("new", summary["new"],
         BRED if summary["new_high_medium"] else (YELLOW if summary["new"] else GREEN)),
        ("new med/high", summary["new_high_medium"], BRED if summary["new_high_medium"] else GREEN),
        ("resolved", summary["resolved"], GREEN if summary["resolved"] else ""),
        ("unchanged", summary["unchanged"]),
        ("json", js_path),
        ("report", md_path),
    ])
    return {"summary": summary, "new_findings": diff["new_findings"],
            "resolved_findings": diff["resolved_findings"],
            "outdir": outdir, "report": md_path, "json": js_path}


# ------------------------------------------------------------- run history

RUN_MODULE_FILES = ("hosts.json", "secrets.json", "dirs.json", "fuzz.json",
                    "cors.json", "takeover.json", "graphql.json", "api.json",
                    "jwt.json", "sourcemaps.json", "headers.json", "redirects.json",
                    "params.json", "exposure.json", "wellknown.json", "dns.json",
                    "oidc.json", "api_probe.json", "cache.json", "authz.json",
                    "origin.json", "backups.json", "crawl.json",
                    "nuclei.json", "httpx.json")


def _natural_key(name):
    """Sort key so run2 sorts before run10 (stable across mixed names)."""
    parts = re.split(r"(\d+)", str(name or ""))
    return [(0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts if p != ""]


def discover_run_dirs(root):
    """Return immediate subdirs of `root` that contain bh.py module JSON files.

    Sorted in natural chronological order (run2 before run10). If `root` itself
    is a run dir (has module files, no run subdirs), returns [root].
    """
    if not root or not os.path.isdir(root):
        return []
    try:
        names = os.listdir(root)
    except Exception:
        return []
    found = []
    for name in names:
        p = os.path.join(root, name)
        if os.path.isdir(p) and any(
                os.path.exists(os.path.join(p, fn)) for fn in RUN_MODULE_FILES):
            found.append(p)
    if not found and any(os.path.exists(os.path.join(root, fn))
                         for fn in RUN_MODULE_FILES):
        return [root]
    found.sort(key=lambda p: _natural_key(os.path.basename(os.path.normpath(p))))
    return found


def compute_history(run_dirs, only=None):
    """Build timeline + open findings across ordered output dirs. Pure (reads disk).

    Each module is compared against its latest known state, so a module that
    was skipped in an intermediate run is neither falsely "new" nor "resolved".
    """
    wanted = None
    if only:
        wanted = {m.strip() for m in str(only).split(",") if m.strip()}
    known = {}       # module -> {key: rec} (latest known state per module)
    first_seen = {}  # key -> (run index, run name)
    last_seen = {}
    seen_count = {}
    runs_meta, timeline = [], []
    total_new = total_resolved = 0

    for idx, d in enumerate(run_dirs):
        recs, mods = collect_outdir_findings(d)
        if wanted is not None:
            recs = [r for r in recs if r["module"] in wanted]
            mods = set(mods) & wanted
        else:
            mods = set(mods)
        name = os.path.basename(os.path.normpath(d)) or d
        cur_by_mod = {}
        for r in recs:
            cur_by_mod.setdefault(r["module"], {})[r["key"]] = r

        new_items, resolved_items = [], []
        unchanged = 0
        for mod in sorted(mods):
            cur = cur_by_mod.get(mod, {})
            had_old = idx > 0 and mod in known
            old = known.get(mod, {})
            if had_old:
                new_items.extend([r for k, r in cur.items() if k not in old])
                resolved_items.extend([r for k, r in old.items() if k not in cur])
                unchanged += len(set(cur) & set(old))
            else:
                new_items.extend(cur.values())
            known[mod] = cur
        skipped = sorted(m for m in known if m not in mods)

        for r in resolved_items:
            k = r["key"]
            first_seen.pop(k, None)
            last_seen.pop(k, None)
            seen_count.pop(k, None)
        for r in new_items:
            k = r["key"]
            if k not in first_seen:
                first_seen[k] = (idx, name)
            last_seen[k] = (idx, name)
            seen_count[k] = seen_count.get(k, 0) + 1
        new_keys = {r["key"] for r in new_items}
        for mod in mods:
            for k, _r in cur_by_mod.get(mod, {}).items():
                if k in new_keys:
                    continue
                last_seen[k] = (idx, name)
                seen_count[k] = seen_count.get(k, 0) + 1

        open_n = sum(len(v) for v in known.values())
        nhm = sum(1 for r in new_items if _sev_rank(r["severity"]) <= 2)
        runs_meta.append({"name": name, "path": d, "modules": sorted(mods),
                          "records": len(recs)})
        timeline.append({
            "index": idx, "run": name, "path": d, "modules": sorted(mods),
            "new": len(new_items), "new_high_medium": nhm,
            "resolved": len(resolved_items), "unchanged": unchanged,
            "open": open_n, "skipped_modules": skipped,
        })
        total_new += len(new_items)
        total_resolved += len(resolved_items)

    latest_idx = len(run_dirs) - 1
    open_items = []
    for mod in sorted(known):
        for k, r in known[mod].items():
            fs = first_seen.get(k, (latest_idx, ""))
            ls = last_seen.get(k, fs)
            item = dict(r)
            item["first_seen"] = fs[1]
            item["first_seen_index"] = fs[0]
            item["last_seen"] = ls[1]
            item["age_runs"] = max(0, latest_idx - fs[0])
            item["runs_present"] = seen_count.get(k, 1)
            open_items.append(item)
    open_items.sort(key=lambda r: (_sev_rank(r["severity"]), r["module"], r["type"],
                                   r["url"], str(r.get("param") or "")))

    summary = {
        "runs": len(run_dirs),
        "total_new_events": total_new,
        "total_resolved_events": total_resolved,
        "latest_open": timeline[-1]["open"] if timeline else 0,
        "latest_new": timeline[-1]["new"] if timeline else 0,
        "latest_resolved": timeline[-1]["resolved"] if timeline else 0,
        "open_high_medium": sum(1 for r in open_items if _sev_rank(r["severity"]) <= 2),
    }
    return {"runs": runs_meta, "timeline": timeline, "open_findings": open_items,
            "summary": summary}


def write_history_report(outdir, data):
    os.makedirs(outdir, exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    summary = data["summary"]
    lines = []
    a = lines.append
    a("# bh.py Run History")
    a("")
    a("- Generated: %s" % ts)
    a("- Tool: bh.py v%s" % VERSION)
    a("- Runs: %d" % summary["runs"])
    a("")
    a("## Summary")
    a("")
    a("| Metric | Count |")
    a("|---|---|")
    a("| Runs analyzed | %d |" % summary["runs"])
    a("| Total new finding events | %d |" % summary["total_new_events"])
    a("| Total resolved events | %d |" % summary["total_resolved_events"])
    a("| Latest run new | %d |" % summary["latest_new"])
    a("| Latest run resolved | %d |" % summary["latest_resolved"])
    a("| Open findings (latest) | %d |" % summary["latest_open"])
    a("| Open medium/high/critical | %d |" % summary["open_high_medium"])
    a("")
    a("## Timeline")
    a("")
    a("| # | Run | Modules | New | New med/high | Resolved | Unchanged | Open |")
    a("|---|---|---|---|---|---|---|---|")
    for t in data["timeline"]:
        a("| %d | `%s` | %s | %d | %d | %d | %d | %d |" % (
            t["index"] + 1, t["run"], ", ".join(t["modules"]) or "-",
            t["new"], t["new_high_medium"], t["resolved"], t["unchanged"], t["open"]))
    a("")
    skipped_any = [t for t in data["timeline"] if t.get("skipped_modules")]
    if skipped_any:
        a("**Modules not re-run (state carried over):**")
        a("")
        for t in skipped_any:
            a("- `%s`: %s" % (t["run"], ", ".join(t["skipped_modules"])))
        a("")
    a("## Open Findings")
    a("")
    if not data["open_findings"]:
        a("_none_")
        a("")
    else:
        a("| Severity | Module | Type | URL | Param | First seen | Age (runs) | Seen in | Evidence |")
        a("|---|---|---|---|---|---|---|---|---|")
        for r in data["open_findings"]:
            a("| %s | %s | %s | %s | %s | `%s` | %d | %d | %s |" % (
                r["severity"], r["module"], r["type"], r["url"],
                ("`%s`" % r["param"]) if r.get("param") else "-",
                r.get("first_seen") or "-", r.get("age_runs", 0),
                r.get("runs_present", 1),
                (r.get("evidence") or "-").replace("|", "\\|")[:140]))
        a("")
    md_path = os.path.join(outdir, "history.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    js_path = save_json(outdir, "history.json", {
        "generated": ts, "tool_version": VERSION, "summary": summary,
        "runs": data["runs"], "timeline": data["timeline"],
        "open_findings": data["open_findings"],
    })
    return md_path, js_path


def cmd_history(args):
    outdir = args.out or os.path.join("bh_out", "history")
    banner("RUN HISTORY")
    if getattr(args, "runs", None):
        run_dirs = list(args.runs)
        for d in run_dirs:
            if not os.path.isdir(d):
                log("  [!] run dir not found: %s" % d)
    else:
        root = args.root
        run_dirs = discover_run_dirs(root)
        if not os.path.isdir(root):
            log("  [!] root directory not found: %s" % root)
        elif not run_dirs:
            log("  [!] no run directories with module JSON files under %s" % root)
    log("  [*] %d run(s) in chronological order: %s" % (
        len(run_dirs),
        ", ".join(os.path.basename(os.path.normpath(d)) or d for d in run_dirs) or "-"))

    data = compute_history(run_dirs, only=getattr(args, "only", None))
    for t in data["timeline"]:
        emit({"event": "history_timeline", "module": "history", "run": t["run"],
              "index": t["index"], "path": t["path"], "modules": t["modules"],
              "new": t["new"], "new_high_medium": t["new_high_medium"],
              "resolved": t["resolved"], "unchanged": t["unchanged"],
              "open": t["open"], "skipped_modules": t["skipped_modules"]})
        log("  [%s] %-24s new=%-3d (med/high %d) resolved=%-3d open=%-3d%s" % (
            "!" if t["new_high_medium"] else "+", t["run"], t["new"],
            t["new_high_medium"], t["resolved"], t["open"],
            ("  skipped: " + ", ".join(t["skipped_modules"])) if t["skipped_modules"] else ""))
    open_items = data["open_findings"]
    show_all = len(open_items) <= 30
    for r in open_items:
        rec = dict(r)
        rec["event"] = "history_open"
        emit(rec)
        if show_all or _sev_rank(r["severity"]) <= 2:
            log("  [%s] OPEN %-7s %-8s %-28s %s%s | first seen %s (%d run(s) ago)" % (
                "!" if _sev_rank(r["severity"]) <= 2 else "+",
                str(r["severity"]).upper(), r["module"], r["type"], r["url"],
                (" param=%s" % r["param"]) if r.get("param") else "",
                r.get("first_seen") or "-", r.get("age_runs", 0)))
    if not show_all:
        log("  [*] (%d info/low open finding(s) omitted from console; see JSON/report)"
            % (len(open_items) - sum(1 for r in open_items
                                     if _sev_rank(r["severity"]) <= 2)))
    summary = data["summary"]
    emit({"event": "history_summary", "module": "history", "runs": summary["runs"],
          "total_new_events": summary["total_new_events"],
          "total_resolved_events": summary["total_resolved_events"],
          "latest_open": summary["latest_open"], "latest_new": summary["latest_new"],
          "latest_resolved": summary["latest_resolved"],
          "open_high_medium": summary["open_high_medium"]})
    md_path, js_path = write_history_report(outdir, data)
    summary_box("RUN HISTORY COMPLETE", [
        ("runs", summary["runs"]),
        ("new events", summary["total_new_events"]),
        ("resolved events", summary["total_resolved_events"],
         GREEN if summary["total_resolved_events"] else ""),
        ("latest open", summary["latest_open"],
         BRED if summary["open_high_medium"] else (YELLOW if summary["latest_open"] else GREEN)),
        ("open med/high", summary["open_high_medium"],
         BRED if summary["open_high_medium"] else GREEN),
        ("json", js_path),
        ("report", md_path),
    ])
    return {"summary": summary, "timeline": data["timeline"],
            "open_findings": data["open_findings"], "outdir": outdir,
            "report": md_path, "json": js_path}


# ------------------------------------------------------------------- watch

WATCH_MODULES = ("recon", "urls", "secrets", "jwt", "takeover", "cors", "fuzz",
                 "graphql", "api", "api-probe", "cache", "authz", "origin", "backups",
                 "crawl", "sourcemaps", "headers", "redirects", "params",
                 "exposure", "wellknown", "dns", "oidc")
WATCH_URL_MODULES = ("cors", "fuzz", "graphql", "api", "params", "exposure",
                     "wellknown", "dns", "oidc", "cache", "authz", "backups", "crawl")
WATCH_URL_DEFAULT = ("cors", "fuzz", "graphql", "params")


def normalize_watch_modules(spec, url_mode, include_params=False):
    """Return (modules, error) for the watch command.

    URL mode (`watch -u URL`) only allows URL-capable modules (cors/fuzz/graphql/api/
    params/exposure/wellknown/dns/oidc/cache/authz/backups/crawl) and defaults to
    cors,fuzz,graphql,params. Domain mode defaults to the full pipeline (recon,urls,
    secrets,jwt,takeover,cors,fuzz,graphql,api,sourcemaps,headers,redirects,exposure,
    wellknown,dns,oidc), plus params when include_params is set. v1.19 modules
    (api-probe/cache/authz/origin/backups/crawl) are opt-in via `spec` so scheduled
    monitors keep their runtime. Explicit `spec` is comma-separated module names.
    """
    if spec:
        raw = [m.strip().lower() for m in str(spec).split(",") if m.strip()]
        if not raw:
            return None, "--modules is empty"
        bad = [m for m in raw if m not in WATCH_MODULES]
        if bad:
            return None, "unknown watch module(s): %s (allowed: %s)" % (
                ", ".join(bad), ", ".join(WATCH_MODULES))
        sel = [m for m in WATCH_MODULES if m in set(raw)]
        if url_mode:
            domain_only = [m for m in sel if m not in WATCH_URL_MODULES]
            if domain_only:
                return None, "module(s) require --domain (not valid with watch -u): %s" % (
                    ", ".join(domain_only))
        return sel, None
    if url_mode:
        return list(WATCH_URL_DEFAULT), None
    base = ["recon", "urls", "secrets", "jwt", "takeover", "cors", "fuzz", "graphql",
            "api", "sourcemaps", "headers", "redirects", "exposure", "wellknown",
            "dns", "oidc"]
    if include_params:
        base.append("params")
    return base, None


def _new_cycle_dir(root):
    """Create a fresh, natural-sortable cycle directory under root -> (path, name)."""
    base = "run-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(root, base)
    n = 2
    while os.path.exists(path):
        path = os.path.join(root, "%s-%d" % (base, n))
        n += 1
    os.makedirs(path, exist_ok=True)
    return path, os.path.basename(path)


def _watch_find_seed(fname, prev_runs, seed_dir):
    """Find the newest copy of a cache file (hosts.json/urls.json) for seeding a cycle."""
    candidates = []
    if seed_dir:
        candidates.append(seed_dir)
    candidates.extend(reversed(prev_runs))
    for d in candidates:
        p = os.path.join(d, fname)
        if os.path.isfile(p):
            return p
    return None


def _watch_cycle_args(args, cycle_dir):
    """Clone watch args into a full args namespace usable by the module cmd_* functions."""
    ns = argparse.Namespace(**vars(args))
    ns.out = cycle_dir
    ns.url = None
    ns.limit = 5000
    ns.max_js = 150
    ns.max_urls = getattr(args, "max_urls", None) or 10
    ns.max_params = getattr(args, "max_params", None) or 8
    ns.max_probes = getattr(args, "max_probes", 5)
    ns.no_query_probe = bool(getattr(args, "no_query_probe", False))
    ns.no_host_header = bool(getattr(args, "no_host_header", False))
    ns.no_crlf = bool(getattr(args, "no_crlf", False))
    ns.no_idor = bool(getattr(args, "no_idor", False))
    ns.no_methods = bool(getattr(args, "no_methods", False))
    ns.post_json = None
    ns.post_form = None
    ns.wordlist = getattr(args, "wordlist", None)
    ns.max_words = getattr(args, "max_words", 0) or 0
    ns.probe = bool(getattr(args, "probe", False))
    ns.max_fuzz = getattr(args, "max_fuzz", 5)
    ns.max_files = getattr(args, "max_files", None) or 25
    ns.no_guess = bool(getattr(args, "no_guess", False))
    ns.max_hops = getattr(args, "max_hops", None) or REDIRECTS_MAX_HOPS
    ns.no_probe = bool(getattr(args, "no_probe", False))
    ns.ext = None
    ns.max_endpoints = getattr(args, "max_endpoints", None) or API_PROBE_MAX_ENDPOINTS
    ns.all_endpoints = bool(getattr(args, "all_endpoints", False))
    ns.no_deception = bool(getattr(args, "no_deception", False))
    ns.auth_a = getattr(args, "auth_a", None)
    ns.auth_b = getattr(args, "auth_b", None)
    ns.urls_file = getattr(args, "urls_file", None)
    ns.max_ips = getattr(args, "max_ips", None) or 20
    ns.probe_aux = bool(getattr(args, "probe_aux", False))
    ns.max_candidates = getattr(args, "max_candidates", None) or BACKUPS_MAX_CANDIDATES
    ns.max_pages = getattr(args, "max_pages", None) or CRAWL_MAX_PAGES
    ns.max_depth = getattr(args, "max_depth", None)
    if ns.max_depth is None:
        ns.max_depth = CRAWL_MAX_DEPTH
    return ns


def _is_discord_webhook(url):
    """True when the webhook URL is a Discord webhook (payload shape differs)."""
    return "discord.com/api/webhooks" in str(url or "").lower()


def _watch_webhook_payload(data, discord=False):
    """Build the webhook JSON body from a watch-cycle summary dict (pure)."""
    payload = {
        "tool": str(data.get("tool") or "bh.py"),
        "version": str(data.get("version") or VERSION),
        "event": str(data.get("event") or "watch"),
        "target": str(data.get("target") or "-"),
        "cycle": data.get("cycle"),
        "run": str(data.get("run") or "-"),
        "generated": str(data.get("generated") or ""),
        "new": int(data.get("new") or 0),
        "new_high_medium": int(data.get("new_high_medium") or 0),
        "resolved": int(data.get("resolved") or 0),
        "open": int(data.get("open") or 0),
        "findings": [],
    }
    for f in (data.get("findings") or [])[:25]:
        if not isinstance(f, dict):
            continue
        payload["findings"].append({
            "type": str(f.get("type") or "-"),
            "severity": str(f.get("severity") or "info"),
            "url": str(f.get("url") or "")[:300],
            "param": f.get("param"),
            "module": str(f.get("module") or ""),
            "evidence": str(f.get("evidence") or "")[:300],
        })
    if discord:
        lines = ["**bh.py watch** — %s (cycle %s)" % (payload["target"], payload["cycle"]),
                 "new: %d (med/high %d) | resolved: %d | open: %d" % (
                     payload["new"], payload["new_high_medium"],
                     payload["resolved"], payload["open"])]
        for f in payload["findings"][:10]:
            lines.append("- [%s] %s — %s" % (f["severity"], f["type"], f["url"]))
        payload = {"content": "\n".join(lines)[:2000]}
    return payload


def _webhook_post(url, payload, timeout=10):
    """POST JSON to a webhook. Deliberately bypasses the scope gate, request
    budget, and custom target headers so auth headers never leak to the
    webhook host and alerts survive budget exhaustion. Returns HTTP status."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "bh.py/%s" % VERSION)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return getattr(r, "status", None) or r.getcode()
    except urllib.error.HTTPError as e:
        return e.code


def _watch_notify(webhook_url, data):
    """Best-effort watch alert: never raises, never gated by scope/budget."""
    if not webhook_url:
        return False
    try:
        discord = _is_discord_webhook(webhook_url)
        payload = _watch_webhook_payload(data, discord=discord)
        status = int(_webhook_post(webhook_url, payload) or 0)
        if 200 <= status < 300:
            log("  [*] webhook notified (%s, cycle %s)"
                % ("discord" if discord else "generic", data.get("cycle")))
            return True
        log("  [!] webhook returned HTTP %s" % status)
    except Exception as e:
        log("  [!] webhook failed: %s" % e)
    return False


def cmd_watch(args):
    url = getattr(args, "url", None)
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    url_mode = bool(url)
    root = args.root
    os.makedirs(root, exist_ok=True)
    mods, err = normalize_watch_modules(getattr(args, "modules", None), url_mode,
                                        bool(getattr(args, "params", False)))
    if err:
        log("  [!] %s" % err)
        return {"cycles": [], "root": root,
                "summary": {"cycles": 0, "new": 0, "new_high_medium": 0, "resolved": 0,
                            "latest_open": 0, "open_high_medium": 0}}
    iterations = getattr(args, "iterations", 1)
    if iterations is None:
        iterations = 1
    iterations = max(0, int(iterations))
    interval = getattr(args, "interval", 0.0) or 0.0
    seed_dir = getattr(args, "seed", None)
    if seed_dir and not os.path.isdir(seed_dir):
        log("  [!] seed dir not found: %s" % seed_dir)
    fail_on_new = bool(getattr(args, "fail_on_new", False))
    webhook = getattr(args, "webhook", None)

    banner("WATCH: %s" % (url if url_mode else domain))
    log("  [*] root: %s | modules: %s | iterations: %s | interval: %.1fs%s"
        % (root, ",".join(mods), "infinite" if iterations == 0 else iterations, interval,
           (" | webhook: yes" if webhook else "")))

    cmds = {"recon": cmd_recon, "urls": cmd_urls, "secrets": cmd_secrets, "jwt": cmd_jwt,
            "takeover": cmd_takeover, "cors": cmd_cors, "fuzz": cmd_fuzz,
            "graphql": cmd_graphql, "api": cmd_api, "api-probe": cmd_api_probe,
            "cache": cmd_cache, "authz": cmd_authz, "origin": cmd_origin,
            "backups": cmd_backups, "crawl": cmd_crawl,
            "sourcemaps": cmd_sourcemaps,
            "headers": cmd_headers, "redirects": cmd_redirects, "params": cmd_params,
            "exposure": cmd_exposure, "wellknown": cmd_wellknown, "dns": cmd_dns,
            "oidc": cmd_oidc}
    cycles = []
    total_new = total_nhm = total_resolved = 0
    cyc = 0
    while True:
        cyc += 1
        prev_runs = discover_run_dirs(root)
        baseline_seed = not prev_runs
        prev_open, prev_mods = [], set()
        if prev_runs:
            hist_prev = compute_history(prev_runs)
            prev_open = hist_prev["open_findings"]
            for pd in prev_runs:
                _rr, pmods = collect_outdir_findings(pd)
                prev_mods |= set(pmods)

        cycle_dir, cycle_name = _new_cycle_dir(root)
        seeded = []
        for fname, writer in (("hosts.json", "recon"), ("urls.json", "urls"),
                              ("secrets.json", "secrets")):
            if writer in mods:
                continue
            src = _watch_find_seed(fname, prev_runs, seed_dir)
            if src:
                try:
                    shutil.copyfile(src, os.path.join(cycle_dir, fname))
                    seeded.append("%s<-%s" % (fname, os.path.basename(os.path.dirname(src)) or "."))
                except Exception as e:
                    log("  [-] seed %s failed: %s" % (fname, e))
        log("  [*] cycle %d -> %s%s" % (
            cyc, cycle_dir, (" | seeded " + ", ".join(seeded)) if seeded else ""))

        cycle_args = _watch_cycle_args(args, cycle_dir)
        for m in mods:
            cycle_args.url = url if url_mode else None
            try:
                cmds[m](cycle_args)
            except KeyboardInterrupt:
                raise
            except Exception as e:
                log("  [-] module %s failed: %s" % (m, e))

        cur_recs, cur_mods = collect_outdir_findings(cycle_dir)
        if baseline_seed:
            delta = {"new": 0, "new_high_medium": 0, "resolved": 0, "unchanged": 0}
            open_n = len(cur_recs)
            log("  [*] baseline cycle: %d finding(s) recorded (not treated as regressions)"
                % len(cur_recs))
        else:
            dd = compute_diff(prev_open, cur_recs, prev_mods, cur_mods)
            s = dd["summary"]
            delta = {"new": s["new"], "new_high_medium": s["new_high_medium"],
                     "resolved": s["resolved"], "unchanged": s["unchanged"]}
            for change, rows in (("new", dd["new_findings"]),
                                 ("resolved", dd["resolved_findings"])):
                for r in rows:
                    rec = {"event": "diff", "change": change, "cycle": cycle_name}
                    for k in DIFF_FIELD_KEYS:
                        rec[k] = r.get(k)
                    emit(rec)
                    log("  [%s] %-7s %-6s %-8s %-30s %s%s | %s" % (
                        "!" if (change == "new" and _sev_rank(r["severity"]) <= 2) else "+",
                        "NEW" if change == "new" else "FIXED",
                        str(r["severity"]).upper(), r["module"], r["type"], r["url"],
                        (" param=%s" % r["param"]) if r.get("param") else "",
                        r["evidence"][:100]))
            prev_keys = {r["key"] for r in prev_open}
            new_keys = {r["key"] for r in dd["new_findings"]}
            res_keys = {r["key"] for r in dd["resolved_findings"]}
            open_n = len((prev_keys - res_keys) | new_keys)

        entry = {"cycle": cyc, "run": cycle_name, "path": cycle_dir,
                 "modules": sorted(cur_mods), "baseline": baseline_seed,
                 "new": delta["new"], "new_high_medium": delta["new_high_medium"],
                 "resolved": delta["resolved"], "unchanged": delta["unchanged"],
                 "open": open_n}
        cycles.append(entry)
        emit({"event": "watch_cycle", "module": "watch", "cycle": cyc,
              "run": cycle_name, "path": cycle_dir, "modules": sorted(cur_mods),
              "baseline": baseline_seed, "new": delta["new"],
              "new_high_medium": delta["new_high_medium"],
              "resolved": delta["resolved"], "unchanged": delta["unchanged"],
              "open": open_n})
        log("  [*] cycle %d %s: new=%d (med/high %d) resolved=%d unchanged=%d open=%d"
            % (cyc, cycle_name, delta["new"], delta["new_high_medium"],
               delta["resolved"], delta["unchanged"], open_n))
        if webhook and not baseline_seed and delta["new"] > 0:
            _watch_notify(webhook, {
                "tool": "bh.py", "version": VERSION, "event": "watch",
                "target": url if url_mode else domain, "cycle": cyc,
                "run": cycle_name,
                "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "new": delta["new"], "new_high_medium": delta["new_high_medium"],
                "resolved": delta["resolved"], "open": open_n,
                "findings": [{k: r.get(k) for k in DIFF_FIELD_KEYS}
                             for r in dd["new_findings"][:25]],
            })
        total_new += delta["new"]
        total_nhm += delta["new_high_medium"]
        total_resolved += delta["resolved"]
        if fail_on_new and delta["new_high_medium"] > 0:
            log("  [!] regression detected: %d new medium/high finding(s) (--fail-on-new) — stopping"
                % delta["new_high_medium"])
            break
        if iterations and cyc >= iterations:
            break
        if interval > 0:
            log("  [*] next cycle in %.1fs (Ctrl+C to stop)" % interval)
            time.sleep(interval)

    all_runs = discover_run_dirs(root)
    hist = compute_history(all_runs)
    hs = hist["summary"]
    hist_md = hist_js = None
    if not getattr(args, "no_history", False):
        hist_md, hist_js = write_history_report(os.path.join(root, "history"), hist)
    summary = {
        "cycles": len(cycles), "new": total_new, "new_high_medium": total_nhm,
        "resolved": total_resolved, "latest_open": hs["latest_open"],
        "open_high_medium": hs["open_high_medium"],
        "history_runs": hs["runs"], "history_new": hs["total_new_events"],
        "history_resolved": hs["total_resolved_events"],
    }
    rows = [
        ("cycles", len(cycles)),
        ("new regressions", "%d (%d med/high)" % (total_new, total_nhm),
         BRED if total_nhm else (YELLOW if total_new else GREEN)),
        ("resolved", total_resolved, GREEN if total_resolved else ""),
        ("open findings", hs["latest_open"],
         BRED if hs["open_high_medium"] else (YELLOW if hs["latest_open"] else GREEN)),
        ("open med/high", hs["open_high_medium"], BRED if hs["open_high_medium"] else GREEN),
    ]
    if hist_md:
        rows.append(("history", hist_md))
        rows.append(("json", hist_js))
    rows.append(("root", root))
    summary_box("WATCH COMPLETE", rows)
    return {"cycles": cycles, "summary": summary, "root": root,
            "history_report": hist_md, "history_json": hist_js}


# ------------------------------------------------------------------ export

EXPORT_CHECKLIST = ("In scope", "Reproduced manually", "Impact confirmed",
                    "Evidence captured (secrets/PII redacted)", "Reported")
EXPORT_SEVERITIES = ("critical", "high", "medium", "low", "info")

FINDING_HINTS = (
    (r"^xss-reflected-raw$",
     "Confirm the raw <tag> executes in a browser (alert/document.domain), note any CSP or "
     "output context, and capture the request + rendered response."),
    (r"^reflection-encoded$",
     "Encoded reflection is usually informational; test context-specific bypasses "
     "(attribute/JS string/URL) before reporting."),
    (r"^sql-error$",
     "Confirm with a harmless boolean or time-based differential, identify DBMS/version, and "
     "stop at proof (no data extraction beyond what is authorized)."),
    (r"^open-redirect$",
     "Show the Location/body redirect with a neutral external domain; document impact "
     "(OAuth token theft, phishing chain) to justify severity."),
    (r"^path-traversal$",
     "Confirm with a harmless readable file, record the exact payload and response snippet; "
     "do not read sensitive data beyond proof."),
    (r"^param-found$",
     "Document what changes when the hidden parameter is present; test authorization/data "
     "exposure (IDOR) with an authorized account."),
    (r"^json-error$",
     "Malformed-JSON errors are informational; check whether the error leaks stack traces, "
     "framework details or internal paths before reporting."),
    (r"^host-header$",
     "Check whether the reflected Host/X-Forwarded-Host reaches password-reset links, cache "
     "keys or routing; lower severity if impact is only reflection."),
    (r"^origin-reflect",
     "Prove a credentialed cross-origin read of sensitive data in a browser (fetch with "
     "credentials). A single reflected origin is lower impact unless it is attacker-controllable "
     "(check ACAC)."),
    (r"^null-origin$",
     "Prove a credentialed read from a sandboxed iframe/null origin in a browser; check ACAC "
     "and sensitive response data."),
    (r"^preflight",
     "Confirm the preflight reflects arbitrary origins with credentials and that the actual "
     "request returns sensitive data."),
    (r"^wildcard$",
     "ACAO * without credentials is usually informational; verify whether credentials or "
     "sensitive unauthenticated data make it exploitable."),
    (r"^takeover-",
     "Verify the dangling provider resource can actually be claimed (provider dashboard/CLI) "
     "before claiming impact; capture the CNAME chain + provider response."),
    (r"^graphql-introspection",
     "Schema exposure is informational by itself; use it to find sensitive queries/mutations "
     "and test them manually with an authorized account."),
    (r"^graphql-mutations-exposed$",
     "Names visible without auth do not prove execution; test only non-destructive read/resolve "
     "paths or authorized test mutations."),
    (r"^graphql-query-unauthenticated$",
     "Confirm the returned data is sensitive and not public by design; capture the query and "
     "response."),
    (r"^graphql-ide-exposed$",
     "Check whether the IDE allows arbitrary queries with the current session; otherwise note "
     "as low/info."),
    (r"^graphql-verbose-errors$",
     "Verbose GraphQL errors are low/info by themselves; check whether messages leak stack "
     "traces, internal paths or field hints that enable a deeper query."),
    (r"^graphql-field-suggestions$",
     "Field suggestions disclose schema names even with introspection disabled; use them to map "
     "types and test sensitive queries manually with an authorized account."),
    (r"^graphql-batch-enabled$",
     "Batching can amplify queries; check for rate-limit/auth gaps and whether batched operations "
     "bypass controls — do not run DoS tests."),
    (r"^graphql-get-query-enabled$",
     "GET queries are cacheable/CSRF-able; confirm only queries (no state-changing mutations) work "
     "via GET before reporting."),
    (r"^graphql-endpoint$",
     "Endpoint discovery only; enumerate operations via introspection or field suggestions and "
     "test sensitive queries manually."),
    (r"^graphql-",
     "Validate manually against the live endpoint with an authorized account; capture "
     "request/response and assess data sensitivity."),
    (r"^openapi-spec-exposed$",
     "A public API spec is documentation, not live proof by itself; use it to map endpoints, "
     "then verify sensitive operations manually with an authorized account."),
    (r"^openapi-sensitive-unauth-endpoint$",
     "No auth scheme is declared for this sensitive operation in the spec; confirm the live "
     "endpoint actually accepts unauthenticated requests before reporting (read-only first)."),
    (r"^openapi-sensitive-endpoint$",
     "Sensitive operation declared with auth in the spec; verify role/ownership checks and "
     "IDOR/BOLA on the live endpoint with an authorized account."),
    (r"^openapi-",
     "Validate the operation against the live API manually; the spec may be outdated, so capture "
     "request/response and confirm auth and ownership checks."),
    (r"^jwt-alg-none$",
     "alg=none is only exploitable if the server accepts unsigned tokens; verify with your own "
     "authorized test account (re-sign/alter your own token, never another user's) before reporting."),
    (r"^jwt-unsigned$",
     "An empty signature suggests the server may not verify signatures; confirm with your own "
     "authorized test account and document the exact request/response."),
    (r"^jwt-weak-secret$",
     "The HMAC signing secret was cracked offline from a weak dictionary. Confirm impact only by "
     "verifying your own authorized test session; recommend immediate key rotation and session "
     "invalidation, and redact the secret in reports."),
    (r"^jwt-missing-exp$",
     "Tokens without exp never expire; check whether logout/password change/account disable "
     "actually revokes them using an authorized test account."),
    (r"^jwt-long-lived$",
     "Long-lived tokens widen the window for replay if leaked; note the lifetime and recommend "
     "shorter expiry + refresh-token rotation."),
    (r"^jwt-expired$",
     "Expired token present in client code/local data is informational; check it is rejected "
     "server-side and was not left behind by mistake."),
    (r"^jwt-not-yet-valid$",
     "nbf is in the future — check clock-skew handling server-side; usually informational."),
    (r"^jwt-kid-header$",
     "kid is attacker-influenced input in some implementations; test key-lookup handling "
     "(path traversal/SQLi/key confusion) only against the authorized in-scope service."),
    (r"^jwt-remote-key-header$",
     "jku/x5u/jwk let the token point at an attacker-controlled key if the server fetches it "
     "without an allowlist; test with your own authorized test account and confirm SSRF/key-trust impact."),
    (r"^jwt-privileged-claims$",
     "Client-readable authorization claims are not a vulnerability by themselves; check that the "
     "server re-validates roles/ownership server-side and does not trust client-modified claims."),
    (r"^jwt-pii-claims$",
     "JWT payloads are only base64, not encrypted — note any PII exposed to anyone holding the "
     "token and recommend minimizing claims or using encryption (JWE)."),
    (r"^jwt-",
     "Validate the JWT finding manually against the authorized service using your own test "
     "account; capture request/response and never forge tokens for other users."),
    (r"^sourcemap-secret$",
     "A secret pattern matched inside the exposed source map's embedded sourcesContent. Validate "
     "the credential read-only within scope, do not abuse it, rotate it and redact the value in reports."),
    (r"^sourcemap-sources-content$",
     "The map embeds original source code (sourcesContent). Confirm the map is publicly reachable "
     "without auth, capture the request/response, and note whether it exposes internal hosts, "
     "feature flags or comments — source disclosure alone is usually lower severity than secrets."),
    (r"^sourcemap-exposed$",
     "A reachable source map is source disclosure; confirm it is production (not a public/staging "
     "showcase), check which sources it reveals, and chain with any leaked secrets or internal endpoints."),
    (r"^sourcemap-inline$",
     "Inline data: source maps ship the original source inside the public JS bundle; treat as "
     "source disclosure and check sourcesContent for secrets or internal endpoints."),
    (r"^sourcemap-",
     "Verify the exposed map is publicly reachable without authentication, summarize what source "
     "paths/secrets it reveals, and redact secrets in reports."),
    (r"^header-csp-missing$",
     "No Content-Security-Policy is a defense-in-depth gap, not a bug by itself; chain it with a "
     "confirmed XSS or data-exfil vector before reporting, and capture the response headers."),
    (r"^header-csp-report-only$",
     "CSP Report-Only does not block anything; check whether an enforced policy exists and whether "
     "the report-only policy would block a confirmed XSS PoC."),
    (r"^header-csp-unsafe-inline$",
     "The policy allows 'unsafe-inline' (no nonce/hash/strict-dynamic) so inline scripts execute. "
     "Confirm with a harmless XSS PoC in an authorized test page and document the injection point."),
    (r"^header-csp-unsafe-eval$",
     "Allowing 'unsafe-eval' weakens CSP for DOM-XSS gadgets; combine with a confirmed injection "
     "sink before reporting and note the residual risk."),
    (r"^header-csp-wildcard$",
     "A wildcard/unrestricted script source makes CSP easy to bypass; confirm whether an "
     "attacker-controllable script host is reachable in scope before reporting."),
    (r"^header-hsts-missing$",
     "Missing HSTS on an HTTPS response is a downgrade/SSL-strip risk; confirm the site is served "
     "over HTTPS and check whether the HTTP port redirects to HTTPS."),
    (r"^header-hsts-short$",
     "A short HSTS max-age limits protection; note the value and recommend >= 180 days "
     "(15552000) once HTTPS is fully rolled out."),
    (r"^header-hsts-no-subdomains$",
     "Without includeSubDomains, subdomains can be downgraded; check whether any in-scope "
     "subdomain serves plain HTTP before raising severity."),
    (r"^header-xcto-missing$",
     "Missing X-Content-Type-Options: nosniff can enable MIME sniffing; chain with an upload or "
     "user-controlled content endpoint that serves attacker-controlled bytes."),
    (r"^header-xfo-missing$",
     "No X-Frame-Options and no CSP frame-ancestors may allow clickjacking. Confirm by framing the "
     "page in a browser and checking that a sensitive action (state change) is reachable."),
    (r"^header-referrer-policy-missing$",
     "Missing Referrer-Policy is usually informational; check whether sensitive tokens appear in "
     "URLs that leak cross-origin via Referer."),
    (r"^header-permissions-policy-missing$",
     "Missing Permissions-Policy is informational defense-in-depth; check whether powerful "
     "features (camera/mic/geolocation) are used by embedded third-party frames."),
    (r"^header-server-disclosure$",
     "Version/banner disclosure alone is low/info; use it to map the exact version to CVEs and "
     "test only the matching vulnerability read-only within scope."),
    (r"^cookie-missing-secure$",
     "Without Secure the cookie can be sent over plain HTTP. Confirm by capturing a request to "
     "the HTTP endpoint in scope; use only your own authorized session cookie."),
    (r"^cookie-missing-httponly$",
     "Without HttpOnly a script can read the cookie; only report with a confirmed XSS vector "
     "that can exfiltrate an authorized test session."),
    (r"^cookie-samesite-missing$",
     "Missing SameSite weakens CSRF defenses; check whether a state-changing endpoint lacks a "
     "CSRF token and can be triggered cross-site with an authorized test account."),
    (r"^cookie-samesite-none$",
     "SameSite=None is usually intentional for cross-site flows; verify Secure is set and that "
     "the endpoint has CSRF protection before reporting."),
    (r"^cookie-prefix-misconfig$",
     "The cookie name uses a __Host-/__Secure- prefix but violates its rules, so compliant "
     "browsers will reject it; confirm in a browser with your own test cookie."),
    (r"^header-",
     "Confirm the header gap in the live response (curl -sI) and only raise severity with a "
     "demonstrated exploit chain using authorized test sessions."),
    (r"^cookie-",
     "Verify the cookie attributes in the live Set-Cookie header and demonstrate impact with "
     "your own authorized session only; never use other users' cookies."),
    (r"^redirect-open-param$",
     "Confirm the open redirect manually with a neutral domain you control (never a real "
     "attacker site), capture the 302 Location, and document the impact chain (OAuth code/token "
     "theft, phishing, SSRF) before reporting."),
    (r"^redirect-downgrade$",
     "An HTTPS hop redirects to plain HTTP. Confirm the Location header with curl -sI and check "
     "whether the HTTP target is reachable and exposes cookies/content before reporting."),
    (r"^redirect-external$",
     "Off-scope redirects are usually benign (SSO, CDN, payment pages). Verify the external host "
     "is trusted/owned and only report when an attacker-controlled destination is reachable."),
    (r"^redirect-loop$",
     "A redirect loop is usually a misconfiguration/DoS nuisance; confirm with curl -sIL and "
     "check whether it is reachable unauthenticated before reporting as low."),
    (r"^redirect-chain-long$",
     "Long redirect chains are a hygiene issue; note the hop count and check whether any hop "
     "is attacker-influenced (open redirect, header injection) before reporting."),
    (r"^redirect-chain-truncated$",
     "The chain exceeded --max-hops; raise --max-hops and re-run to see the final destination "
     "and whether the chain ends in a loop or an external host."),
    (r"^redirect-to-non-http$",
     "A Location header using javascript:/data:/vbscript: is suspicious; check the endpoint "
     "response with curl -sI and whether user input reaches the Location before reporting."),
    (r"^redirect-meta-refresh$",
     "Meta-refresh redirects are common but can be abused if the target is user-controlled; "
     "check whether the target reflects a request parameter before raising severity."),
    (r"^redirect-js-redirect$",
     "A client-side JS redirect to an external host may be intentional (SSO/analytics); confirm "
     "the target is not user-controlled and check for a DOM-XSS/open-redirect chain."),
    (r"^redirect-",
     "Trace the chain with curl -sIL, capture each Location header, and only raise severity when "
     "the redirect is attacker-influenced or crosses into untrusted hosts."),
    (r"^exposure-env-file$",
     "A public .env means every credential in it is compromised. Re-check it is reachable "
     "unauthenticated, confirm the values are live (read-only, in scope), recommend removal + "
     "immediate rotation, and redact all secret values in the report."),
    (r"^exposure-git-repo$",
     "A reachable .git directory exposes full source history. Confirm you can read tracked files "
     "without auth, scan the history for committed secrets (then report them redacted), and "
     "recommend blocking .git at the web server."),
    (r"^exposure-svn-metadata$",
     "SVN metadata discloses repository structure and sometimes source. Confirm reachability "
     "without auth, note what it reveals, and recommend blocking .svn access."),
    (r"^exposure-dependency-file$",
     "A public package manifest discloses the exact dependency stack. Map versions to known CVEs "
     "and check for leaked scripts/tokens inside the file before reporting (usually medium/low)."),
    (r"^exposure-phpinfo$",
     "phpinfo() leaks paths, versions and configuration. Confirm it is reachable unauthenticated, "
     "note any credentials visible in the output (redacted), and recommend removal."),
    (r"^exposure-actuator-env$",
     "Actuator /env can expose live configuration including credentials. Confirm it responds "
     "unauthenticated, capture a redacted sample, and recommend auth + disabling sensitive "
     "endpoints; chain any exposed keys read-only within scope."),
    (r"^exposure-actuator$",
     "Exposed Spring Actuator endpoints disclose health/config/mappings. Map the enabled "
     "endpoints, check for sensitive data or state-changing actuators, and recommend restricting "
     "them to an internal network."),
    (r"^exposure-backup-file$",
     "A reachable backup/archive usually means source or DB disclosure. Download only as proof, "
     "check it for credentials (redact), and recommend deleting backups from the web root."),
    (r"^exposure-pprof$",
     "Go pprof exposes runtime internals (goroutines, heap, sometimes request paths). Confirm "
     "reachability, note data sensitivity, and recommend blocking /debug/pprof externally."),
    (r"^exposure-",
     "Confirm the path is publicly reachable without authentication, capture the request/response "
     "with sensitive content redacted, and recommend access restriction or removal."),
    (r"^wellknown-robots-sensitive-path$",
     "Robots disallow rules often map hidden admin/backup paths. Verify each path manually "
     "(read-only, in scope) — a real hidden surface raises severity, an empty rule does not."),
    (r"^wellknown-robots-all-disallow$",
     "Disallow: / is usually intentional; check whether the site is meant to be public "
     "(staging/development host) before reporting."),
    (r"^wellknown-sitemap-http$",
     "Plain-http sitemap URLs enable MITM/content injection on those pages; confirm the http URL "
     "is in scope and reachable before raising severity."),
    (r"^wellknown-sitemap-external$",
     "Off-host sitemap entries are usually CDN/analytics; only report when they point at "
     "attacker-controllable or untrusted hosts."),
    (r"^wellknown-security-txt-expired$",
     "An expired security.txt means researchers have no current contact; recommend refreshing "
     "the Expires field — usually informational."),
    (r"^wellknown-security-txt-no-contact$",
     "security.txt without Contact: gives researchers nowhere to report; recommend adding a "
     "Contact URI — usually informational."),
    (r"^wellknown-security-txt$",
     "A present security.txt is good hygiene; note the contact channels and expiry for the "
     "scope documentation — informational only."),
    (r"^wellknown-change-password$",
     "Confirm the endpoint requires an authenticated session and is not an open account-takeover "
     "vector; check for CSRF/old-password bypass with an authorized test account."),
    (r"^wellknown-",
     "Well-known files are inventory, not bugs by themselves; verify reachability without auth, "
     "note what they disclose, and only raise severity with a demonstrated impact chain."),
    (r"^dns-spf-missing$",
     "Publish an SPF TXT record listing your legitimate senders and ending with -all; confirm "
     "with a read-only TXT lookup (two resolvers) before reporting."),
    (r"^dns-spf-multiple$",
     "Multiple SPF records make receivers return permerror (mail breaks); merge them into one "
     "record and confirm the exact RR data with two independent DoH lookups."),
    (r"^dns-spf-all$",
     "+all/?all lets anyone spoof this domain; confirm the record verbatim (read-only lookup) "
     "and recommend -all once all legitimate senders are included."),
    (r"^dns-dmarc-missing$",
     "No DMARC record means receivers ignore sender alignment; recommend starting at p=none "
     "with rua= then moving to quarantine/reject — verify via a _dmarc TXT lookup."),
    (r"^dns-dmarc-none$",
     "p=none only monitors; confirm the policy record and recommend graduating to "
     "p=quarantine/reject once aggregate reports look clean."),
    (r"^dns-dkim-not-found$",
     "Selector guessing is not conclusive — check the DKIM selector in authorized test-mail "
     "headers or ask the operator before treating a missing selector as a finding."),
    (r"^dns-caa-missing$",
     "Missing CAA lets any public CA issue certificates for the domain; recommend adding CAA "
     "records — usually informational hardening."),
    (r"^dns-mta-sts-missing$",
     "Without an MTA-STS policy SMTP TLS can be silently downgraded; publish an _mta-sts TXT "
     "record (mode=testing first) and confirm via a read-only lookup."),
    (r"^dns-tls-rpt-missing$",
     "No TLS-RPT record means TLS delivery failures are invisible; recommend a _smtp._tls TXT "
     "record — informational."),
    (r"^dns-ns-dangling$",
     "A nameserver with no A/AAAA record means the delegation is broken or the NS was deleted "
     "carelessly. Confirm with two independent resolvers before reporting takeover potential."),
    (r"^dns-mx-dangling$",
     "An MX target that no longer resolves drops mail silently; confirm with two resolvers and "
     "check whether the provider re-issued the host before reporting."),
    (r"^dns-ns-single$",
     "A single nameserver is an availability risk, not a vulnerability; recommend a secondary "
     "NS — usually informational."),
    (r"^dns-wildcard$",
     "Wildcard DNS is often intentional (CDN/hosts); verify it is not masking dangling records "
     "or catching typosquat traffic before reporting."),
    (r"^dns-",
     "Confirm the record with a second read-only DNS lookup (DoH or dig), note the exact RR "
     "data, and check whether the configuration is intentional before reporting."),
    (r"^oidc-issuer-mismatch$",
     "An issuer mismatch breaks token-validation assumptions; re-fetch the discovery document "
     "and compare the issuer field byte-for-byte (read-only) before reporting."),
    (r"^oidc-http-endpoint$",
     "Plaintext http endpoints leak authorization codes and tokens in transit; confirm the URL "
     "is advertised in the live discovery document and recommend forcing https."),
    (r"^oidc-no-pkce$",
     "Missing PKCE (S256) enables authorization-code interception; confirm against the live "
     "discovery document and recommend enabling S256 for public clients."),
    (r"^oidc-implicit-grant$",
     "Implicit/hybrid response types put tokens in the URL fragment; confirm the provider still "
     "honors them and recommend code+PKCE instead — usually low."),
    (r"^oidc-jwks-unreachable$",
     "An unreachable JWKS breaks token signature validation; retry the fetch once (read-only) "
     "and check for a rotation race or misconfigured URI before reporting."),
    (r"^oidc-jwks-empty$",
     "An empty JWKS means no key can validate tokens; confirm with a second fetch and check for "
     "a rotation race before reporting."),
    (r"^oidc-jwks-symmetric$",
     "A symmetric (oct) key published in the JWKS exposes the signing secret; confirm the key "
     "material is returned unauthenticated and recommend immediate rotation."),
    (r"^oidc-jwks-alg-none$",
     "alg=none keys mean tokens can be forged without a secret; confirm via a second fetch and "
     "recommend removing the key immediately."),
    (r"^oidc-jwks-weak-key$",
     "An RSA key below 2048 bits is factorable with current hardware; confirm the modulus "
     "length from the live JWKS and recommend key rotation."),
    (r"^oidc-jwks-no-kid$",
     "Keys without a kid make selection/rotation ambiguous; confirm and recommend adding kid "
     "identifiers — usually low."),
    (r"^oidc-open-registration$",
     "Unauthenticated dynamic client registration can let attackers register malicious clients; "
     "verify from the discovery document (read-only) and the provider docs that no "
     "authentication is required before reporting."),
    (r"^oidc-registration-open$",
     "A dynamic registration endpoint is inventory, not a bug; check whether it requires "
     "authentication before raising severity."),
    (r"^oidc-doc-exposed$",
     "Public discovery documents are normal for OIDC; use the endpoint inventory for authorized "
     "testing — informational only."),
    (r"^oidc-",
     "Re-fetch the live discovery document (read-only), confirm the exact endpoint/config, and "
     "document a demonstrated impact chain before reporting."),
    (r"^api-unauth-accessible$",
     "An OpenAPI endpoint that declares auth (or is high-risk) answered a GET without credentials. "
     "Replay the request manually without cookies, confirm the response is real production data "
     "(not a public/health/sample endpoint), then compare with an authorized session."),
    (r"^api-probe-",
     "Replay the probe manually, confirm the data is sensitive and production, and document the "
     "missing authentication check with the exact request/response."),
    (r"^cache-poisoning$",
     "A unique header token persisted into a follow-up request for the same cache-buster URL. "
     "Re-test with fresh cache-busters and confirm the response is actually stored by a shared "
     "cache (Age/X-Cache/CF-Cache-Status) before reporting; a cache purge can hide it."),
    (r"^cache-unkeyed-reflection$",
     "The header is reflected in the direct response but did not persist into the follow-up "
     "request. Treat as low/info unless you can show the response is cached for other users."),
    (r"^cache-deception$",
     "A path-confusion URL (.css/;.js suffix) served the same sensitive body as the original path. "
     "Confirm with a fresh session that the decoy URL is cacheable and returns your private "
     "content, then check whether a CDN would serve it to other users."),
    (r"^authz-bola-candidate$",
     "Two different sessions both read the object-ID URL. Verify with two test accounts you own "
     "that session B is not the owner of the object; capture both status codes and a short "
     "body snippet as evidence."),
    (r"^authz-session-differential$",
     "Different responses per session on a non-object-ID URL are usually expected (/me-style). "
     "Only report if the endpoint exposes another user's data or role-gated content."),
    (r"^authz-access-asymmetry$",
     "Session A was denied while session B succeeded. Check whether the role difference is "
     "intended; report only if the lower-privileged session should not have access."),
    (r"^authz-",
     "Re-run the two-session comparison manually and confirm the authorization expectation "
     "before reporting."),
    (r"^origin-direct-access$",
     "A candidate IP answered with the target's content when sent Host: <domain>, bypassing the "
     "CDN. Confirm the IP belongs to the target (certificate, cloud console, WHOIS), note "
     "whether the CDN/WAF is bypassed, and do not use it to evade protections without approval."),
    (r"^backup-file$",
     "A mutated backup/source path returned validated content (code, env, SQL dump, zip, config). "
     "Re-download it without credentials, confirm it is production data, redact secrets in the "
     "report, and recommend deleting the file plus rotating any exposed credentials."),
    (r"^secret$",
     "Verify whether the key/token is live (read-only call within scope), do not abuse it, and "
     "recommend rotation; redact the value in reports."),
    (r"^live-host$",
     "Recon context only; map interesting services/versions to known CVEs before reporting."),
    (r"^path$",
     "Confirm the exposed path is intentional and check for sensitive content or source "
     "disclosure; exclude soft-404 noise."),
    (r"^cache-auth-shared$",
     "A personalized response was served from a shared cache. Reproduce with two accounts "
     "(or cache-busting off/on), confirm the cached copy exposes another user's content, "
     "and recommend Cache-Control: private/no-store plus Vary on the session cookie."),
    (r"^cache-hit-sensitive$",
     "A sensitive path came back from a shared cache. Check whose content the cached copy "
     "contains (your own vs another session), whether cookies influence the key, and "
     "recommend Cache-Control: private/no-store for that path."),
    (r"^cache-no-store-missing$",
     "Set-Cookie on a sensitive path without no-store/private can be stored by shared "
     "caches. Confirm with a second request that the cookie-bearing response is actually "
     "cacheable (Age/X-Cache) before reporting; recommend Cache-Control: private, no-store."),
    (r"^cache-shared-private$",
     "cache-control: public with Set-Cookie risks caching a session-bearing response. "
     "Confirm the response is personalized (diff two sessions) and recommend private/no-store."),
    (r"^crlf-injection$",
     "A reflected %0d%0a produced an attacker-controlled response header. Capture the raw "
     "request/response (curl --path-as-is), check whether the split reaches Location/"
     "Set-Cookie for session fixation or response splitting, and test a browser-visible "
     "payload before reporting."),
    (r"^idor-suspect$",
     "Mutating the ID-like param changed a 200 response body. Prove cross-object access "
     "with a second authorized account (read-only), document both object IDs and the "
     "response diff; if access is enforced, this is a false positive."),
    (r"^trace-xst$",
     "TRACE echoes request headers (cross-site tracing). Confirm with curl -X TRACE and "
     "check proxy/cookie handling; modern browsers block TRACE, so severity usually stays "
     "medium unless a cookie can be stolen via an old client or an in-scope proxy."),
    (r"^method-unsafe-allowed$",
     "OPTIONS advertises state-changing methods. Verify whether they actually work "
     "unauthenticated with a harmless read-only test (e.g. PUT that changes nothing "
     "destructive) before raising severity; advertised-only is low."),
    (r"^nuclei-.*$",
     "Imported from nuclei output. Reproduce the hit with the original template "
     "(nuclei -t <template> -u <url>) against the in-scope target, confirm the matcher "
     "is a true positive (not a generic banner/false positive), then triage severity "
     "with the rest of the run before reporting."),
    (r"^httpx-legacy-tech$",
     "httpx fingerprinted a legacy/EOL technology version (e.g. PHP 5, Apache 2.2, "
     "IIS 6/7, Tomcat 6/7). Confirm the banner is accurate (not a default/misleading "
     "Server header), check the vendor's support status for that exact version, and "
     "recommend an upgrade; severity stays low until a known exploitable CVE applies."),
)

EXPORT_FALLBACK_HINT = ("Reproduce manually (Burp Repeater/curl), capture request + response, "
                        "confirm real impact and that the asset is in scope before reporting.")

EXPORT_CSS = """
:root{--bg:#f4f6fb;--card:#ffffff;--ink:#151a24;--muted:#5d6678;--line:#dfe4ee;
--crit:#8b0d0d;--high:#b42318;--med:#b54708;--low:#175cd3;--info:#475467;--accent:#1f3a8a;}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.45}
.wrap{max-width:1040px;margin:0 auto;padding:0 22px}
.hero{background:linear-gradient(135deg,#0f172a,#1e3a8a);color:#fff;padding:30px 0 26px;margin-bottom:22px}
.brand{font-size:12px;letter-spacing:.12em;text-transform:uppercase;opacity:.75;margin-bottom:6px}
.hero h1{margin:0 0 8px;font-size:26px;line-height:1.2}
.hero .sub{margin:0;font-size:13px;opacity:.85;word-break:break-word}
.hero code{background:rgba(255,255,255,.14);padding:1px 5px;border-radius:4px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:16px}
.card{appearance:none;border:1px solid var(--line);background:var(--card);border-radius:10px;padding:12px 10px;cursor:pointer;text-align:left;display:flex;flex-direction:column;gap:2px}
.card .num{font-size:22px;font-weight:700}
.card .lbl{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
.card.active{outline:2px solid var(--accent);outline-offset:1px}
.card[data-filter="critical"] .num{color:var(--crit)}
.card[data-filter="high"] .num{color:var(--high)}
.card[data-filter="medium"] .num{color:var(--med)}
.card[data-filter="low"] .num{color:var(--low)}
.card[data-filter="info"] .num{color:var(--info)}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:16px}
.toolbar input[type=search]{flex:1 1 260px;padding:9px 12px;border:1px solid var(--line);border-radius:8px;font-size:14px;background:var(--card)}
.toolbar button{padding:8px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);cursor:pointer;font-size:13px}
#shown,.chk{font-size:12px;color:var(--muted)}
.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--info);border-radius:10px;padding:14px 16px;margin-bottom:12px}
.finding.sev-critical{border-left-color:var(--crit)}
.finding.sev-high{border-left-color:var(--high)}
.finding.sev-medium{border-left-color:var(--med)}
.finding.sev-low{border-left-color:var(--low)}
.fhead{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}
.badge{font-size:11px;font-weight:700;letter-spacing:.06em;padding:2px 8px;border-radius:999px;color:#fff;background:var(--info)}
.b-critical{background:var(--crit)}
.b-high{background:var(--high)}
.b-medium{background:var(--med)}
.b-low{background:var(--low)}
.fid{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;color:var(--muted)}
.ftype{font-weight:600;font-size:14px;word-break:break-word}
.meta{margin:0 0 8px;display:grid;gap:4px}
.meta div{display:flex;gap:8px;flex-wrap:wrap}
.meta dt{font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);min-width:64px;padding-top:2px}
.meta dd{margin:0;flex:1 1 300px;word-break:break-word}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;background:#f1f3f9;border-radius:4px;padding:1px 5px;word-break:break-word}
.hint{font-size:13px;color:#3b4354;margin:6px 0 8px}
.checklist{list-style:none;padding:0;margin:8px 0 0;display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:6px 14px}
.checklist label{font-size:13px;display:flex;gap:7px;align-items:flex-start;cursor:pointer}
.checklist input{margin-top:3px}
.empty{background:var(--card);border:1px dashed var(--line);border-radius:10px;padding:28px;text-align:center;color:var(--muted)}
footer{font-size:12px;color:var(--muted);padding:18px 0 34px;text-align:center}
@media print{
  body{background:#fff;color:#111}
  .wrap{max-width:none;padding:0}
  .no-print,.toolbar{display:none!important}
  .hero{background:#fff;color:#111;border-bottom:2px solid #111;padding:0 0 10px}
  .hero .brand{color:#333}
  .hero code{background:#eee}
  .cards{grid-template-columns:repeat(6,1fr)}
  .card{cursor:default}
  .finding{break-inside:avoid;page-break-inside:avoid;box-shadow:none;background:#fff}
  footer{display:none}
}
@page{margin:13mm}
"""

EXPORT_JS = """
(function(){
  var cards=[].slice.call(document.querySelectorAll('.finding'));
  var buttons=[].slice.call(document.querySelectorAll('[data-filter]'));
  var q=document.getElementById('q');
  var sev='all';
  function apply(){
    var term=(q&&q.value?q.value:'').trim().toLowerCase();
    var shown=0;
    cards.forEach(function(c){
      var okSev=(sev==='all'||c.getAttribute('data-severity')===sev);
      var okQ=(!term||c.textContent.toLowerCase().indexOf(term)!==-1);
      var vis=okSev&&okQ;
      c.style.display=vis?'':'none';
      if(vis){shown++;}
    });
    var sn=document.getElementById('shown');
    if(sn){sn.textContent=shown+' / '+cards.length+' shown';}
    buttons.forEach(function(b){b.classList.toggle('active',b.getAttribute('data-filter')===sev);});
    var st=document.getElementById('fnd');
    if(st){st.style.display=(cards.length&&!shown)?'':'none';}
  }
  buttons.forEach(function(b){b.addEventListener('click',function(){sev=b.getAttribute('data-filter');apply();});});
  if(q){q.addEventListener('input',apply);}
  var chk=[].slice.call(document.querySelectorAll('input[data-chk]'));
  var out=document.getElementById('chk');
  function upd(){var d=0;chk.forEach(function(x){if(x.checked){d++;}});if(out){out.textContent='Checklist: '+d+' / '+chk.length+' done';}}
  chk.forEach(function(x){x.addEventListener('change',upd);});
  var pr=document.getElementById('print');
  if(pr){pr.addEventListener('click',function(){window.print();});}
  apply();upd();
})();
"""


def finding_hint(ftype):
    """Return a short verification hint for a finding type."""
    t = str(ftype or "").strip().lower()
    for pat, hint in FINDING_HINTS:
        if re.search(pat, t):
            return hint
    return EXPORT_FALLBACK_HINT


def _csv_safe(value):
    """Neutralize spreadsheet formula injection on CSV export."""
    s = str(value if value is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _md_code(value):
    """Inline code span safe for Markdown (newlines collapsed, backticks neutralized)."""
    s = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    if "`" in s:
        s = s.replace("`", "'")
    return "`" + s + "`"


def build_export_items(source_dir, only=None, min_severity="info"):
    """Collect normalized findings for export, filter/sort, assign IDs + hints + checklist."""
    wanted = None
    if only:
        wanted = {m.strip() for m in str(only).split(",") if m.strip()}
    ms = str(min_severity or "info").lower()
    min_rank = SEV_ORDER[ms] if ms in SEV_ORDER else SEV_ORDER["info"]
    recs, present = collect_outdir_findings(source_dir)
    seen, kept = set(), []
    for r in recs:
        if wanted is not None and r["module"] not in wanted:
            continue
        sev = r["severity"] if r["severity"] in SEV_ORDER else "info"
        if _sev_rank(sev) > min_rank:
            continue
        if r["key"] in seen:
            continue
        seen.add(r["key"])
        item = dict(r)
        item["severity"] = sev
        item["hint"] = finding_hint(r["type"])
        item["checklist"] = list(EXPORT_CHECKLIST)
        kept.append(item)
    kept.sort(key=lambda r: (_sev_rank(r["severity"]), r["module"], r["type"], r["url"],
                             str(r.get("param") or ""), r["key"]))
    for i, item in enumerate(kept, 1):
        item["id"] = "F-%03d" % i
    by_sev = {s: 0 for s in EXPORT_SEVERITIES}
    by_mod = {}
    for it in kept:
        by_sev[it["severity"]] += 1
        by_mod[it["module"]] = by_mod.get(it["module"], 0) + 1
    present_out = sorted((present & wanted) if wanted is not None else present)
    summary = {
        "total": len(kept), "by_severity": by_sev,
        "by_module": dict(sorted(by_mod.items())),
        "modules_present": present_out,
        "filtered": {"only": sorted(wanted) if wanted is not None else None,
                     "min_severity": ms if ms in SEV_ORDER else "info"},
        "checklist_items": len(kept) * len(EXPORT_CHECKLIST),
    }
    return {"items": kept, "summary": summary}


def write_export_html(outdir, target, items, summary, generated, title=None, source_dir=""):
    title = title or ("Bug Hunter Report — %s" % target)
    esc = lambda s: html.escape(str(s if s is not None else ""), quote=True)
    bs = summary["by_severity"]
    L = []
    a = L.append
    a("<!doctype html>")
    a('<html lang="en"><head><meta charset="utf-8">')
    a('<meta name="viewport" content="width=device-width, initial-scale=1">')
    a("<title>%s</title>" % esc(title))
    a("<style>%s</style></head><body>" % EXPORT_CSS)
    a('<header class="hero"><div class="wrap">')
    a('<div class="brand">bh.py v%s · Bug Hunter Lite</div>' % esc(VERSION))
    a("<h1>%s</h1>" % esc(title))
    a('<p class="sub">Generated %s · Source <code>%s</code> · %d finding(s)</p>' % (
        esc(generated), esc(source_dir or "-"), summary["total"]))
    a('</div></header><main class="wrap">')
    a('<section class="cards" aria-label="Severity summary">')
    a('<button type="button" class="card active" data-filter="all"><span class="num">%d</span>'
      '<span class="lbl">Total</span></button>' % summary["total"])
    for sev in EXPORT_SEVERITIES:
        a('<button type="button" class="card" data-filter="%s"><span class="num">%d</span>'
          '<span class="lbl">%s</span></button>' % (sev, bs.get(sev, 0), sev))
    a("</section>")
    a('<section class="toolbar no-print">')
    a('<input id="q" type="search" placeholder="Search findings (type, URL, param, evidence...)" '
      'aria-label="Search findings">')
    a('<button type="button" id="print">Print / Save as PDF</button>')
    a('<span id="shown"></span><span id="chk" class="chk"></span>')
    a("</section>")
    a('<div id="fnd" class="empty no-print" style="display:none">No findings match the current filter.</div>')
    a('<section id="findings">')
    if not items:
        a('<div class="empty">No findings to export for this filter/source.</div>')
    for it in items:
        sev = it["severity"]
        a('<article class="finding sev-%s" data-severity="%s" data-module="%s" data-id="%s">' % (
            esc(sev), esc(sev), esc(it["module"]), esc(it["id"])))
        a('<div class="fhead"><span class="badge b-%s">%s</span><span class="fid">%s</span>'
          '<span class="ftype">%s / %s</span></div>' % (
              esc(sev), esc(sev.upper()), esc(it["id"]), esc(it["module"]), esc(it["type"])))
        a('<dl class="meta">')
        a("<div><dt>URL</dt><dd><code>%s</code></dd></div>" % esc(it.get("url") or "-"))
        if it.get("param"):
            loc = (" (%s)" % esc(it["location"])) if it.get("location") else ""
            a("<div><dt>Param</dt><dd><code>%s</code>%s</dd></div>" % (esc(it["param"]), loc))
        if it.get("evidence"):
            a("<div><dt>Evidence</dt><dd><code>%s</code></dd></div>" % esc(it["evidence"]))
        a("</dl>")
        a('<p class="hint"><strong>Verify:</strong> %s</p>' % esc(it["hint"]))
        a('<ul class="checklist">')
        for c in it["checklist"]:
            a('<li><label><input type="checkbox" data-chk="1"> %s</label></li>' % esc(c))
        a("</ul></article>")
    a("</section></main>")
    a("<footer>Generated by bh.py v%s · %s · self-contained report (inline CSS/JS, no external requests)</footer>"
      % (esc(VERSION), esc(generated)))
    a("<script>%s</script>" % EXPORT_JS)
    a("</body></html>")
    path = os.path.join(outdir, "report.html")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L))
    return path


def write_export_checklist(outdir, target, source_dir, items, summary, generated, title=None):
    title = title or ("Finding Checklist — %s" % target)
    bs = summary["by_severity"]
    L = []
    a = L.append
    a("# %s" % title)
    a("")
    a("- Generated: %s" % generated)
    a("- Tool: bh.py v%s" % VERSION)
    a("- Source: %s" % _md_code(source_dir or "-"))
    a("- Findings: %d (critical %d · high %d · medium %d · low %d · info %d)" % (
        summary["total"], bs["critical"], bs["high"], bs["medium"], bs["low"], bs["info"]))
    a("- Checklist progress: 0 / %d items" % summary["checklist_items"])
    if summary["filtered"].get("only") or summary["filtered"].get("min_severity") != "info":
        a("- Filters: min-severity=%s, only=%s" % (
            summary["filtered"].get("min_severity"),
            ",".join(summary["filtered"].get("only") or []) or "-"))
    a("")
    a("## By module")
    a("")
    if summary["by_module"]:
        a("| Module | Findings |")
        a("|---|---|")
        for mod, n in summary["by_module"].items():
            a("| %s | %d |" % (mod, n))
    else:
        a("_none_")
    a("")
    a("## Findings")
    a("")
    if not items:
        a("_No findings to export for this filter/source._")
        a("")
    for it in items:
        a("### %s · %s · %s / %s" % (it["id"], it["severity"].upper(), it["module"], it["type"]))
        a("")
        a("- **URL:** %s" % _md_code(it.get("url") or "-"))
        if it.get("param"):
            loc = (" (%s)" % it["location"]) if it.get("location") else ""
            a("- **Param:** %s%s" % (_md_code(it["param"]), loc))
        if it.get("evidence"):
            a("- **Evidence:** %s" % _md_code(it["evidence"]))
        a("- **How to verify:** %s" % it["hint"])
        a("")
        for c in it["checklist"]:
            a("- [ ] %s" % c)
        a("")
    path = os.path.join(outdir, "checklist.md")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L))
    return path


def write_export_csv(outdir, items):
    path = os.path.join(outdir, "findings.csv")
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "severity", "module", "type", "url", "param", "location",
                    "evidence", "verify_hint", "checklist_done", "checklist_total"])
        for it in items:
            w.writerow([_csv_safe(it["id"]), _csv_safe(it["severity"]), _csv_safe(it["module"]),
                        _csv_safe(it["type"]), _csv_safe(it.get("url")),
                        _csv_safe(it.get("param")), _csv_safe(it.get("location")),
                        _csv_safe(it.get("evidence")), _csv_safe(it.get("hint")),
                        0, len(it["checklist"])])
    return path


def write_export_json(outdir, target, source_dir, items, summary, generated, title=None):
    return save_json(outdir, "export.json", {
        "generated": generated, "tool_version": VERSION, "target": target,
        "title": title or ("Bug Hunter Report — %s" % target),
        "source_dir": source_dir, "summary": summary,
        "checklist_items": list(EXPORT_CHECKLIST), "findings": items,
    })


# ---- SARIF 2.1.0 export (GitHub code scanning / SARIF viewers)

# SARIF result levels: critical/high break the build, medium/low warn, info notes.
SARIF_LEVEL = {"critical": "error", "high": "error",
               "medium": "warning", "low": "warning", "info": "note"}


def write_export_sarif(outdir, target, items, summary, generated, title=None):
    """Write report.sarif (SARIF 2.1.0) for the filtered export items."""
    rules, rule_list = {}, []
    results = []
    for it in items:
        ftype = str(it.get("type") or "unknown")
        sev = str(it.get("severity") or "info")
        level = SARIF_LEVEL.get(sev, "note")
        if ftype not in rules:
            rules[ftype] = len(rule_list)
            rule_list.append({
                "id": ftype,
                "name": ftype,
                "shortDescription": {"text": "%s (%s/%s)" % (
                    ftype, it.get("module") or "-", sev)},
                "fullDescription": {"text": str(
                    it.get("hint") or EXPORT_FALLBACK_HINT)},
                "defaultConfiguration": {"level": level},
                "properties": {"severity": sev, "module": str(it.get("module") or "")},
            })
        url = str(it.get("url") or "").strip()
        message = str(it.get("evidence") or ftype)
        if it.get("param"):
            message = "param %s: %s" % (it.get("param"), message)
        result = {
            "ruleId": ftype,
            "ruleIndex": rules[ftype],
            "level": level,
            "message": {"text": message[:1500]},
            "partialFingerprints": {"bhFindingId": str(it.get("id") or "")},
            "properties": {
                "id": str(it.get("id") or ""),
                "severity": sev,
                "module": str(it.get("module") or ""),
                "type": ftype,
                "param": it.get("param"),
                "location": it.get("location"),
            },
        }
        if url:
            result["locations"] = [{
                "physicalLocation": {"artifact": {"uri": url[:2048]}},
            }]
        results.append(result)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "bh.py",
                "version": VERSION,
                "informationUri": "https://github.com/kit-cat404/bughunt",
                "rules": rule_list,
            }},
            "automationDetails": {"id": "bh.py/%s" % target},
            "results": results,
            "properties": {
                "target": target,
                "title": title or ("Bug Hunter Report — %s" % target),
                "generated": generated,
                "source": "bh.py export --format sarif",
                "summary": {"total": summary.get("total", len(results)),
                            "by_severity": summary.get("by_severity", {})},
            },
        }],
    }
    path = os.path.join(outdir, "report.sarif")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    return path


# ---- minimal dependency-free PDF writer (PDF 1.4, base-14 fonts, wrapped text)

PDF_PAGE_W = 595.0
PDF_PAGE_H = 842.0
PDF_MARGIN = 42.0

# Helvetica / Helvetica-Bold widths per 1000 units for ASCII 32..126
PDF_HELV = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    278, 278, 584, 584, 584, 556, 1015,
    667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
    278, 278, 278, 469, 556, 333,
    556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556,
    556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
    334, 260, 334, 584,
)
PDF_BOLD = (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    333, 333, 584, 584, 584, 611, 975,
    722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
    333, 278, 333, 584, 556, 333,
    556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611,
    611, 389, 556, 333, 611, 556, 778, 556, 556, 500,
    389, 280, 389, 584,
)


def _pdf_clean(text):
    s = str(text if text is not None else "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return "".join(ch if (32 <= ord(ch) <= 126 or 160 <= ord(ch) <= 255) else "?" for ch in s)


def _pdf_width(text, size, font="F1"):
    if font == "F3":
        return len(text) * size * 0.6
    table = PDF_BOLD if font == "F2" else PDF_HELV
    total = 0
    for ch in text:
        o = ord(ch)
        total += table[o - 32] if 32 <= o <= 126 else 556
    return total * size / 1000.0


def _pdf_escape(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_wrap(text, size, font, max_w):
    text = _pdf_clean(text).strip()
    if not text:
        return [""]
    lines, cur = [], ""
    for word in text.split(" "):
        if word == "":
            continue
        while _pdf_width(word, size, font) > max_w:
            if cur:
                lines.append(cur)
                cur = ""
            n = max(1, int(max_w / (size * (0.6 if font == "F3" else 0.62))))
            while n > 1 and _pdf_width(word[:n], size, font) > max_w:
                n -= 1
            lines.append(word[:n])
            word = word[n:]
        if not word:
            continue
        cand = word if not cur else cur + " " + word
        if _pdf_width(cand, size, font) <= max_w:
            cur = cand
        else:
            if cur:
                lines.append(cur)
            cur = word
    if cur or not lines:
        lines.append(cur)
    return lines


class _PdfWriter:
    def __init__(self):
        self.pages = []
        self.cur = None
        self.y = 0.0
        self.new_page()

    def new_page(self):
        self.cur = []
        self.pages.append(self.cur)
        self.y = PDF_PAGE_H - PDF_MARGIN

    def ensure(self, h):
        if self.y - h < PDF_MARGIN + 22:
            self.new_page()

    def draw(self, x, text, font="F1", size=10, color=None):
        t = _pdf_escape(_pdf_clean(text))
        op = "BT /%s %.2f Tf 1 0 0 1 %.2f %.2f Tm (%s) Tj ET" % (font, size, x, self.y, t)
        if color:
            op = "%.2f %.2f %.2f rg " % color + op + " 0 g"
        self.cur.append(op)

    def block(self, text, font="F1", size=10, leading=None, x=PDF_MARGIN, color=None,
              indent=0.0, before=0.0, after=0.0, max_w=None):
        leading = leading or (size * 1.38)
        if before:
            self.y -= before
        max_w = max_w or (PDF_PAGE_W - PDF_MARGIN - x - indent)
        lines = []
        for ln in _pdf_clean(text).split("\n"):
            lines.extend(_pdf_wrap(ln, size, font, max_w))
        for ln in lines:
            self.ensure(leading)
            self.draw(x + indent, ln, font, size, color)
            self.y -= leading
        if after:
            self.y -= after

    def rule(self, gray=0.82, width=0.6, before=2.0, after=4.0):
        if before:
            self.y -= before
        self.ensure(4)
        self.cur.append("%.2f G %.2f w %.2f %.2f m %.2f %.2f l S 0 G" % (
            gray, width, PDF_MARGIN, self.y, PDF_PAGE_W - PDF_MARGIN, self.y))
        if after:
            self.y -= after


def _build_pdf_bytes(writer, title, target, generated):
    total = len(writer.pages)
    for i, ops in enumerate(writer.pages, 1):
        ops.append("0.55 G 0.5 w %.2f 30.00 m %.2f 30.00 l S 0 G" % (
            PDF_MARGIN, PDF_PAGE_W - PDF_MARGIN))
        left = "%s · bh.py v%s · %s" % (target, VERSION, generated)
        ops.append("BT /F1 8.00 Tf 0.45 0.45 0.45 rg 1 0 0 1 %.2f 20.00 Tm (%s) Tj ET 0 g" % (
            PDF_MARGIN, _pdf_escape(_pdf_clean(left))))
        pgtxt = "Page %d of %d" % (i, total)
        pw = _pdf_width(pgtxt, 8, "F1")
        ops.append("BT /F1 8.00 Tf 0.45 0.45 0.45 rg 1 0 0 1 %.2f 20.00 Tm (%s) Tj ET 0 g" % (
            PDF_PAGE_W - PDF_MARGIN - pw, _pdf_escape(pgtxt)))

    first_page = 6
    objs = [None]
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join("%d 0 R" % (first_page + 2 * i) for i in range(total))
    objs.append(("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, total)).encode("ascii"))
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
    for i, ops in enumerate(writer.pages):
        page_num = first_page + 2 * i
        content_num = page_num + 1
        page = ("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] "
                "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>"
                % (PDF_PAGE_W, PDF_PAGE_H, content_num))
        objs.append(page.encode("ascii"))
        stream = ("q\n" + "\n".join(ops) + "\nQ\n").encode("latin-1", "replace")
        objs.append(("<< /Length %d >>\nstream\n" % len(stream)).encode("ascii") + stream + b"endstream")
    info_num = len(objs)
    info = ("<< /Title (%s) /Producer (bh.py v%s) /Creator (bh.py Bug Hunter Lite) "
            "/CreationDate (D:%s) >>" % (_pdf_escape(_pdf_clean(title)), VERSION,
                                         datetime.now().strftime("%Y%m%d%H%M%S")))
    objs.append(info.encode("latin-1", "replace"))

    out = bytearray()
    out += b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = [0]
    for i in range(1, len(objs)):
        offsets.append(len(out))
        out += ("%d 0 obj\n" % i).encode("ascii")
        out += objs[i] if isinstance(objs[i], bytes) else objs[i].encode("latin-1", "replace")
        out += b"\nendobj\n"
    xref_pos = len(out)
    out += ("xref\n0 %d\n" % len(objs)).encode("ascii")
    out += b"0000000000 65535 f \n"
    for i in range(1, len(objs)):
        out += ("%010d 00000 n \n" % offsets[i]).encode("ascii")
    out += ("trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objs), info_num, xref_pos)).encode("ascii")
    return bytes(out)


def write_export_pdf(outdir, target, items, summary, generated, title=None):
    title = title or ("Bug Hunter Report — %s" % target)
    w = _PdfWriter()
    w.block(title, "F2", 18, leading=22)
    w.block("Generated %s  |  bh.py v%s  |  %d finding(s)  |  source: %s" % (
        generated, VERSION, summary["total"], target),
        "F1", 8.5, leading=11.5, color=(0.35, 0.35, 0.35), after=4)
    w.rule(after=8)
    w.block("Summary", "F2", 12.5, leading=16, after=3)
    bs = summary["by_severity"]
    w.block("Total %d     Critical %d   High %d   Medium %d   Low %d   Info %d" % (
        summary["total"], bs["critical"], bs["high"], bs["medium"], bs["low"], bs["info"]),
        "F1", 9.5, leading=13, after=3)
    if summary["by_module"]:
        w.block("By module: " + ", ".join("%s=%d" % (k, v) for k, v in summary["by_module"].items()),
                "F1", 9, leading=12.5, color=(0.2, 0.2, 0.2), after=4)
    w.block("Checklist: 0 / %d items done. Tick boxes in report.html / checklist.md or print this report."
            % summary["checklist_items"],
            "F1", 8.5, leading=11.5, color=(0.35, 0.35, 0.35), after=8)
    w.rule(after=8)
    w.block("Findings", "F2", 13, leading=17, after=6)
    if not items:
        w.block("No findings to export.", "F1", 10, leading=14)
    sev_colors = {"critical": (0.55, 0.05, 0.05), "high": (0.72, 0.12, 0.1),
                  "medium": (0.62, 0.36, 0.02), "low": (0.15, 0.32, 0.55),
                  "info": (0.3, 0.3, 0.3)}
    for idx, it in enumerate(items):
        w.ensure(70)
        w.block("%s  %s  %s / %s" % (it["id"], it["severity"].upper(), it["module"], it["type"]),
                "F2", 10.5, leading=14, color=sev_colors.get(it["severity"], (0, 0, 0)))
        w.block("URL: " + (it.get("url") or "-"), "F1", 9, leading=12, color=(0.12, 0.12, 0.12))
        if it.get("param"):
            loc = it.get("location")
            w.block("Param: %s%s" % (it.get("param"), (" (%s)" % loc) if loc else ""),
                    "F1", 9, leading=12, color=(0.12, 0.12, 0.12))
        if it.get("evidence"):
            w.block("Evidence: " + it["evidence"], "F3", 8, leading=10.5, indent=8)
        w.block("Verify: " + it["hint"], "F1", 8.5, leading=11.5, color=(0.3, 0.3, 0.3), after=2)
        w.block("  ".join("[ ] " + c for c in it["checklist"]), "F1", 8.5, leading=11.5, after=4)
        if idx < len(items) - 1:
            w.rule(gray=0.88, before=1, after=7)
    data = _build_pdf_bytes(w, title, target, generated)
    path = os.path.join(outdir, "report.pdf")
    with open(path, "wb") as f:
        f.write(data)
    return path


EXPORT_FORMATS = ("html", "pdf", "md", "csv", "sarif")
EXPORT_FORMAT_ALIASES = {"checklist": "md"}


def parse_export_formats(raw):
    """Parse an export --format list -> (ordered known formats, unknown names).

    'checklist' is accepted as an alias for 'md' (checklist.md). Unknown names
    are returned separately so callers can warn; an empty result falls back to html.
    """
    req = [EXPORT_FORMAT_ALIASES.get(f.strip().lower(), f.strip().lower())
           for f in str(raw or "").split(",") if f.strip()]
    bad = [f for f in req if f not in EXPORT_FORMATS]
    formats = [f for f in EXPORT_FORMATS if f in req] or ["html"]
    return formats, bad


def cmd_export(args):
    url = getattr(args, "url", None)
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    source = getattr(args, "dir", None)
    target = None
    if not source:
        if url:
            target = urllib.parse.urlparse(url).hostname or "target"
            source = os.path.join("bh_out", target)
        elif domain:
            target = domain
            source = os.path.join("bh_out", domain)
    if not source:
        log("  [!] export requires --dir DIR (or -d/-u to resolve bh_out/<host>)")
        return {"items": [], "summary": {"total": 0, "new_high_medium": 0}, "files": {}}
    if not target:
        target = domain or os.path.basename(os.path.normpath(source)) or "target"
    outdir = args.out or os.path.join(source, "export")
    title = getattr(args, "title", None)
    banner("EXPORT: %s" % source)
    if not os.path.isdir(source):
        log("  [!] source dir not found: %s" % source)
    data = build_export_items(source, only=getattr(args, "only", None),
                              min_severity=getattr(args, "min_severity", "info") or "info")
    items, summary = data["items"], data["summary"]
    raw_formats = str(getattr(args, "format", None) or "html,pdf,md,csv")
    formats, bad = parse_export_formats(raw_formats)
    if bad:
        log("  [!] unknown format(s) ignored: %s "
            "(allowed: html,pdf,md,csv,sarif; alias: checklist=md)" % ", ".join(bad))
    os.makedirs(outdir, exist_ok=True)
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    files = {}
    if "html" in formats:
        files["html"] = write_export_html(outdir, target, items, summary, generated,
                                          title=title, source_dir=source)
    if "pdf" in formats:
        files["pdf"] = write_export_pdf(outdir, target, items, summary, generated, title=title)
    if "md" in formats:
        files["md"] = write_export_checklist(outdir, target, source, items, summary,
                                             generated, title=title)
    if "csv" in formats:
        files["csv"] = write_export_csv(outdir, items)
    if "sarif" in formats:
        files["sarif"] = write_export_sarif(outdir, target, items, summary,
                                            generated, title=title)
    files["json"] = write_export_json(outdir, target, source, items, summary,
                                      generated, title=title)

    for it in items:
        emit({"event": "export_finding", "id": it["id"], "severity": it["severity"],
              "module": it["module"], "type": it["type"], "url": it["url"],
              "param": it.get("param"), "location": it.get("location"),
              "evidence": it["evidence"], "hint": it["hint"]})
    emit({"event": "export_summary", "module": "export", "target": target,
          "total": summary["total"], "by_severity": summary["by_severity"],
          "by_module": summary["by_module"], "formats": formats, "outdir": outdir})
    bs = summary["by_severity"]
    sev_hi = bs["critical"] + bs["high"]
    sev_mid = bs["medium"] + bs["low"]
    log("  [*] exported %d finding(s) to %s" % (summary["total"], outdir))
    summary_box("EXPORT COMPLETE", [
        ("findings", summary["total"],
         BRED if sev_hi else (YELLOW if sev_mid else GREEN)),
        ("severity", "crit %d | high %d | med %d | low %d | info %d" % (
            bs["critical"], bs["high"], bs["medium"], bs["low"], bs["info"])),
        ("checklist", "%d item(s)" % summary["checklist_items"]),
        ("html", files.get("html", "-")),
        ("pdf", files.get("pdf", "-")),
        ("checklist.md", files.get("md", "-")),
        ("csv", files.get("csv", "-")),
        ("json", files.get("json", "-")),
    ])
    return {"items": items, "summary": summary, "files": files, "outdir": outdir,
            "target": target, "formats": formats}


# -------------------------------------------------------------------- ingest

def _read_jsonl_or_json(path):
    """Read a file holding a JSON array, a single JSON object, or JSONL."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read().strip()
    if not text:
        return []
    if text[0] in "[{":
        try:
            obj = json.loads(text)
            if isinstance(obj, list):
                return [r for r in obj if isinstance(r, dict)]
            if isinstance(obj, dict):
                return [obj]
        except Exception:
            pass  # pretty-printed/fragmented: fall through to line parsing
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] not in "{[":
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _clamp_sev(value):
    """Normalize a severity string into the known set (unknown -> info)."""
    sev = str(value or "info").lower().strip()
    return sev if sev in SEV_ORDER else "info"


def _nuclei_slug(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-") or "hit"


# Conservative EOL/legacy version fingerprints in httpx tech/server strings.
HTTPX_LEGACY_TECH_RE = re.compile(
    r"PHP[ /]?5(?:\.[0-9]+)+|"
    r"Apache[ /]2\.2(?:\.[0-9]+)*|"
    r"(?:Microsoft-)?IIS[ /](?:6|7)(?:\.[0-9]+)*|"
    r"Tomcat[ /](?:6|7)(?:\.[0-9]+)*|"
    r"OpenSSL[ /]1\.0\.2[a-z]?|"
    r"(?:WordPress|WP)[ /]4(?:\.[0-9]+)*|"
    r"Drupal[ /]7(?:\.[0-9]+)*",
    re.I)


def parse_nuclei_file(path):
    """Parse nuclei -json/-jsonl output -> normalized run rows.

    Each row: template_id, name, severity, url, host, matcher, curl, timestamp,
    findings[] (type nuclei-<slug>, evidence-gated, dedupe on template+url+matcher).
    """
    rows, seen = [], set()
    for hit in _read_jsonl_or_json(path):
        info = hit.get("info") if isinstance(hit.get("info"), dict) else {}
        tid = str(hit.get("template-id") or hit.get("template_id") or "").strip()
        name = str(info.get("name") or hit.get("template_name") or tid or "nuclei hit")
        url = str(hit.get("matched-at") or hit.get("matched_at") or hit.get("url")
                  or hit.get("host") or "").strip()
        matcher = str(hit.get("matcher-name") or hit.get("matcher_name")
                      or hit.get("matcher") or "").strip()
        severity = _clamp_sev(info.get("severity") or hit.get("severity"))
        curl = str(hit.get("curl-command") or hit.get("curl") or "")
        ts = str(hit.get("timestamp") or "")
        try:
            host = urllib.parse.urlparse(url).hostname or ""
        except Exception:
            host = ""
        key = "|".join([tid, url, matcher])
        if key in seen:
            continue
        seen.add(key)
        extracted = hit.get("extracted-results") or hit.get("extracted_results") or []
        if isinstance(extracted, str):
            extracted = [extracted]
        ev_bits = []
        if matcher:
            ev_bits.append("matcher: %s" % matcher)
        if extracted:
            ev_bits.append("extracted: %s" % "; ".join(
                str(x)[:120] for x in extracted[:3]))
        if not ev_bits:
            ev_bits.append("matched: %s" % (url or "unknown"))
        ftype = "nuclei-%s" % _nuclei_slug(tid or name)
        rows.append({
            "template_id": tid or "-",
            "name": name,
            "severity": severity,
            "url": url,
            "host": host,
            "matcher": matcher,
            "curl": curl[:500],
            "timestamp": ts,
            "findings": [{
                "type": ftype,
                "severity": severity,
                "url": url,
                "evidence": (name + " | " + " | ".join(ev_bits))[:300],
                "location": "response",
                "ref": matcher or tid,
            }],
        })
    return rows


def parse_httpx_file(path):
    """Parse httpx -json output -> normalized probe rows.

    Flags only conservative legacy/EOL tech versions (httpx-legacy-tech, low).
    """
    rows, seen = [], set()
    for hit in _read_jsonl_or_json(path):
        if not isinstance(hit, dict):
            continue
        url = str(hit.get("url") or "").strip()
        if not url:
            h = str(hit.get("host") or "").strip()
            if h:
                scheme = str(hit.get("scheme") or "https").strip() or "https"
                port = hit.get("port")
                port_s = str(port) if port else ""
                if port_s and not ((scheme == "https" and port_s == "443")
                                   or (scheme == "http" and port_s == "80")):
                    url = "%s://%s:%s/" % (scheme, h, port_s)
                else:
                    url = "%s://%s/" % (scheme, h)
        if not url or url in seen:
            continue
        seen.add(url)
        status = hit.get("status_code", hit.get("status", hit.get("http_code")))
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = None
        tech = hit.get("tech") or hit.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        tech = [str(t) for t in tech][:20]
        server = str(hit.get("server") or hit.get("webserver") or "")
        title = str(hit.get("title") or "")
        m = HTTPX_LEGACY_TECH_RE.search(" ".join(tech) + " " + server)
        findings = []
        if m:
            findings.append({
                "type": "httpx-legacy-tech",
                "severity": "low",
                "url": url,
                "evidence": "legacy/EOL technology: %s" % m.group(0),
                "location": "response",
                "ref": m.group(0),
            })
        rows.append({
            "url": url,
            "status": status,
            "title": title[:200],
            "tech": tech,
            "server": server[:200],
            "host": str(hit.get("host") or ""),
            "port": hit.get("port"),
            "scheme": str(hit.get("scheme") or ""),
            "content_length": hit.get("content_length"),
            "findings": findings,
        })
    return rows


def _ingest_row_key(mod, row):
    """Stable merge key so re-ingesting the same hit updates instead of duplicating."""
    if mod == "nuclei":
        return "|".join([str(row.get("template_id") or ""), str(row.get("url") or ""),
                         str(row.get("matcher") or "")])
    return str(row.get("url") or "")


def cmd_ingest(args):
    """Import nuclei/httpx JSON(ND) output into a run dir (fully offline)."""
    url = getattr(args, "url", None)
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    source = getattr(args, "dir", None)
    target = None
    if not source:
        if url:
            target = urllib.parse.urlparse(url).hostname or "target"
            source = os.path.join("bh_out", target)
        elif domain:
            target = domain
            source = os.path.join("bh_out", domain)
    if not source:
        log("  [!] ingest requires --dir DIR (or -d/-u to resolve bh_out/<host>)")
        return {}
    if not target:
        target = domain or os.path.basename(os.path.normpath(source)) or "target"
    nuclei_path = getattr(args, "nuclei", None)
    httpx_path = getattr(args, "httpx", None)
    banner("INGEST: %s" % source)

    parsed_nuclei, parsed_httpx = [], []
    if nuclei_path:
        if not os.path.isfile(nuclei_path):
            log("  [!] nuclei file not found: %s" % nuclei_path)
        else:
            parsed_nuclei = parse_nuclei_file(nuclei_path)
            log("  [*] nuclei: %d hit(s) parsed from %s" % (len(parsed_nuclei),
                                                            nuclei_path))
    if httpx_path:
        if not os.path.isfile(httpx_path):
            log("  [!] httpx file not found: %s" % httpx_path)
        else:
            parsed_httpx = parse_httpx_file(httpx_path)
            log("  [*] httpx: %d row(s) parsed from %s" % (len(parsed_httpx),
                                                           httpx_path))
    if not parsed_nuclei and not parsed_httpx:
        log("  [!] nothing imported (pass --nuclei FILE and/or --httpx FILE)")
        return {}

    outdir = getattr(args, "out", None) or source
    os.makedirs(outdir, exist_ok=True)
    data = load_previous(outdir)
    data.setdefault("domain", target)

    if parsed_nuclei:
        merged = {}
        for row in (data.get("nuclei") or []):
            if isinstance(row, dict):
                merged[_ingest_row_key("nuclei", row)] = row
        for row in parsed_nuclei:
            merged[_ingest_row_key("nuclei", row)] = row
        data["nuclei"] = sorted(merged.values(), key=lambda r: str(r.get("url") or ""))
        save_json(outdir, "nuclei.json", data["nuclei"])
    if parsed_httpx:
        merged = {}
        for row in (data.get("httpx") or []):
            if isinstance(row, dict):
                merged[_ingest_row_key("httpx", row)] = row
        for row in parsed_httpx:
            merged[_ingest_row_key("httpx", row)] = row
        data["httpx"] = sorted(merged.values(), key=lambda r: str(r.get("url") or ""))
        save_json(outdir, "httpx.json", data["httpx"])
    rp = write_report(outdir, target, data)

    fresh = [("nuclei", r) for r in parsed_nuclei] + [("httpx", r) for r in parsed_httpx]
    for mod, row in fresh:
        for f in (row.get("findings") or []):
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "info")
            log("  [%s] %-8s %-28s %s | %s" % (
                "!" if sev in ("critical", "high", "medium", "low") else "+",
                sev.upper(), str(f.get("type") or "-"),
                str(f.get("url") or row.get("url") or "-"),
                str(f.get("evidence") or "")[:120]))
            emit({"event": "finding", "module": mod,
                  "url": f.get("url") or row.get("url"),
                  "type": f.get("type"), "severity": sev,
                  "ref": f.get("ref"), "evidence": f.get("evidence")})

    total_f = medhigh = 0
    for mod in ("nuclei", "httpx"):
        for row in (data.get(mod) or []):
            if not isinstance(row, dict):
                continue
            for f in (row.get("findings") or []):
                if isinstance(f, dict):
                    total_f += 1
                    if str(f.get("severity") or "") in ("critical", "high", "medium"):
                        medhigh += 1
    emit({"event": "ingest_summary", "module": "ingest", "target": target,
          "nuclei_rows": len(data.get("nuclei") or []),
          "httpx_rows": len(data.get("httpx") or []),
          "findings": total_f, "outdir": outdir})
    summary_box("INGEST COMPLETE", [
        ("nuclei rows", len(data.get("nuclei") or [])),
        ("httpx rows", len(data.get("httpx") or [])),
        ("findings", "%d (%d med/high)" % (total_f, medhigh),
         BRED if medhigh else (YELLOW if total_f else GREEN)),
        ("report", rp),
    ])
    return data


# ------------------------------------------------------------------- triage

TRIAGE_SEV_WEIGHT = {"critical": 100, "high": 80, "medium": 50, "low": 20, "info": 5}

# Exploitability boosts matched as substrings of the finding type (best match wins).
TRIAGE_BONUS_RULES = [
    (("exposure-env", "exposure-git", "takeover-confirmed"), 20),
    (("secret", "jwt-weak", "jwt-alg-none"), 15),
    (("sql", "rce", "ssti", "traversal", "idor", "auth-bypass"), 12),
    (("xss", "redirect-open", "host-header", "cors-"), 8),
]


def triage_bonus(ftype):
    """Exploitability boost (0-20) for a finding type, from the substring rule table."""
    t = (ftype or "").lower()
    best = 0
    for keys, bonus in TRIAGE_BONUS_RULES:
        if any(k in t for k in keys):
            best = max(best, bonus)
    return best


def triage_score(severity, ftype):
    """Deterministic 0-100 priority score = severity weight + exploitability boost."""
    base = TRIAGE_SEV_WEIGHT.get((severity or "info").lower(), 5)
    return max(0, min(100, base + triage_bonus(ftype)))


def triage_priority(score):
    """P1 (>=75) fix now, P2 (>=45) schedule, P3 (<45) backlog."""
    if score >= 75:
        return "P1"
    if score >= 45:
        return "P2"
    return "P3"


def _triage_md_text(value, width=300):
    """Collapse whitespace so evidence never breaks the markdown line layout."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return text[:width] + ("..." if len(text) > width else "")


def write_triage_md(outdir, target, source, items, summary, generated):
    bp = summary["by_priority"]
    bs = summary["by_severity"]
    L = []
    a = L.append
    a("# Triage Queue — %s" % _triage_md_text(target, 120))
    a("")
    a("- Generated: %s" % generated)
    a("- Tool: bh.py v%s" % VERSION)
    a("- Source: `%s`" % _triage_md_text(source, 300))
    a("- Queue: %d item(s) — P1 %d · P2 %d · P3 %d" % (
        summary["total"], bp["P1"], bp["P2"], bp["P3"]))
    a("- Severity: critical %d · high %d · medium %d · low %d · info %d" % (
        bs["critical"], bs["high"], bs["medium"], bs["low"], bs["info"]))
    if summary.get("filtered", {}).get("only") or \
            summary.get("filtered", {}).get("min_severity") != "info":
        a("- Filters: min-severity=%s, only=%s" % (
            summary.get("filtered", {}).get("min_severity"),
            ",".join(summary.get("filtered", {}).get("only") or []) or "-"))
    a("")
    sections = [
        ("P1", "Fix now", "Reproduce first — highest impact, easiest to demonstrate."),
        ("P2", "Schedule", "Valid findings worth reporting; verify, then batch them."),
        ("P3", "Backlog", "Low-signal items; triage when time allows."),
    ]
    for pri, title, blurb in sections:
        group = [i for i in items if i["priority"] == pri]
        a("## %s — %s (%d)" % (pri, title, len(group)))
        a("")
        a("%s" % blurb)
        a("")
        if not group:
            a("_Nothing in this bucket._")
            a("")
            continue
        for it in group:
            a("- [ ] `%s` **%s** · %s/%s · score %d — %s" % (
                it["id"], it["severity"], it["module"], it["type"], it["score"],
                _triage_md_text(it.get("url") or "-", 200)))
            if it.get("param"):
                a("  - param: `%s`" % _triage_md_text(it["param"], 120))
            if it.get("evidence"):
                a("  - evidence: %s" % _triage_md_text(it["evidence"], 300))
            a("  - verify: %s" % _triage_md_text(it.get("hint") or "-", 300))
        a("")
    path = os.path.join(outdir, "triage.md")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L) + "\n")
    return path


def cmd_triage(args):
    """Build a prioritized P1/P2/P3 work queue from a previous run's findings (offline)."""
    url = getattr(args, "url", None)
    domain = norm_host(args.domain) if getattr(args, "domain", None) else None
    source = getattr(args, "dir", None)
    target = None
    if not source:
        if url:
            target = urllib.parse.urlparse(url).hostname or "target"
            source = os.path.join("bh_out", target)
        elif domain:
            target = domain
            source = os.path.join("bh_out", domain)
    if not source:
        log("  [!] triage requires --dir DIR (or -d/-u to resolve bh_out/<host>)")
        return {"items": [], "summary": {"total": 0}, "files": {}}
    if not target:
        target = domain or os.path.basename(os.path.normpath(source)) or "target"
    outdir = getattr(args, "out", None) or source
    top = int(getattr(args, "top", 0) or 0)
    banner("TRIAGE: %s" % source)
    if not os.path.isdir(source):
        log("  [!] source dir not found: %s" % source)

    data = build_export_items(source, only=getattr(args, "only", None),
                              min_severity=getattr(args, "min_severity", "info") or "info")
    items, exsum = data["items"], data["summary"]

    for it in items:
        it["score"] = triage_score(it["severity"], it["type"])
        it["priority"] = triage_priority(it["score"])
    items.sort(key=lambda r: (-r["score"], r["module"], r["type"], r["url"],
                              str(r.get("param") or ""), r["key"]))
    if top > 0 and len(items) > top:
        log("  [*] capping queue at --top %d of %d item(s)" % (top, len(items)))
        items = items[:top]
    for i, it in enumerate(items, 1):
        it["id"] = "T-%03d" % i

    by_pri = {"P1": 0, "P2": 0, "P3": 0}
    by_sev = {s: 0 for s in EXPORT_SEVERITIES}
    by_mod = {}
    for it in items:
        by_pri[it["priority"]] += 1
        by_sev[it["severity"]] = by_sev.get(it["severity"], 0) + 1
        by_mod[it["module"]] = by_mod.get(it["module"], 0) + 1
    summary = {
        "total": len(items), "by_priority": by_pri, "by_severity": by_sev,
        "by_module": dict(sorted(by_mod.items())), "source": source, "top": top,
        "filtered": exsum.get("filtered") or {},
        "modules_present": exsum.get("modules_present") or [],
    }

    os.makedirs(outdir, exist_ok=True)
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    projected = []
    for it in items:
        projected.append({
            "id": it["id"], "priority": it["priority"], "score": it["score"],
            "module": it["module"], "type": it["type"], "severity": it["severity"],
            "url": it.get("url") or "", "param": it.get("param"),
            "location": it.get("location"), "evidence": it.get("evidence") or "",
            "hint": it.get("hint") or "",
        })
    triage_obj = {"tool": "bh.py", "version": VERSION, "generated": generated,
                  "target": target, "source": source, "summary": summary,
                  "items": projected}
    json_path = save_json(outdir, "triage.json", triage_obj)
    md_path = write_triage_md(outdir, target, source, items, summary, generated)

    for it in projected:
        emit({"event": "triage_item", "id": it["id"], "priority": it["priority"],
              "score": it["score"], "module": it["module"], "type": it["type"],
              "severity": it["severity"], "url": it["url"], "param": it.get("param"),
              "evidence": it["evidence"], "hint": it["hint"]})
    emit({"event": "triage_summary", "module": "triage", "target": target,
          "total": summary["total"], "by_priority": by_pri, "by_severity": by_sev,
          "by_module": summary["by_module"], "outdir": outdir})

    log("  [*] triage queue: %d item(s) -> %s" % (summary["total"], outdir))
    summary_box("TRIAGE QUEUE", [
        ("P1 fix now", by_pri["P1"], BRED if by_pri["P1"] else GREEN),
        ("P2 schedule", by_pri["P2"], YELLOW if by_pri["P2"] else GREEN),
        ("P3 backlog", by_pri["P3"]),
        ("severity", "crit %d | high %d | med %d | low %d | info %d" % (
            by_sev["critical"], by_sev["high"], by_sev["medium"], by_sev["low"],
            by_sev["info"])),
        ("triage.json", json_path),
        ("triage.md", md_path),
    ])
    return {"items": items, "summary": summary,
            "files": {"json": json_path, "md": md_path}, "outdir": outdir,
            "target": target}


# --------------------------------------------------------------------- cli

def build_parser():
    p = argparse.ArgumentParser(
        prog="bh.py",
        description="Bug Hunter Lite Toolkit — passive recon to report, stdlib only.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python bh.py recon    -d example.com
  python bh.py urls     -d example.com --limit 8000
  python bh.py secrets  -d example.com --max-js 200
  python bh.py secrets  -u https://example.com/app.js
  python bh.py dirs     -u https://example.com -w wordlist.txt --ext php,bak
  python bh.py fuzz     -d example.com --max-urls 20 --max-params 10
  python bh.py fuzz     -u "https://example.com/search?q=1&redirect=/home"
  python bh.py cors     -u https://example.com/api/profile
  python bh.py takeover -d example.com
  python bh.py graphql  -u https://example.com/graphql
  python bh.py graphql  -d example.com --max-urls 12
  python bh.py api      -u https://example.com/openapi.json
  python bh.py api      -d example.com --max-urls 16
  python bh.py sourcemaps -u https://example.com/app.js
  python bh.py sourcemaps -d example.com --max-files 25
  python bh.py headers  -u https://example.com
  python bh.py headers  -d example.com --max-urls 10
  python bh.py redirects -u https://example.com/login
  python bh.py redirects -d example.com --max-urls 10 --max-hops 10
  python bh.py params   -u https://example.com/search --probe
  python bh.py params   -d example.com --max-urls 3 -w params.txt
  python bh.py exposure -d example.com
  python bh.py exposure -u https://example.com --timeout 8
  python bh.py wellknown -d example.com
  python bh.py wellknown -u https://example.com
  python bh.py dns      -d example.com
  python bh.py dns      -u https://example.com --selectors default,google,selector1
  python bh.py oidc     -u https://example.com
  python bh.py oidc     -d example.com --max-candidates 6
  python bh.py api-probe -d example.com --max-endpoints 25 --all-endpoints
  python bh.py cache    -d example.com --max-urls 5 --no-deception
  python bh.py authz    -d example.com --urls-file urls.txt --auth-a "Cookie: sid=A" --auth-b "Cookie: sid=B"
  python bh.py origin   -d example.com --no-probe
  python bh.py backups  -d example.com --max-urls 20 --max-candidates 250
  python bh.py crawl    -u https://example.com --max-pages 30
  python bh.py dirs     -u https://example.com --preset backup --ext backup
  python bh.py diff     --old ./out_before --new ./out_after --fail-on-new
  python bh.py history  --root ./bh_runs
  python bh.py history  --runs ./run1 ./run2 ./run3 --json --quiet
  python bh.py watch    -d example.com --root ./bh_runs --fail-on-new
  python bh.py watch    -u https://example.com/api/me --root ./bh_runs --modules params,fuzz,cors,graphql
  python bh.py export   --dir ./bh_out/example.com
  python bh.py export   -d example.com --min-severity medium --format html,pdf,sarif
  python bh.py ingest   -d example.com --nuclei hits.jsonl --httpx hosts.json
  python bh.py triage   --dir ./bh_out/example.com --min-severity medium
  python bh.py triage   -d example.com --top 25 --json --quiet
  python bh.py watch    -d example.com --root ./bh_runs --webhook https://hooks.example/notify
  python bh.py headers  -d example.com --scope scope.txt --rps 5 --max-requests 200
  python bh.py all      -d example.com -o ./out_example
  python bh.py all      -d example.com --active
  python bh.py fuzz     -d example.com --json --quiet | jq -c .
  python bh.py fuzz     -d example.com --no-crlf --no-idor --no-methods
  python bh.py dirs     -u https://example.com -H "Authorization: Bearer TOKEN"
  python bh.py cors     -u https://example.com/api/me -b "session=abc"
  python bh.py fuzz     -u https://example.com/api/search --post-json '{"q":"test"}'
  python bh.py fuzz     -u https://example.com/login --post-form "user=a&pass=b"
  python bh.py config --init
  python bh.py config --profile bugcrowd
  python bh.py recon    -d example.com --profile bugcrowd
        """,
    )
    p.add_argument("-v", "--version", action="version", version="bh.py " + VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("-d", "--domain", help="target domain")
        sp.add_argument("-u", "--url", help="single target URL (dirs/secrets/sourcemaps/headers/redirects/fuzz/cors/takeover/graphql/api/api-probe/cache/authz/origin/backups/crawl/params/exposure/wellknown/dns/oidc)")
        sp.add_argument("-o", "--out", help="output directory")
        sp.add_argument("--proxy", help="http(s) proxy, e.g. http://127.0.0.1:8080")
        sp.add_argument("--timeout", type=int, default=None,
                        help="per-request timeout in seconds (default 12)")
        sp.add_argument("--threads", type=int, default=None,
                        help="concurrency (default 25)")
        sp.add_argument("--delay", type=float, default=None,
                        help="min seconds between requests for dirs/fuzz (default 0)")
        sp.add_argument("--color", choices=["auto", "always", "never"], default=None,
                        help="ANSI color mode (default: auto, off when piped)")
        sp.add_argument("--json", action="store_true", default=None,
                        help="emit NDJSON findings on stdout (logs go to stderr)")
        sp.add_argument("--quiet", action="store_true", default=None,
                        help="suppress banners/summary/info lines, keep findings")
        sp.add_argument("-H", "--header", action="append", default=None, metavar="'Name: value'",
                        help="extra request header, repeatable; sent ONLY to target host(s)")
        sp.add_argument("-b", "--cookie", help="Cookie value for authenticated testing (target host only)")
        sp.add_argument("--user-agent", help="override User-Agent for target host only")
        sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
        sp.add_argument("--profile", help="config profile name to apply")
        sp.add_argument("--scope", metavar="FILE",
                        help="only probe hosts/URL-prefixes listed in FILE (one per line, # comments); "
                             "OSINT/DoH requests are never gated")
        sp.add_argument("--exclude", metavar="REGEX",
                        help="skip target URLs matching this regex (matched against the full URL)")
        sp.add_argument("--rps", type=float, default=None,
                        help="max requests per second, global across threads (default 0 = unlimited)")
        sp.add_argument("--max-requests", type=int, default=None,
                        help="total request budget for the run; further requests are skipped "
                             "(default 0 = unlimited)")
        sp.add_argument("--retries", type=int, default=0,
                        help="extra attempts for transport failures (reset/timeout/DNS) per "
                             "request (default 0; HTTP responses are always final)")

    sp = sub.add_parser("recon", help="subdomain enum + live probe + tech")
    common(sp)

    sp = sub.add_parser("urls", help="wayback + commoncrawl harvest + triage")
    common(sp)
    sp.add_argument("--limit", type=int, default=5000)

    sp = sub.add_parser("secrets", help="scan JS bundles for secrets/endpoints")
    common(sp)
    sp.add_argument("--limit", type=int, default=5000)
    sp.add_argument("--max-js", type=int, default=150)

    sp = sub.add_parser("jwt", help="offline JWT audit: decode claims, alg=none, weak HMAC secret crack")
    sp.add_argument("-d", "--domain",
                    help="target domain (reads bh_out/<domain>/secrets.json; offline, no requests)")
    sp.add_argument("-u", "--url",
                    help="target URL (resolves bh_out/<host>/secrets.json; no network requests)")
    sp.add_argument("--dir", metavar="DIR",
                    help="read secrets.json from DIR (and default output dir)")
    sp.add_argument("--token", action="append", default=None, metavar="JWT",
                    help="JWT string to analyze (repeatable; raw token is never written to output)")
    sp.add_argument("--file", metavar="FILE",
                    help="extract JWT-looking tokens from a text file")
    sp.add_argument("-w", "--wordlist", help="custom candidate list for HMAC secret cracking")
    sp.add_argument("--no-crack", action="store_true",
                    help="skip offline HMAC weak-secret cracking")
    sp.add_argument("--max-tokens", type=int, default=None,
                    help="max tokens to analyze (default 100)")
    sp.add_argument("-o", "--out", help="output dir for jwt.json/report.md (default: source dir)")
    sp.add_argument("--color", choices=["auto", "always", "never"], default=None,
                    help="ANSI color mode (default: auto, off when piped)")
    sp.add_argument("--json", action="store_true", default=None,
                    help="emit NDJSON jwt_token/finding records on stdout (logs go to stderr)")
    sp.add_argument("--quiet", action="store_true", default=None,
                    help="suppress banners/summary/info lines, keep findings")
    sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
    sp.add_argument("--profile", help="config profile name to apply")

    sp = sub.add_parser("dirs", help="directory brute force")
    common(sp)
    sp.add_argument("-w", "--wordlist", help="wordlist path (default builtin)")
    sp.add_argument("--ext", help="comma ext list (php,bak,old) or ext preset (backup,web,src)")
    sp.add_argument("--preset", metavar="NAME",
                    choices=sorted(DIR_PRESETS),
                    help="append a preset wordlist: backup, config, cms, api, dev")

    sp = sub.add_parser("fuzz", help="parameter fuzzer + host-header/CRLF/IDOR/method probes")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max parameterized URLs to fuzz (default 10)")
    sp.add_argument("--max-params", type=int, default=None,
                    help="max params/fields per URL (default 8)")
    sp.add_argument("--no-host-header", action="store_true",
                    help="skip Host / X-Forwarded-Host probes")
    sp.add_argument("--no-crlf", action="store_true",
                    help="skip CRLF/header-injection param probes")
    sp.add_argument("--no-idor", action="store_true",
                    help="skip IDOR mutation probes on ID-like params")
    sp.add_argument("--no-methods", action="store_true",
                    help="skip OPTIONS Allow / TRACE echo method probes")
    sp.add_argument("--post-json", metavar="JSON_OR_@FILE",
                    help="opt-in: POST a JSON body template and fuzz its fields (requires -u)")
    sp.add_argument("--post-form", metavar="DATA",
                    help="opt-in: POST form-urlencoded data (a=1&b=2) and fuzz its fields (requires -u)")

    sp = sub.add_parser("cors", help="CORS misconfiguration check")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max URLs to check (default 10)")

    sp = sub.add_parser("takeover", help="subdomain takeover detector (CNAME + fingerprints)")
    common(sp)

    sp = sub.add_parser("graphql", help="GraphQL endpoint discovery + introspection + field probes")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max candidate endpoints to probe (default 10)")
    sp.add_argument("--max-probes", type=int, default=5,
                    help="max root query fields to probe without required args (default 5)")
    sp.add_argument("--no-query-probe", action="store_true",
                    help="skip root query field probes after introspection")

    sp = sub.add_parser("api", help="OpenAPI/Swagger spec discovery + sensitive endpoint extraction")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max candidate spec/UI URLs to probe (default 16)")

    sp = sub.add_parser("sourcemaps",
                        help="source map exposure audit (sourceMappingURL/SourceMap/.map) + embedded-source secret scan")
    common(sp)
    sp.add_argument("--max-files", type=int, default=None,
                    help="max JS/map candidate URLs to audit (default 25)")
    sp.add_argument("--no-guess", action="store_true",
                    help="skip guessing <js>.map when no sourceMappingURL is declared")

    sp = sub.add_parser("headers",
                        help="HTTP security header, CSP, HSTS and cookie-flag audit (read-only GET)")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max candidate homepage URLs to audit when using -d (default 10)")

    sp = sub.add_parser("redirects",
                        help="redirect chain audit (hop-by-hop, no auto-follow) + open-redirect param probes")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max candidate URLs to trace when using -d (default 10)")
    sp.add_argument("--max-hops", type=int, default=REDIRECTS_MAX_HOPS,
                    help="max redirect hops to follow per URL (default %d)" % REDIRECTS_MAX_HOPS)
    sp.add_argument("--no-probe", action="store_true",
                    help="skip open-redirect query-parameter probes (passive chain trace only)")

    sp = sub.add_parser("params", help="hidden query-parameter discovery (baseline vs random control)")
    common(sp)
    sp.add_argument("-w", "--wordlist", help="param-name wordlist (default builtin common names)")
    sp.add_argument("--max-words", type=int, default=0,
                    help="cap param names tried per URL (default 0 = all)")
    sp.add_argument("--max-urls", type=int, default=3,
                    help="max target URLs when using -d (default 3)")
    sp.add_argument("--probe", action="store_true",
                    help="run full reflection/SQL/redirect/traversal probes on accepted params")
    sp.add_argument("--max-fuzz", type=int, default=5,
                    help="max accepted params per URL to fully probe with --probe (default 5)")

    sp = sub.add_parser("exposure",
                        help="sensitive public file & surface audit (.env/.git/backups/actuator, content-validated)")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max base origins to probe when using -d (default 10)")

    sp = sub.add_parser("wellknown",
                        help="well-known & config file audit (robots/sitemap/security.txt/AASA/assetlinks/manifest)")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max base origins to probe when using -d (default 10)")

    sp = sub.add_parser("dns",
                        help="DNS record audit over DoH: SPF/DMARC/DKIM/CAA/MTA-STS, dangling NS/MX, wildcard")
    common(sp)
    sp.add_argument("--selectors", metavar="LIST",
                    help="comma list of DKIM selectors to probe (default: common set)")

    sp = sub.add_parser("oidc",
                        help="OIDC discovery audit: openid-configuration inventory, issuer match, JWKS hygiene")
    common(sp)
    sp.add_argument("--max-candidates", type=int, default=4,
                    help="max issuer candidates to probe (default 4)")

    sp = sub.add_parser("api-probe",
                        help="live read-only probe of sensitive OpenAPI endpoints (unauth GET vs auth GET)")
    common(sp)
    sp.add_argument("--max-endpoints", type=int, default=None,
                    help="max sensitive endpoints from api.json to probe (default 25)")
    sp.add_argument("--all-endpoints", action="store_true",
                    help="probe all documented endpoints, not only those flagged sensitive")

    sp = sub.add_parser("cache",
                        help="cache poisoning (unkeyed headers) + web cache deception probes")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max URLs to probe when using -d (default 5)")
    sp.add_argument("--no-deception", action="store_true",
                    help="skip web cache deception path-variant probes")

    sp = sub.add_parser("authz",
                        help="two-session authorization differential (BOLA/IDOR candidates)")
    common(sp)
    sp.add_argument("--auth-a", action="append", default=None, metavar="HEADER",
                    help="session A header 'Name: value' (repeatable; @FILE reads one per line)")
    sp.add_argument("--auth-b", action="append", default=None, metavar="HEADER",
                    help="session B header 'Name: value' (repeatable; @FILE reads one per line)")
    sp.add_argument("--urls-file", metavar="FILE",
                    help="file with candidate URLs (one per line, or a urls.json)")
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max candidate URLs to test (default 15)")

    sp = sub.add_parser("origin",
                        help="CDN/origin discovery: DoH DNS + Host-header probes, edge vs direct origin")
    common(sp)
    sp.add_argument("--max-ips", type=int, default=None,
                    help="max candidate IPs to probe (default 20)")
    sp.add_argument("--no-probe", action="store_true",
                    help="DNS/CDN detection only; skip Host-header HTTP probes")
    sp.add_argument("--probe-aux", action="store_true",
                    help="also probe SPF/MX-derived auxiliary IPs (default: primary only)")

    sp = sub.add_parser("backups",
                        help="backup/source mutation scan (.bak/.old/~/.swp/.zip) with content validation")
    common(sp)
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max source URLs to mutate (default 20)")
    sp.add_argument("--max-candidates", type=int, default=None,
                    help="max mutated candidate URLs to probe (default 250)")

    sp = sub.add_parser("crawl",
                        help="bounded same-origin crawl (robots/sitemap/links) -> merges URLs into urls.json")
    common(sp)
    sp.add_argument("--max-pages", type=int, default=None,
                    help="max HTML pages to fetch (default 30)")
    sp.add_argument("--max-depth", type=int, default=None,
                    help="max link depth from seed (default 2)")

    sp = sub.add_parser("diff", help="retest diff: compare two output dirs, highlight new/resolved findings")
    sp.add_argument("--old", required=True, help="baseline output directory (previous run)")
    sp.add_argument("--new", required=True, help="current output directory (new run)")
    sp.add_argument("-o", "--out", help="output dir for diff.md/diff.json (default: <new>/diff)")
    sp.add_argument("--only", help="comma list of modules to compare, e.g. fuzz,cors,graphql")
    sp.add_argument("--fail-on-new", action="store_true",
                    help="exit with code 2 if new medium/high/critical findings appear")
    sp.add_argument("--color", choices=["auto", "always", "never"], default=None,
                    help="ANSI color mode (default: auto, off when piped)")
    sp.add_argument("--json", action="store_true", default=None,
                    help="emit NDJSON diff records on stdout (logs go to stderr)")
    sp.add_argument("--quiet", action="store_true", default=None,
                    help="suppress banners/summary/info lines, keep diff lines")
    sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
    sp.add_argument("--profile", help="config profile name to apply")

    sp = sub.add_parser("history", help="multi-run trend: timeline of new/resolved findings + open first-seen")
    sp.add_argument("--runs", nargs="+", metavar="DIR",
                    help="run output directories in chronological order")
    sp.add_argument("--root", metavar="DIR",
                    help="parent dir whose immediate subdirs are run output dirs (natural-sorted)")
    sp.add_argument("-o", "--out", help="output dir for history.md/history.json (default: bh_out/history)")
    sp.add_argument("--only", help="comma list of modules to include, e.g. fuzz,cors,graphql,params")
    sp.add_argument("--color", choices=["auto", "always", "never"], default=None,
                    help="ANSI color mode (default: auto, off when piped)")
    sp.add_argument("--json", action="store_true", default=None,
                    help="emit NDJSON timeline/open/summary records on stdout (logs go to stderr)")
    sp.add_argument("--quiet", action="store_true", default=None,
                    help="suppress banners/summary/info lines, keep finding lines")
    sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
    sp.add_argument("--profile", help="config profile name to apply")

    sp = sub.add_parser("watch", help="monitor: run pipeline cycles into a run root, diff each cycle, auto history")
    common(sp)
    sp.add_argument("--root", required=True,
                    help="run root directory; each cycle writes ROOT/run-<timestamp>")
    sp.add_argument("--iterations", type=int, default=1,
                    help="number of cycles (0 = run until interrupted; default 1)")
    sp.add_argument("--interval", type=float, default=0.0,
                    help="seconds to wait between cycles (default 0)")
    sp.add_argument("--modules", metavar="LIST",
                    help="comma list: recon,urls,secrets,jwt,takeover,cors,fuzz,graphql,api,api-probe,cache,authz,origin,backups,crawl,sourcemaps,headers,redirects,params,exposure,wellknown,dns,oidc "
                         "(default domain: full pipeline; -u: cors,fuzz,graphql,params; v1.19 modules opt-in)")
    sp.add_argument("--params", action="store_true",
                    help="include hidden-param discovery in the default domain pipeline")
    sp.add_argument("--seed", metavar="DIR",
                    help="seed hosts.json/urls.json/secrets.json from DIR when a cycle skips "
                         "recon/urls/secrets")
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max URLs per module (default/config 10)")
    sp.add_argument("--max-params", type=int, default=None,
                    help="max params per URL for fuzz (default/config 8)")
    sp.add_argument("--max-files", type=int, default=None,
                    help="sourcemaps module: max JS/map candidates per cycle (default 25)")
    sp.add_argument("--no-guess", action="store_true",
                    help="sourcemaps module: skip guessing <js>.map when undeclared")
    sp.add_argument("--max-hops", type=int, default=None,
                    help="redirects module: max redirect hops per URL (default 10)")
    sp.add_argument("--no-probe", action="store_true",
                    help="redirects module: skip open-redirect query-parameter probes")
    sp.add_argument("--max-probes", type=int, default=5,
                    help="max GraphQL root query fields to probe (default 5)")
    sp.add_argument("--no-query-probe", action="store_true",
                    help="skip GraphQL root query field probes")
    sp.add_argument("--no-host-header", action="store_true",
                    help="skip Host / X-Forwarded-Host probes in fuzz")
    sp.add_argument("--no-crlf", action="store_true",
                    help="fuzz module: skip CRLF/header-injection param probes")
    sp.add_argument("--no-idor", action="store_true",
                    help="fuzz module: skip IDOR mutation probes on ID-like params")
    sp.add_argument("--no-methods", action="store_true",
                    help="fuzz module: skip OPTIONS/TRACE method probes")
    sp.add_argument("-w", "--wordlist",
                    help="candidate list for the params module (param names) and jwt module "
                         "(HMAC secrets)")
    sp.add_argument("--max-words", type=int, default=0,
                    help="params module: cap param names per URL (default 0 = all)")
    sp.add_argument("--probe", action="store_true",
                    help="params module: full probes on accepted params")
    sp.add_argument("--max-fuzz", type=int, default=5,
                    help="params module: max accepted params to fully probe (default 5)")
    sp.add_argument("--fail-on-new", action="store_true",
                    help="exit 2 if any cycle detects new medium/high/critical findings "
                         "(the baseline-seeding cycle is not counted)")
    sp.add_argument("--no-history", action="store_true",
                    help="skip writing ROOT/history/history.md + history.json at the end")
    sp.add_argument("--webhook", metavar="URL",
                    help="POST a JSON alert to this URL on cycles with new findings "
                         "(Discord webhook URLs get Discord's content format; "
                         "never gated by --scope/--budget)")

    sp = sub.add_parser("export",
                        help="export findings to self-contained HTML, native PDF, checklist.md, CSV and SARIF 2.1.0")
    sp.add_argument("--dir", metavar="SOURCE",
                    help="output dir from a previous run (or use -d/-u to resolve bh_out/<host>)")
    sp.add_argument("-d", "--domain", help="target domain (resolves source bh_out/<domain>)")
    sp.add_argument("-u", "--url", help="target URL (resolves source bh_out/<host>)")
    sp.add_argument("-o", "--out", help="export output dir (default: <source>/export)")
    sp.add_argument("--format", default="html,pdf,md,csv",
                    help="comma list of formats: html,pdf,md,csv,sarif "
                         "(default: html,pdf,md,csv; alias: checklist=md)")
    sp.add_argument("--title", help="custom report title")
    sp.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"],
                    default="info", help="minimum severity to include (default: info)")
    sp.add_argument("--only", help="comma list of modules to include, e.g. fuzz,cors,graphql,params")
    sp.add_argument("--color", choices=["auto", "always", "never"], default=None,
                    help="ANSI color mode (default: auto, off when piped)")
    sp.add_argument("--json", action="store_true", default=None,
                    help="emit NDJSON export_finding/export_summary records on stdout (logs to stderr)")
    sp.add_argument("--quiet", action="store_true", default=None,
                    help="suppress banners/summary/info lines, keep finding lines")
    sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
    sp.add_argument("--profile", help="config profile name to apply")

    sp = sub.add_parser("ingest",
                        help="import nuclei/httpx JSON(ND) output into a run dir (offline)")
    sp.add_argument("--dir", metavar="SOURCE",
                    help="run dir to merge into (or use -d/-u to resolve bh_out/<host>)")
    sp.add_argument("-d", "--domain", help="target domain (resolves run dir bh_out/<domain>)")
    sp.add_argument("-u", "--url", help="target URL (resolves run dir bh_out/<host>)")
    sp.add_argument("-o", "--out", help="output dir for nuclei.json/httpx.json (default: source dir)")
    sp.add_argument("--nuclei", metavar="FILE",
                    help="nuclei -json / -jsonl output to import")
    sp.add_argument("--httpx", metavar="FILE",
                    help="httpx -json output to import")
    sp.add_argument("--color", choices=["auto", "always", "never"], default=None,
                    help="ANSI color mode (default: auto, off when piped)")
    sp.add_argument("--json", action="store_true", default=None,
                    help="emit NDJSON finding/ingest_summary records on stdout (logs to stderr)")
    sp.add_argument("--quiet", action="store_true", default=None,
                    help="suppress banners/summary/info lines, keep finding lines")
    sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
    sp.add_argument("--profile", help="config profile name to apply")

    sp = sub.add_parser("triage",
                        help="prioritized P1/P2/P3 finding queue from a previous run (offline)")
    sp.add_argument("--dir", metavar="SOURCE",
                    help="output dir from a previous run (or use -d/-u to resolve bh_out/<host>)")
    sp.add_argument("-d", "--domain", help="target domain (resolves source bh_out/<domain>)")
    sp.add_argument("-u", "--url", help="target URL (resolves source bh_out/<host>)")
    sp.add_argument("-o", "--out", help="output dir for triage.json/triage.md (default: source dir)")
    sp.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"],
                    default="info", help="minimum severity to queue (default: info)")
    sp.add_argument("--only", help="comma list of modules to include, e.g. fuzz,cors,graphql")
    sp.add_argument("--top", type=int, default=0,
                    help="cap the queue at N items after scoring (default 0 = all)")
    sp.add_argument("--color", choices=["auto", "always", "never"], default=None,
                    help="ANSI color mode (default: auto, off when piped)")
    sp.add_argument("--json", action="store_true", default=None,
                    help="emit NDJSON triage_item/triage_summary records on stdout (logs to stderr)")
    sp.add_argument("--quiet", action="store_true", default=None,
                    help="suppress banners/summary/info lines, keep finding lines")
    sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
    sp.add_argument("--profile", help="config profile name to apply")

    sp = sub.add_parser("all", help="recon + urls + secrets (+ active checks with --active)")
    common(sp)
    sp.add_argument("--limit", type=int, default=5000)
    sp.add_argument("--max-js", type=int, default=150)
    sp.add_argument("--active", action="store_true",
                    help="also run takeover + cors + fuzz + graphql + api + sourcemaps + headers + redirects + exposure + wellknown after recon/urls/secrets")
    sp.add_argument("--max-urls", type=int, default=None,
                    help="max URLs for cors/fuzz when --active (default 10)")
    sp.add_argument("--max-params", type=int, default=None,
                    help="max params per URL for fuzz when --active (default 8)")
    sp.add_argument("--max-files", type=int, default=None,
                    help="max JS/map candidates for sourcemaps when --active (default 25)")
    sp.add_argument("--no-guess", action="store_true",
                    help="skip guessing <js>.map when undeclared (sourcemaps)")

    sp = sub.add_parser("config", help="show / init config file and profiles")
    sp.add_argument("--config", help="config JSON path (default ~/.bh/config.json or $BH_CONFIG)")
    sp.add_argument("--profile", help="profile name to preview")
    sp.add_argument("--init", action="store_true", help="write an example config file")
    sp.add_argument("--show", action="store_true",
                    help="show resolved settings with secrets redacted (default)")
    sp.add_argument("--path", dest="path_only", action="store_true",
                    help="print the config path only")
    sp.add_argument("--force", action="store_true",
                    help="overwrite an existing config on --init")

    return p


def main():
    global QUIET, JSON_MODE
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    p = build_parser()
    args = p.parse_args()

    if args.cmd == "config":
        init_ui("auto")
        print_header()
        t0 = time.time()
        try:
            cmd_config(args)
        except KeyboardInterrupt:
            log("\n[!] interrupted")
            sys.exit(130)
        log("\n[*] elapsed: %.1fs" % (time.time() - t0))
        return

    cfg_msgs = []
    cfg, cfg_path, cfg_err = load_config(getattr(args, "config", None))
    if cfg_err:
        cfg_msgs.append(("!", "%s (%s)" % (cfg_err, cfg_path)))
    merged, cfg_warns = apply_config_to_args(args, cfg, getattr(args, "profile", None))
    for w in cfg_warns:
        cfg_msgs.append(("!", "config: %s" % w))
    if merged:
        used = getattr(args, "profile", None)
        cfg_msgs.append(("*", "config: %s%s" % (cfg_path, (" profile=" + used) if used else "")))

    for key, val in (("threads", 25), ("timeout", 12), ("delay", 0.0),
                     ("color", "auto"), ("json", False), ("quiet", False),
                     ("max_urls", 10), ("max_params", 8),
                     ("rps", 0.0), ("max_requests", 0)):
        if hasattr(args, key) and getattr(args, key) is None:
            if key == "max_urls" and args.cmd == "api":
                setattr(args, key, 16)
            else:
                setattr(args, key, val)

    QUIET = bool(getattr(args, "quiet", False))
    JSON_MODE = bool(getattr(args, "json", False))
    init_ui("never" if (QUIET or JSON_MODE) else getattr(args, "color", "auto"))
    set_scope(getattr(args, "domain", None), getattr(args, "url", None))
    try:
        set_url_filter(getattr(args, "scope", None), getattr(args, "exclude", None))
    except FileNotFoundError:
        p.error("--scope file not found: %s" % getattr(args, "scope", None))
    except re.error as e:
        p.error("--exclude invalid regex: %s" % e)
    _rate.configure(getattr(args, "rps", 0.0), getattr(args, "max_requests", 0))
    RETRY_CFG["retries"] = max(0, int(getattr(args, "retries", 0) or 0))
    invalid_headers = set_custom_headers(getattr(args, "header", None),
                                         getattr(args, "cookie", None),
                                         getattr(args, "user_agent", None))

    if args.cmd in ("recon", "urls", "secrets", "all", "fuzz", "cors", "takeover",
                    "graphql", "api", "api-probe", "cache", "origin", "backups",
                    "crawl", "sourcemaps", "headers", "redirects", "params",
                    "exposure", "wellknown", "dns", "oidc", "watch") \
            and not args.domain and not args.url:
        p.error("--domain or --url required")
    if args.cmd == "authz":
        if not (args.domain or args.url or getattr(args, "urls_file", None)):
            p.error("authz requires --urls-file FILE, -u URL, or -d DOMAIN")
        if bool(getattr(args, "auth_a", None)) != bool(getattr(args, "auth_b", None)):
            p.error("authz requires both --auth-a and --auth-b")
    if args.cmd == "history" and not (getattr(args, "runs", None) or getattr(args, "root", None)):
        p.error("history requires --runs DIR [DIR...] or --root DIR")
    if args.cmd == "export" and not (getattr(args, "dir", None) or args.domain or args.url):
        p.error("export requires --dir DIR (or -d/-u to resolve bh_out/<host>)")
    if args.cmd == "triage" and not (getattr(args, "dir", None) or args.domain or args.url):
        p.error("triage requires --dir DIR (or -d/-u to resolve bh_out/<host>)")
    if args.cmd == "ingest":
        if not (getattr(args, "dir", None) or args.domain or args.url):
            p.error("ingest requires --dir DIR (or -d/-u to resolve bh_out/<host>)")
        if not (getattr(args, "nuclei", None) or getattr(args, "httpx", None)):
            p.error("ingest requires --nuclei FILE and/or --httpx FILE")
    if args.cmd == "jwt" and not (getattr(args, "dir", None) or getattr(args, "token", None)
                                  or getattr(args, "file", None)
                                  or getattr(args, "domain", None) or getattr(args, "url", None)):
        p.error("jwt requires --token, --file, --dir, or -d/-u to read bh_out/<host>/secrets.json")
    if args.cmd == "watch":
        _wm, _werr = normalize_watch_modules(getattr(args, "modules", None),
                                             bool(getattr(args, "url", None)),
                                             bool(getattr(args, "params", False)))
        if _werr:
            p.error(_werr)
    if args.cmd == "dirs" and not args.url:
        p.error("dirs requires --url")
    if args.cmd == "fuzz" and (getattr(args, "post_json", None) or getattr(args, "post_form", None)):
        if not args.url:
            p.error("--post-json / --post-form require -u URL")
        if getattr(args, "post_json", None) and getattr(args, "post_form", None):
            p.error("use either --post-json or --post-form, not both")

    print_header()
    for tag, msg in cfg_msgs:
        log("  [%s] %s" % (tag, msg))

    if getattr(args, "proxy", None):
        set_proxy(args.proxy)
        log("  [*] proxy: %s" % args.proxy)
    if URL_FILTER["enabled"]:
        log("  [*] URL gate: %s%s%s" % (
            ("%d host pattern(s), %d URL prefix(es) " % (
                len(URL_FILTER["hosts"]), len(URL_FILTER["prefixes"]))
             if (URL_FILTER["hosts"] or URL_FILTER["prefixes"]) else ""),
            ("exclude /%s/ " % args.exclude) if getattr(args, "exclude", None) else "",
            "(OSINT/DoH bypass)"))
    if getattr(args, "rps", 0):
        log("  [*] rate limit: %s req/s global" % args.rps)
    if getattr(args, "max_requests", 0):
        log("  [*] request budget: %d total" % args.max_requests)
    if retries_configured():
        log("  [*] transport retries: %d extra attempt(s) per request "
            "(backoff 0.5s..4s; HTTP responses are final)" % retries_configured())
    if invalid_headers:
        log("  [!] %d invalid -H argument(s) ignored (expected 'Name: value')" % invalid_headers)
    hdr_args = getattr(args, "header", None) or []
    cookie_arg = getattr(args, "cookie", None)
    ua_arg = getattr(args, "user_agent", None)
    if hdr_args or cookie_arg or ua_arg:
        log("  [*] custom request options: %d header(s), cookie=%s, user-agent=%s "
            "(target host only; values hidden)"
            % (len(hdr_args), "yes" if cookie_arg else "no",
               "custom" if ua_arg else "default"))

    t0 = time.time()
    try:
        result = {"recon": cmd_recon, "urls": cmd_urls, "secrets": cmd_secrets,
                  "jwt": cmd_jwt, "dirs": cmd_dirs, "fuzz": cmd_fuzz, "cors": cmd_cors,
                  "takeover": cmd_takeover, "graphql": cmd_graphql, "api": cmd_api,
                  "api-probe": cmd_api_probe, "cache": cmd_cache, "authz": cmd_authz,
                  "origin": cmd_origin, "backups": cmd_backups, "crawl": cmd_crawl,
                  "sourcemaps": cmd_sourcemaps, "headers": cmd_headers,
                  "redirects": cmd_redirects, "exposure": cmd_exposure,
                  "wellknown": cmd_wellknown, "dns": cmd_dns, "oidc": cmd_oidc,
                  "params": cmd_params, "diff": cmd_diff,
                  "history": cmd_history, "watch": cmd_watch, "export": cmd_export,
                  "ingest": cmd_ingest,
                  "triage": cmd_triage, "all": cmd_all}[args.cmd](args)
    except KeyboardInterrupt:
        log("\n[!] interrupted")
        sys.exit(130)
    log("\n[*] elapsed: %.1fs" % (time.time() - t0))
    if args.cmd in ("diff", "watch") and getattr(args, "fail_on_new", False) and result:
        nhm = (result.get("summary") or {}).get("new_high_medium", 0)
        if nhm > 0:
            if args.cmd == "diff":
                log("  [!] %d new medium/high finding(s) since baseline (--fail-on-new)" % nhm)
            else:
                log("  [!] %d new medium/high finding(s) during watch (--fail-on-new)" % nhm)
            sys.exit(2)


if __name__ == "__main__":
    main()
