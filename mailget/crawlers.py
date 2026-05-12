"""HTTP session management, robots.txt, web crawling, and sitemap crawling.

Key design decisions
--------------------
* **Per-domain `requests.Session`** — reuses the underlying TCP connections
  across all requests to the same host.  On a typical 20-page crawl this
  eliminates ~19 handshakes, saving ~1 s at typical latencies.

* **`DomainRateLimiter`** — tracks wall-clock time since the last request and
  only sleeps the *remaining* fraction of the delay.  If a request itself took
  0.35 s the limiter sleeps 0.15 s instead of a fixed 0.5 s.

* **`collections.deque`** for the crawl queue — `popleft()` is O(1); the old
  `list.pop(0)` was O(n) (shifts every remaining element).

* **URL normalisation** (fragment removal) — prevents re-crawling the same
  page under two different URLs that differ only by fragment.

* **Content-type guard** — binary responses (images, PDFs, …) are skipped
  before any regex is run, avoiding garbage matches and wasted CPU.

* **`appendleft` for priority URLs** — contact / about / team pages are moved
  to the front of the queue so emails are found sooner (enabling early exit
  in future iterations).
"""
from __future__ import annotations

import logging
import re
import time
from collections import deque
from typing import Deque, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
import urllib.robotparser as robotparser

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .config import AuditConfig
from .extractors import extract_emails, extract_hrefs

logger = logging.getLogger(__name__)

# Compiled once at import; reused for every sitemap response.
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)

_PARSEABLE_CONTENT_TYPES = ("text/html", "text/plain", "application/xml", "text/xml")


# ── Rate limiting ─────────────────────────────────────────────────────────────

class DomainRateLimiter:
    """Sleeps only the *remaining* portion of the configured delay.

    If the previous request finished in 0.35 s and the delay is 0.5 s,
    ``wait()`` sleeps 0.15 s instead of a blanket 0.5 s.
    """

    def __init__(self, delay: float) -> None:
        self._delay = delay
        self._last: float = 0.0

    def wait(self) -> None:
        if self._delay <= 0:
            return
        now = time.monotonic()
        remaining = self._delay - (now - self._last)
        if remaining > 0:
            time.sleep(remaining)
        self._last = time.monotonic()


# ── Session factory ───────────────────────────────────────────────────────────

def make_session(config: AuditConfig) -> requests.Session:
    """Build a `requests.Session` with connection pooling and retry logic."""
    session = requests.Session()
    session.headers["User-Agent"] = config.user_agent
    session.verify = config.verify_ssl

    retry = Retry(
        total=config.max_retries,
        backoff_factor=config.retry_backoff,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
        raise_on_status=False,
    )
    # pool_connections=1 is correct: we use one session per domain.
    adapter = HTTPAdapter(max_retries=retry, pool_connections=1, pool_maxsize=4)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


# ── Low-level fetch ───────────────────────────────────────────────────────────

def _fetch(
    session: requests.Session,
    url: str,
    rl: DomainRateLimiter,
    config: AuditConfig,
    allow_redirects: bool = True,
) -> Optional[requests.Response]:
    rl.wait()
    try:
        return session.get(url, timeout=config.http_timeout, allow_redirects=allow_redirects)
    except requests.exceptions.SSLError as exc:
        logger.debug("SSL error %s: %s", url, exc)
    except requests.exceptions.ConnectionError as exc:
        logger.debug("Connection error %s: %s", url, exc)
    except requests.exceptions.Timeout:
        logger.debug("Timeout %s", url)
    except Exception as exc:
        logger.debug("Fetch error %s: %s", url, exc)
    return None


def _is_parseable(resp: requests.Response) -> bool:
    ct = resp.headers.get("Content-Type", "").lower()
    return any(t in ct for t in _PARSEABLE_CONTENT_TYPES)


# ── URL helpers ───────────────────────────────────────────────────────────────

def _normalize_url(url: str) -> str:
    """Strip fragment; prevents treating ``/page`` and ``/page#nav`` as distinct."""
    parsed = urlparse(url)
    return parsed._replace(fragment="").geturl()


def _same_site(url: str, root_netloc: str) -> bool:
    try:
        return urlparse(url).netloc.endswith(root_netloc)
    except Exception:
        return False


def _is_priority(url: str, keywords: Tuple[str, ...]) -> bool:
    low = url.lower()
    return any(kw in low for kw in keywords)


# ── High-level helpers ────────────────────────────────────────────────────────

def try_base_url(
    session: requests.Session,
    domain: str,
    rl: DomainRateLimiter,
    config: AuditConfig,
) -> Optional[str]:
    """Try https then http; return the final URL after redirects or *None*."""
    for scheme in ("https", "http"):
        resp = _fetch(session, f"{scheme}://{domain}/", rl, config)
        if resp is not None and resp.status_code < 400:
            return resp.url  # final URL after any redirects
    return None


def fetch_robots(
    session: requests.Session,
    base_url: str,
    rl: DomainRateLimiter,
    config: AuditConfig,
) -> Optional[robotparser.RobotFileParser]:
    resp = _fetch(session, urljoin(base_url, "/robots.txt"), rl, config)
    if resp is not None and resp.status_code == 200:
        rp = robotparser.RobotFileParser()
        rp.parse(resp.text.splitlines())
        return rp
    return None


def _allowed(
    rp: Optional[robotparser.RobotFileParser],
    user_agent: str,
    url: str,
) -> bool:
    if rp is None:
        return True
    try:
        return rp.can_fetch(user_agent, url)
    except Exception:
        return True


def fetch_security_txt(
    session: requests.Session,
    base_url: str,
    rl: DomainRateLimiter,
    config: AuditConfig,
) -> List[str]:
    """Fetch the first successful security.txt; stop after the first hit."""
    for path in ("/.well-known/security.txt", "/security.txt"):
        resp = _fetch(session, urljoin(base_url, path), rl, config)
        if resp is not None and resp.status_code == 200 and resp.text:
            return extract_emails(resp.text, config.exclude_email_keywords)
    return []


def fetch_sitemap_urls(
    session: requests.Session,
    base_url: str,
    root_netloc: str,
    rl: DomainRateLimiter,
    config: AuditConfig,
) -> List[str]:
    urls: List[str] = []
    seen: Set[str] = set()
    for path in ("/sitemap.xml", "/sitemap_index.xml"):
        resp = _fetch(session, urljoin(base_url, path), rl, config)
        if resp is None or resp.status_code != 200:
            continue
        text = resp.text
        if "<urlset" not in text and "<sitemapindex" not in text:
            continue
        for m in _LOC_RE.finditer(text):
            u = m.group(1).strip()
            if _same_site(u, root_netloc) and u not in seen:
                seen.add(u)
                urls.append(u)
        if len(urls) >= config.sitemap_limit:
            break
    return urls[: config.sitemap_limit]


def crawl_sitemap_for_emails(
    session: requests.Session,
    base_url: str,
    root_netloc: str,
    rl: DomainRateLimiter,
    config: AuditConfig,
) -> List[str]:
    emails: List[str] = []
    for url in fetch_sitemap_urls(session, base_url, root_netloc, rl, config):
        resp = _fetch(session, url, rl, config)
        if resp is not None and resp.status_code == 200 and _is_parseable(resp):
            emails.extend(extract_emails(resp.text, config.exclude_email_keywords))
    return emails


def crawl_web_for_emails(
    session: requests.Session,
    base_url: str,
    root_netloc: str,
    rp: Optional[robotparser.RobotFileParser],
    rl: DomainRateLimiter,
    config: AuditConfig,
) -> List[str]:
    """BFS crawler using a deque (O(1) popleft) with priority-URL promotion."""
    emails: List[str] = []
    visited: Set[str] = set()
    queue: Deque[Tuple[str, int]] = deque()
    queue.append((base_url, 0))

    while queue and len(visited) < config.crawl_max_pages:
        url, depth = queue.popleft()
        norm = _normalize_url(url)

        if norm in visited or depth > config.crawl_max_depth:
            continue
        if not _same_site(url, root_netloc):
            continue
        if not _allowed(rp, config.user_agent, url):
            continue

        visited.add(norm)

        resp = _fetch(session, url, rl, config)
        if resp is None or resp.status_code >= 400 or not _is_parseable(resp):
            continue

        text = resp.text
        emails.extend(extract_emails(text, config.exclude_email_keywords))

        if depth >= config.crawl_max_depth:
            continue

        for href in extract_hrefs(text):
            if href.startswith("mailto:"):
                emails.extend(extract_emails(href, config.exclude_email_keywords))
                continue
            next_url = urljoin(url, href)
            norm_next = _normalize_url(next_url)
            if _same_site(next_url, root_netloc) and norm_next not in visited:
                if _is_priority(next_url, config.priority_url_keywords):
                    queue.appendleft((next_url, depth + 1))  # front = found sooner
                else:
                    queue.append((next_url, depth + 1))

    return emails
