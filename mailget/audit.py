"""Domain audit orchestration.

Each call to ``audit_domain`` runs in its own asyncio event loop (safe from
any thread in a ThreadPoolExecutor).  DNS queries run concurrently; HTTP
requests use a per-domain ``requests.Session`` for connection reuse.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Dict, List, Optional
from urllib.parse import urlparse

from .config import AuditConfig
from .crawlers import (
    DomainRateLimiter,
    crawl_sitemap_for_emails,
    crawl_web_for_emails,
    fetch_robots,
    fetch_security_txt,
    make_session,
    try_base_url,
)
from .dns_utils import resolve_all
from .extractors import normalize_email, unique_emails
from .models import DomainResult

logger = logging.getLogger(__name__)


def _top_source(sources: Dict[str, List]) -> str:
    """Name of the source with the most emails; first alphabetically on tie."""
    max_count = max((len(v) for v in sources.values()), default=0)
    if max_count == 0:
        return "none"
    return sorted(k for k, v in sources.items() if len(v) == max_count)[0]


def _categorize(emails: List[str], domain: str) -> Dict[str, List[str]]:
    same: List[str] = []
    external: List[str] = []
    low = domain.lower()
    for e in emails:
        try:
            host = e.split("@", 1)[1].lower()
            (same if host.endswith(low) else external).append(e)
        except Exception:
            external.append(e)
    return {"same_domain": same, "external": external}


async def _audit_async(domain: str, config: AuditConfig) -> DomainResult:
    t0 = time.monotonic()
    sources: Dict[str, List[str]] = {
        "soa_rname": [],
        "dmarc": [],
        "spf": [],
        "security_txt": [],
        "web": [],
        "web_sitemap": [],
    }

    # ── DNS — all three queries in parallel ───────────────────────────────────
    try:
        soa, dmarc_list, spf_list = await resolve_all(domain, config)
        sources["soa_rname"] = [soa] if soa else []
        sources["dmarc"] = dmarc_list
        sources["spf"] = spf_list
        logger.debug(
            "%s DNS: soa=%s dmarc=%d spf=%d",
            domain, soa, len(dmarc_list), len(spf_list),
        )
    except Exception as exc:
        logger.warning("%s DNS error: %s", domain, exc)

    # ── HTTP — sequential but with a persistent session ───────────────────────
    session = make_session(config)
    rl = DomainRateLimiter(config.rate_limit_seconds)
    try:
        base_url = try_base_url(session, domain, rl, config)
        if base_url:
            root_netloc = urlparse(base_url).netloc
            logger.debug("%s base_url=%s", domain, base_url)

            rp = fetch_robots(session, base_url, rl, config)
            sources["security_txt"] = fetch_security_txt(session, base_url, rl, config)
            sources["web"] = crawl_web_for_emails(
                session, base_url, root_netloc, rp, rl, config
            )
            sources["web_sitemap"] = crawl_sitemap_for_emails(
                session, base_url, root_netloc, rl, config
            )
    finally:
        session.close()

    # ── Collate and categorise ────────────────────────────────────────────────
    all_emails: List[str] = []
    for lst in sources.values():
        all_emails.extend(lst)
    all_emails = unique_emails(
        [normalize_email(e) for e in all_emails],
        config.exclude_email_keywords,
    )

    categorized = _categorize(all_emails, domain)
    external = unique_emails(categorized["external"], config.exclude_email_keywords)
    top = _top_source(sources)
    elapsed = time.monotonic() - t0

    logger.info(
        "%s finished in %.1fs: %d emails, top_source=%s",
        domain, elapsed, len(external), top,
    )

    return DomainResult(
        domain=domain,
        emails=external,
        top_source=top,
        sources={k: list(v) for k, v in sources.items()},
        elapsed_seconds=elapsed,
    )


def audit_domain(domain: str, config: Optional[AuditConfig] = None) -> DomainResult:
    """Synchronous entry point.  Creates a fresh event loop — safe in threads."""
    if config is None:
        config = AuditConfig()
    try:
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_audit_async(domain, config))
        finally:
            loop.close()
    except Exception as exc:
        logger.error("%s unexpected error: %s", domain, exc)
        return DomainResult(domain=domain, error=str(exc))
