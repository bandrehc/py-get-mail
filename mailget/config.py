from __future__ import annotations

from dataclasses import dataclass, field
from multiprocessing import cpu_count
from typing import Tuple


@dataclass
class AuditConfig:
    """Central configuration for the audit tool.

    Every tuneable constant lives here; CLI flags override at runtime.
    """

    # ── HTTP ──────────────────────────────────────────────────────────────────
    user_agent: str = (
        "EmailExposureAudit/1.0 (+security-research; contact=security@example.com)"
    )
    http_timeout: float = 8.0
    rate_limit_seconds: float = 0.5
    max_retries: int = 2
    retry_backoff: float = 1.0  # seconds; doubles on each retry
    verify_ssl: bool = True

    # ── Crawling ──────────────────────────────────────────────────────────────
    crawl_max_pages: int = 20
    crawl_max_depth: int = 2
    sitemap_limit: int = 30

    # ── DNS ───────────────────────────────────────────────────────────────────
    dns_timeout: float = 5.0
    dns_lifetime: float = 10.0

    # ── Workers ───────────────────────────────────────────────────────────────
    workers: int = field(default_factory=lambda: max(1, cpu_count() - 1))

    # ── URL keywords that indicate a high-value contact page ──────────────────
    priority_url_keywords: Tuple[str, ...] = (
        "/contact",
        "/about",
        "/team",
        "/staff",
        "/security",
        "/privacy",
        "/legal",
        "/support",
    )

    # ── Email addresses to suppress ───────────────────────────────────────────
    exclude_email_keywords: Tuple[str, ...] = (
        "abuse",
        "hosting",
        "hostmaster",
        "security@example",
        "noreply",
        "no-reply",
        "donotreply",
    )
