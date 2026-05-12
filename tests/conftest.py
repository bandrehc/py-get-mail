import pytest
from mailget.config import AuditConfig


@pytest.fixture
def config():
    """Minimal config for unit tests: no delays, small limits."""
    return AuditConfig(
        rate_limit_seconds=0,
        http_timeout=2.0,
        crawl_max_pages=5,
        crawl_max_depth=1,
        dns_timeout=2.0,
        dns_lifetime=4.0,
        workers=2,
    )
