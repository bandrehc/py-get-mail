"""Unit tests for HTTP helpers and the web crawler."""
import time
from unittest.mock import MagicMock, patch

import pytest
import requests

from mailget.crawlers import (
    DomainRateLimiter,
    _is_priority,
    _normalize_url,
    _same_site,
    crawl_web_for_emails,
    fetch_security_txt,
)
from mailget.config import AuditConfig


# ── DomainRateLimiter ─────────────────────────────────────────────────────────

class TestDomainRateLimiter:
    def test_first_call_no_wait(self):
        rl = DomainRateLimiter(0.5)
        t0 = time.monotonic()
        rl.wait()
        # First call: _last=0, elapsed since epoch >> 0.5s → no sleep
        assert time.monotonic() - t0 < 0.05

    def test_second_call_waits(self):
        rl = DomainRateLimiter(0.1)
        rl.wait()
        t0 = time.monotonic()
        rl.wait()
        assert time.monotonic() - t0 >= 0.08  # within 20ms tolerance

    def test_no_extra_wait_if_enough_time_passed(self):
        rl = DomainRateLimiter(0.05)
        rl.wait()
        time.sleep(0.1)
        t0 = time.monotonic()
        rl.wait()
        assert time.monotonic() - t0 < 0.02

    def test_zero_delay(self):
        rl = DomainRateLimiter(0)
        t0 = time.monotonic()
        rl.wait()
        rl.wait()
        assert time.monotonic() - t0 < 0.01


# ── URL helpers ───────────────────────────────────────────────────────────────

class TestNormalizeUrl:
    def test_removes_fragment(self):
        assert _normalize_url("https://x.com/page#nav") == "https://x.com/page"

    def test_no_fragment_unchanged(self):
        assert _normalize_url("https://x.com/page") == "https://x.com/page"

    def test_preserves_query(self):
        assert "?q=1" in _normalize_url("https://x.com/page?q=1#sec")


class TestSameSite:
    def test_exact_match(self):
        assert _same_site("https://example.com/page", "example.com")

    def test_subdomain(self):
        assert _same_site("https://sub.example.com/page", "example.com")

    def test_different_domain(self):
        assert not _same_site("https://other.com/page", "example.com")

    def test_bad_url(self):
        assert not _same_site("not-a-url", "example.com")


class TestIsPriority:
    def test_contact(self):
        config = AuditConfig()
        assert _is_priority("https://x.com/contact-us", config.priority_url_keywords)

    def test_about(self):
        config = AuditConfig()
        assert _is_priority("https://x.com/about", config.priority_url_keywords)

    def test_non_priority(self):
        config = AuditConfig()
        assert not _is_priority("https://x.com/products", config.priority_url_keywords)


# ── fetch_security_txt ────────────────────────────────────────────────────────

class TestFetchSecurityTxt:
    def test_returns_first_success(self, config):
        session = MagicMock()
        rl = DomainRateLimiter(0)

        good_resp = MagicMock()
        good_resp.status_code = 200
        good_resp.text = "Contact: admin@example.com"

        bad_resp = MagicMock()
        bad_resp.status_code = 404

        # First path succeeds → second should NOT be called
        session.get.return_value = good_resp

        emails = fetch_security_txt(session, "https://example.com", rl, config)
        assert "admin@example.com" in emails
        assert session.get.call_count == 1  # stopped after first success

    def test_falls_back_to_root_path(self, config):
        session = MagicMock()
        rl = DomainRateLimiter(0)

        not_found = MagicMock(status_code=404, text="")
        found = MagicMock(status_code=200, text="Contact: fallback@example.com")
        session.get.side_effect = [not_found, found]

        emails = fetch_security_txt(session, "https://example.com", rl, config)
        assert "fallback@example.com" in emails


# ── crawl_web_for_emails (integration-style with mocked HTTP) ─────────────────

class TestCrawlWeb:
    def _make_response(self, text: str, status: int = 200, ct: str = "text/html"):
        r = MagicMock(spec=requests.Response)
        r.status_code = status
        r.text = text
        r.headers = {"Content-Type": ct}
        return r

    def test_extracts_email_from_homepage(self, config):
        session = MagicMock()
        rl = DomainRateLimiter(0)
        session.get.return_value = self._make_response(
            "Reach us at info@example.com"
        )
        emails = crawl_web_for_emails(
            session, "https://example.com/", "example.com", None, rl, config
        )
        assert "info@example.com" in emails

    def test_follows_links_within_depth(self, config):
        session = MagicMock()
        rl = DomainRateLimiter(0)

        home_html = '<a href="/about">about</a>'
        about_html = "Email: contact@example.com"

        home_resp = self._make_response(home_html)
        about_resp = self._make_response(about_html)
        session.get.side_effect = [home_resp, about_resp]

        emails = crawl_web_for_emails(
            session, "https://example.com/", "example.com", None, rl, config
        )
        assert "contact@example.com" in emails

    def test_skips_external_links(self, config):
        session = MagicMock()
        rl = DomainRateLimiter(0)
        html = '<a href="https://other.com/page">ext</a> local@example.com'
        session.get.return_value = self._make_response(html)

        emails = crawl_web_for_emails(
            session, "https://example.com/", "example.com", None, rl, config
        )
        # Only 1 request: homepage; external link not followed
        assert session.get.call_count == 1

    def test_skips_binary_content_type(self, config):
        session = MagicMock()
        rl = DomainRateLimiter(0)
        session.get.return_value = self._make_response(
            b"\x89PNG binary data", ct="image/png"
        )
        emails = crawl_web_for_emails(
            session, "https://example.com/", "example.com", None, rl, config
        )
        assert emails == []

    def test_respects_max_pages(self, config):
        """Crawler must stop after crawl_max_pages visited URLs."""
        session = MagicMock()
        rl = DomainRateLimiter(0)
        # Every page links to a new page → would be infinite without limit
        session.get.return_value = self._make_response(
            '<a href="/next">n</a>'
        )
        crawl_web_for_emails(
            session, "https://example.com/", "example.com", None, rl, config
        )
        assert session.get.call_count <= config.crawl_max_pages

    def test_dedup_via_url_normalization(self, config):
        """Same page with and without fragment must only be fetched once."""
        session = MagicMock()
        rl = DomainRateLimiter(0)
        html = '<a href="/page#sec1">a</a><a href="/page#sec2">b</a>'
        session.get.return_value = self._make_response(html)

        crawl_web_for_emails(
            session, "https://example.com/", "example.com", None, rl, config
        )
        # /page should appear only once despite two fragment variants
        urls_fetched = [str(call.args[0]) for call in session.get.call_args_list]
        page_hits = sum(1 for u in urls_fetched if "/page" in u)
        assert page_hits == 1
