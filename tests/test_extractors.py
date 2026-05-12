"""Unit tests for email extraction and normalisation."""
import pytest
from mailget.extractors import (
    extract_emails,
    extract_hrefs,
    normalize_email,
    should_exclude,
    unique_emails,
)
from mailget.config import AuditConfig


# ── normalize_email ───────────────────────────────────────────────────────────

class TestNormalizeEmail:
    def test_plain(self):
        assert normalize_email("user@example.com") == "user@example.com"

    def test_strip_whitespace(self):
        assert normalize_email("  user@example.com  ") == "user@example.com"

    def test_strip_angle_brackets(self):
        assert normalize_email("<user@example.com>") == "user@example.com"

    def test_mailto_prefix(self):
        assert normalize_email("mailto:user@example.com") == "user@example.com"

    def test_at_bracket(self):
        assert normalize_email("user [at] example.com") == "user@example.com"

    def test_at_paren(self):
        assert normalize_email("user (at) example.com") == "user@example.com"

    def test_at_word(self):
        assert normalize_email("user at example.com") == "user@example.com"

    def test_dot_bracket(self):
        assert normalize_email("user@example [dot] com") == "user@example.com"

    def test_dot_paren(self):
        assert normalize_email("user@example (dot) com") == "user@example.com"

    def test_backslash_removed(self):
        assert normalize_email("user\\@example.com") == "user@example.com"


# ── should_exclude ────────────────────────────────────────────────────────────

class TestShouldExclude:
    def test_abuse(self):
        config = AuditConfig()
        assert should_exclude("abuse@example.com", config.exclude_email_keywords)

    def test_noreply(self):
        config = AuditConfig()
        assert should_exclude("noreply@example.com", config.exclude_email_keywords)

    def test_valid(self):
        config = AuditConfig()
        assert not should_exclude("sales@example.com", config.exclude_email_keywords)

    def test_case_insensitive(self):
        config = AuditConfig()
        assert should_exclude("NoReply@Example.COM", config.exclude_email_keywords)


# ── extract_emails ────────────────────────────────────────────────────────────

class TestExtractEmails:
    def test_basic(self):
        text = "Contact hello@example.com or info@test.org"
        emails = extract_emails(text)
        assert "hello@example.com" in emails
        assert "info@test.org" in emails

    def test_empty_string(self):
        assert extract_emails("") == []

    def test_none(self):
        assert extract_emails(None) == []

    def test_deduplication(self):
        text = "a@b.com and again a@b.com"
        assert len(extract_emails(text)) == 1

    def test_case_insensitive_dedup(self):
        text = "A@B.COM and a@b.com"
        assert len(extract_emails(text)) == 1

    def test_mailto_in_text(self):
        text = 'Click <a href="mailto:hello@example.com">here</a>'
        emails = extract_emails(text)
        assert "hello@example.com" in emails

    def test_excludes_with_keywords(self):
        config = AuditConfig()
        text = "abuse@x.com valid@x.com noreply@x.com"
        emails = extract_emails(text, config.exclude_email_keywords)
        assert "valid@x.com" in emails
        assert "abuse@x.com" not in emails
        assert "noreply@x.com" not in emails

    def test_no_false_positives(self):
        text = "version 1.2.3 and file.name@1 invalid"
        emails = extract_emails(text)
        # 'file.name@1' has no valid TLD (length 1), so should not match
        assert not any(e for e in emails if "@" in e and "." not in e.split("@")[1])


# ── unique_emails ─────────────────────────────────────────────────────────────

class TestUniqueEmails:
    def test_dedup(self):
        assert len(unique_emails(["a@b.com", "a@b.com"])) == 1

    def test_case_insensitive_dedup(self):
        assert len(unique_emails(["A@B.COM", "a@b.com"])) == 1

    def test_preserves_order_first_occurrence(self):
        result = unique_emails(["first@b.com", "second@b.com", "first@b.com"])
        assert result[0] == "first@b.com"
        assert result[1] == "second@b.com"

    def test_filters_invalid(self):
        result = unique_emails(["noatsign", "trailing@", "valid@x.com"])
        assert result == ["valid@x.com"]


# ── extract_hrefs ─────────────────────────────────────────────────────────────

class TestExtractHrefs:
    def test_double_quotes(self):
        html = '<a href="/page">link</a>'
        assert "/page" in extract_hrefs(html)

    def test_single_quotes(self):
        html = "<a href='/page'>link</a>"
        assert "/page" in extract_hrefs(html)

    def test_multiple(self):
        html = '<a href="/a"><img src="/b"><a href="/c">'
        hrefs = extract_hrefs(html)
        assert "/a" in hrefs
        assert "/c" in hrefs

    def test_no_hrefs(self):
        assert extract_hrefs("<p>nothing</p>") == []
