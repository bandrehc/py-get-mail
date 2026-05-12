"""Unit tests for data models and output formatters."""
from mailget.models import DomainResult
from mailget.output import result_to_csv_row, result_to_dict


class TestDomainResult:
    def test_success_property_true(self):
        r = DomainResult(domain="x.com")
        assert r.success is True

    def test_success_property_false(self):
        r = DomainResult(domain="x.com", error="timeout")
        assert r.success is False

    def test_defaults(self):
        r = DomainResult(domain="x.com")
        assert r.emails == []
        assert r.top_source == "none"
        assert r.elapsed_seconds == 0.0


class TestOutputFormatters:
    def test_csv_row_with_emails(self):
        r = DomainResult(domain="x.com", emails=["a@b.com", "c@d.com"], top_source="web")
        row = result_to_csv_row(r)
        assert row[0] == "x.com"
        assert row[1] == "a@b.com;c@d.com"
        assert row[2] == "web"

    def test_csv_row_empty_emails(self):
        r = DomainResult(domain="x.com")
        row = result_to_csv_row(r)
        assert row[1] == ""

    def test_to_dict_structure(self):
        r = DomainResult(
            domain="x.com", emails=["a@b.com"], top_source="dmarc", elapsed_seconds=1.23
        )
        d = result_to_dict(r)
        assert d["domain"] == "x.com"
        assert d["emails"] == ["a@b.com"]
        assert d["top_source"] == "dmarc"
        assert d["elapsed_seconds"] == 1.23
        assert d["error"] is None
