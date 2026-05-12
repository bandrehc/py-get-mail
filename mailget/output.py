"""Output formatting: CSV rows and JSON-serialisable dicts."""
from __future__ import annotations

from typing import List

from .models import DomainResult


def result_to_csv_row(result: DomainResult) -> List[str]:
    return [
        result.domain,
        ";".join(result.emails),
        result.top_source,
    ]


def result_to_dict(result: DomainResult) -> dict:
    return {
        "domain": result.domain,
        "emails": result.emails,
        "top_source": result.top_source,
        "elapsed_seconds": round(result.elapsed_seconds, 2),
        "error": result.error,
    }
