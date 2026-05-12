from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class DomainResult:
    domain: str
    emails: List[str] = field(default_factory=list)
    top_source: str = "none"
    sources: Dict[str, List[str]] = field(default_factory=dict)
    elapsed_seconds: float = 0.0
    error: Optional[str] = None

    @property
    def success(self) -> bool:
        return self.error is None
