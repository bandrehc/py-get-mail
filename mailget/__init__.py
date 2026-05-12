"""Email Exposure Audit Tool."""
from .audit import audit_domain
from .config import AuditConfig
from .models import DomainResult

__all__ = ["audit_domain", "AuditConfig", "DomainResult"]
__version__ = "2.0.0"
