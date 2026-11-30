"""mxwarden_spec — Zero-dependency RFC 7208 SPF, RFC 7489 DMARC & RFC 5322 Alignment CI Auditor."""
from .cli import audit_domain, audit_header_alignment, check_dmarc_alignment

__version__ = "1.1.0"
__all__ = ["audit_domain", "audit_header_alignment", "check_dmarc_alignment", "__version__"]
