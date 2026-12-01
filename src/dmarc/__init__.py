"""Public interface for the sec8-dmarc-policy exercise."""

from .record import (
    MODES,
    POLICIES,
    VERSION,
    alignment,
    apply_pct,
    evaluate,
    normalize_domain,
    organizational_domain,
    parse_record,
    select_policy,
)

__all__ = [
    "VERSION",
    "POLICIES",
    "MODES",
    "parse_record",
    "normalize_domain",
    "organizational_domain",
    "select_policy",
    "alignment",
    "apply_pct",
    "evaluate",
]