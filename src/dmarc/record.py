"""DMARC record parsing, subdomain policy selection, alignment and sampling.

A record is a semicolon separated tag list whose first tag must be
``v=DMARC1``.  Alignment compares the RFC5322.From domain with the envelope
domain either exactly (strict) or by organizational domain (relaxed).  The
``pct`` tag samples enforcement deterministically from a caller supplied
bucket in the range 0..99.
"""

from __future__ import annotations

import string

VERSION = "DMARC1"
MAX_NAME = 253
MAX_LABEL = 63
POLICIES = ("none", "quarantine", "reject")
MODES = ("r", "s")
_ALPHABET = set(string.ascii_lowercase + string.digits + "-")
_ERROR = "invalid dmarc record"


def parse_record(text):
    """Parse one DMARC record; tag order, duplicates and ranges are enforced."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    tags = {}
    order = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in tags:
            raise ValueError(_ERROR)
        order.append(key)
        tags[key] = value
    if not order:
        raise ValueError(_ERROR)
    if order[0] != "v" or tags["v"].upper() != VERSION:
        raise ValueError(_ERROR)
    policy = tags.get("p", "").lower()
    if policy not in POLICIES:
        raise ValueError(_ERROR)
    subdomain = tags.get("sp", "").lower()
    if subdomain and subdomain not in POLICIES:
        raise ValueError(_ERROR)
    pct_text = tags.get("pct", "100")
    if not pct_text.isdigit():
        raise ValueError(_ERROR)
    pct = int(pct_text)
    if not 0 <= pct <= 100:
        raise ValueError(_ERROR)
    modes = {}
    for key in ("adkim", "aspf"):
        mode = tags.get(key, "r").lower()
        if mode not in MODES:
            raise ValueError(_ERROR)
        modes[key] = mode
    return {
        "v": VERSION,
        "p": policy,
        "sp": subdomain or None,
        "pct": pct,
        "adkim": modes["adkim"],
        "aspf": modes["aspf"],
        "tags": tuple(sorted(tags)),
    }


def normalize_domain(name):
    """Return a lower case DNS name without a trailing root dot."""
    if not isinstance(name, str):
        raise ValueError(_ERROR)
    value = name.strip().lower()
    if value.endswith("."):
        value = value[:-1]
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(_ERROR) from None
    labels = value.split(".")
    if not 1 <= len(raw) <= MAX_NAME or len(labels) < 2:
        raise ValueError(_ERROR)
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(_ERROR)
        if not set(label) <= _ALPHABET:
            raise ValueError(_ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(_ERROR)
    return value


def organizational_domain(name):
    """Return the registrable domain approximation: the last two labels."""
    value = normalize_domain(name)
    labels = value.split(".")
    return ".".join(labels[-2:])


def select_policy(record, from_domain, org_domain):
    """Pick ``sp`` for a subdomain that has one, otherwise ``p``."""
    use_subdomain = from_domain != org_domain and record["sp"] is not None
    if use_subdomain:
        return {"policy": record["sp"], "pct": record["pct"], "source": "sp"}
    return {"policy": record["p"], "pct": record["pct"], "source": "p"}


def alignment(from_domain, mail_from, mode, org):
    """Compare the header and envelope domains under the requested mode."""
    if mode == "s":
        return from_domain == mail_from
    if from_domain == mail_from:
        return True
    left = organizational_domain(org)
    right = organizational_domain(mail_from)
    return left == right


def apply_pct(pct, bucket):
    """Return True when the sampled bucket falls inside the pct budget."""
    if isinstance(bucket, bool) or not isinstance(bucket, int):
        raise ValueError(_ERROR)
    if not 0 <= bucket <= 99:
        raise ValueError(_ERROR)
    if not 0 <= int(pct) <= 100:
        raise ValueError(_ERROR)
    return bucket < int(pct)


def evaluate(text, ctx):
    """Run parse, domain, policy, alignment, apply and settle in that order."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "policy": None,
        "aligned": False,
        "applied": False,
    }
    try:
        record = parse_record(text)
    except (ValueError, TypeError):
        return result
    result["stage"] = "domain"
    result["reason"] = "bad_domain"
    try:
        from_domain = normalize_domain(ctx["from_domain"])
        mail_from = normalize_domain(ctx["mail_from"])
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "policy"
    result["reason"] = "no_policy"
    org = organizational_domain(from_domain)
    try:
        selected = select_policy(record, from_domain, org)
    except (ValueError, KeyError, TypeError):
        return result
    if selected["policy"] is None:
        return result
    result["stage"] = "alignment"
    result["reason"] = "unaligned"
    if not alignment(from_domain, mail_from, record["aspf"], from_domain):
        return result
    result["aligned"] = True
    result["stage"] = "apply"
    result["reason"] = "pct_hold"
    try:
        sampled = apply_pct(selected["pct"], ctx["bucket"])
    except (ValueError, KeyError, TypeError):
        result["reason"] = "bad_bucket"
        return result
    if not sampled:
        return result
    result["applied"] = True
    result["policy"] = selected["policy"]
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = selected["policy"]
    return result
