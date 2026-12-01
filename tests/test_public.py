"""Public smoke tests for DMARC record handling."""

from __future__ import annotations

import pytest

from dmarc import (
    alignment,
    apply_pct,
    evaluate,
    normalize_domain,
    organizational_domain,
    parse_record,
    select_policy,
)


def test_record_must_lead_with_version() -> None:
    record = parse_record("v=DMARC1; p=reject; pct=50; adkim=s")
    assert record["p"] == "reject"
    assert record["pct"] == 50
    assert record["adkim"] == "s"
    assert record["sp"] is None
    with pytest.raises(ValueError):
        parse_record("p=reject; v=DMARC1")
    with pytest.raises(ValueError):
        parse_record("v=DMARC2; p=reject")
    with pytest.raises(ValueError):
        parse_record("v=DMARC1")
    assert parse_record(" V=DMARC1 ; P=none ; note=1")["p"] == "none"


def test_tags_are_unique_and_bounded() -> None:
    with pytest.raises(ValueError):
        parse_record("v=DMARC1; p=none; p=reject")
    with pytest.raises(ValueError):
        parse_record("v=DMARC1; p=reject; pct=101")
    with pytest.raises(ValueError):
        parse_record("v=DMARC1; p=reject; pct=many")
    with pytest.raises(ValueError):
        parse_record("v=DMARC1; p=reject; adkim=x")
    with pytest.raises(ValueError):
        parse_record("v=DMARC1; p=maybe")
    assert parse_record("v=DMARC1; p=reject; pct=0")["pct"] == 0
    assert parse_record("v=DMARC1; p=reject; pct=100")["pct"] == 100


def test_domain_normalisation_and_organizational_domain() -> None:
    assert normalize_domain(" Example.COM. ") == "example.com"
    assert normalize_domain("a.b.example.com") == "a.b.example.com"
    assert organizational_domain("a.b.example.com") == "example.com"
    assert organizational_domain("example.com") == "example.com"
    for bad in ("example", "exa mple.com", "-lead.example.com", "ex..ample.com", 7):
        with pytest.raises(ValueError):
            normalize_domain(bad)


def test_alignment_modes() -> None:
    assert alignment("a.example.com", "b.example.com", "r", "a.example.com") is True
    assert alignment("a.example.com", "b.example.com", "s", "a.example.com") is False
    assert alignment("example.com", "notexample.com", "r", "example.com") is False
    assert alignment("Example.com", "example.com", "s", "example.com") is False
    assert alignment("example.com", "example.com", "s", "example.com") is True


def test_evaluate_pipeline_and_sampling() -> None:
    text = "v=DMARC1; p=reject; sp=quarantine; pct=100"
    base = {"from_domain": "example.com", "mail_from": "example.com", "bucket": 0}
    assert evaluate(text, base) == {
        "verdict": "reject",
        "stage": "settle",
        "reason": "",
        "policy": "reject",
        "aligned": True,
        "applied": True,
    }
    sub = {"from_domain": "a.example.com", "mail_from": "example.com", "bucket": 99}
    assert evaluate(text, sub)["verdict"] == "quarantine"
    plain = "v=DMARC1; p=reject; pct=100"
    assert evaluate(plain, sub)["policy"] == "reject"
    held = evaluate("v=DMARC1; p=reject; pct=0", base)
    assert held["stage"] == "apply"
    assert held["reason"] == "pct_hold"
    assert held["verdict"] == "none"
    assert held["applied"] is False
    assert select_policy(parse_record(plain), "a.example.com", "example.com")["source"] == "p"