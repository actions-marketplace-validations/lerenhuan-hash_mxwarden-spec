"""100% Offline Deterministic Unit Tests for mxwarden-spec (Zero External DNS Queries)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from mxwarden_spec import audit_domain, audit_header_alignment, check_dmarc_alignment  # noqa: E402


def test_all() -> None:
    assert check_dmarc_alignment("acme.com", "em1.acme.com", "r") is True
    assert check_dmarc_alignment("acme.com", "em1.acme.com", "s") is False
    assert check_dmarc_alignment("a.co.uk", "b.co.uk", "r") is False
    assert check_dmarc_alignment("shop.co.uk", "mail.shop.co.uk", "r") is True

    fake_zone = {
        "overflow.example": (0, ["v=spf1 include:a.example include:b.example ~all"]),
        "a.example": (0, ["v=spf1 a mx ip4:198.51.100.0/24 ~all"]),  # +1 inc + 2 (a, mx) = 3
        "b.example": (0, ["v=spf1 include:c.example a mx ptr exists:x.example ~all"]),  # +1 + 1 + 4 = 6 -> total > 8
        "c.example": (0, ["v=spf1 a mx include:dead1.example include:dead2.example include:dead3.example ~all"]),
        "dead1.example": (3, []),
        "dead2.example": (3, []),
        "dead3.example": (3, []),
        "_dmarc.overflow.example": (0, ["v=DMARC1; p=none; rua=mailto:dmarc@overflow.example"]),
        "clean.example": (0, ["v=spf1 ip4:203.0.113.0/24 -all"]),
        "_dmarc.clean.example": (0, ["v=DMARC1; p=reject; rua=mailto:dmarc@clean.example"]),
    }
    res_bad = audit_domain("overflow.example", resolver=lambda q: fake_zone.get(q, (3, [])))
    assert res_bad["spf_status"] == "FAIL" and res_bad["spf_dns_lookups"] > 10 and res_bad["spf_void_lookups"] == 3
    assert res_bad["dmarc_status"] == "WARN" and res_bad["dmarc_policy"] == "none"

    res_enforce_fail = audit_domain("overflow.example", require_dmarc_enforce=True, resolver=lambda q: fake_zone.get(q, (3, [])))
    assert res_enforce_fail["dmarc_status"] == "FAIL"

    res_good = audit_domain("clean.example", require_dmarc_enforce=True, resolver=lambda q: fake_zone.get(q, (3, [])))
    assert res_good["spf_status"] == "PASS" and res_good["dmarc_status"] == "PASS"

    # Pre-flight proposed SPF record validation (DNS-as-Code PR gate, zero API key)
    res_preflight_pass = audit_domain(
        "",
        max_lookups=10,
        spf_record_override="v=spf1 ip4:203.0.113.0/24 -all",
        resolver=lambda q: fake_zone.get(q, (3, [])),
    )
    assert res_preflight_pass["spf_status"] == "PASS" and res_preflight_pass["dmarc_status"] == "SKIP" and res_preflight_pass["preflight_override"] is True

    res_preflight_fail = audit_domain(
        "",
        max_lookups=10,
        spf_record_override="v=spf1 include:a.example include:b.example ~all",
        resolver=lambda q: fake_zone.get(q, (3, [])),
    )
    assert res_preflight_fail["spf_status"] == "FAIL" and res_preflight_fail["spf_dns_lookups"] > 10

    res_preflight_plus_all = audit_domain(
        "",
        spf_record_override="v=spf1 ip4:203.0.113.0/24 +all",
        resolver=lambda q: fake_zone.get(q, (3, [])),
    )
    assert res_preflight_plus_all["spf_status"] == "FAIL" and res_preflight_plus_all["dangerous_plus_all"] is True

    hdr_trap = (
        "Return-Path: <bounces@sendgrid.net>\n"
        "Authentication-Results: mx.google.com; dkim=pass header.i=@sendgrid.info; spf=pass smtp.mailfrom=bounces@sendgrid.net\n"
        "From: Billing <billing@lumacandle.com>\n"
    )
    hres = audit_header_alignment(hdr_trap)
    assert hres["dmarc_overall_pass"] is False and hres["alignment_trap_detected"] is True

    hdr_ok = (
        "Return-Path: <SRS0=abc@forwarder.edu>\n"
        "Authentication-Results: mx.google.com; dkim=pass header.i=@lumacandle.com; spf=fail smtp.mailfrom=forwarder.edu\n"
        "From: Billing <billing@lumacandle.com>\n"
    )
    hok = audit_header_alignment(hdr_ok)
    assert hok["dmarc_overall_pass"] is True and hok["dkim_aligned"] is True
    print("MXWARDEN_CLI_OFFLINE_TESTS_OK")


if __name__ == "__main__":
    test_all()
