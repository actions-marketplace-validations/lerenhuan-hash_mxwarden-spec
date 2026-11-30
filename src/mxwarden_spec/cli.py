#!/usr/bin/env python3
"""
mxwarden-spec — Zero-dependency RFC 7208 SPF Lookup Budget, DMARC & Header Alignment CI Gate (MIT)
Companion open-source CLI for https://mxwarden.com
"""
from __future__ import annotations

import argparse
import email
import email.utils
import json
import re
import socket
import struct
import sys
from pathlib import Path
from typing import Callable

DNS_SERVERS = ("1.1.1.1", "8.8.8.8")
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz", "co.jp", "ne.jp",
    "com.br", "com.mx", "com.sg", "com.hk", "co.in", "co.za", "co.il", "co.kr",
}


def get_org_domain(host: str) -> str:
    labels = [p for p in (host or "").strip().lower().strip(".").split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    last2 = ".".join(labels[-2:])
    return ".".join(labels[-3:]) if last2 in MULTI_PART_TLDS else last2


def check_dmarc_alignment(from_dom: str, auth_dom: str, mode: str = "r") -> bool:
    f = (from_dom or "").strip().lower().strip(".")
    a = (auth_dom or "").strip().lower().strip(".")
    if not f or not a:
        return False
    if mode.lower().startswith("s"):
        return f == a
    return get_org_domain(f) == get_org_domain(a)


def _encode_qname(name: str) -> bytes:
    parts = [p.encode("idna") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _skip_dns_name(buf: bytes, off: int) -> int:
    while off < len(buf):
        b = buf[off]
        if b == 0:
            return off + 1
        if (b & 0xC0) == 0xC0:
            return off + 2
        off += 1 + b
    return off


def _query_tcp(srv: str, pkt: bytes) -> bytes:
    framed = struct.pack("!H", len(pkt)) + pkt
    with socket.create_connection((srv, 53), timeout=3.5) as ts:
        ts.sendall(framed)
        hdr = b""
        while len(hdr) < 2:
            chunk = ts.recv(2 - len(hdr))
            if not chunk:
                raise EOFError("Short DNS TCP header")
            hdr += chunk
        resp_len = struct.unpack("!H", hdr)[0]
        body = b""
        while len(body) < resp_len:
            chunk = ts.recv(resp_len - len(body))
            if not chunk:
                break
            body += chunk
        return body


def query_txt_live(domain: str) -> tuple[int, list[str]]:
    """Returns (rcode, txt_strings) using UDP EDNS0 4096 with RFC 7766 TCP fallback."""
    pkt = (
        struct.pack("!HHHHHH", 0x4D58, 0x0100, 1, 0, 0, 1)
        + _encode_qname(domain)
        + struct.pack("!HH", 16, 1)
        + b"\x00"
        + struct.pack("!HHIH", 41, 4096, 0, 0)
    )
    for srv in DNS_SERVERS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.5)
                s.sendto(pkt, (srv, 53))
                buf, _ = s.recvfrom(8192)
            _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", buf[:12])
            if flags & 0x0200:
                buf = _query_tcp(srv, pkt)
                _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", buf[:12])
            rcode = flags & 0x000F
            if rcode == 3:
                return 3, []
            if rcode != 0:
                continue
            off = 12
            for _ in range(qd):
                off = _skip_dns_name(buf, off) + 4
            out: list[str] = []
            for _ in range(an):
                if off >= len(buf):
                    break
                off = _skip_dns_name(buf, off)
                rtype, _, _, rdlen = struct.unpack("!HHIH", buf[off : off + 10])
                off += 10
                if rtype == 16:
                    pos = 0
                    rdata = buf[off : off + rdlen]
                    chunks = []
                    while pos < len(rdata):
                        ln = rdata[pos]
                        pos += 1
                        chunks.append(rdata[pos : pos + ln].decode("utf-8", errors="replace"))
                        pos += ln
                    out.append("".join(chunks))
                off += rdlen
            return 0, out
        except Exception:
            continue
    return 2, []


def audit_domain(
    domain: str,
    max_lookups: int = 10,
    require_dmarc_enforce: bool = False,
    spf_record_override: str | None = None,
    resolver: Callable[[str], tuple[int, list[str]]] | None = None,
) -> dict:
    resolve = resolver or query_txt_live
    d = domain.strip().lower().strip(".")
    if spf_record_override is not None:
        raw_override = spf_record_override.strip()
        spfs = [raw_override] if re.match(r"^v=spf1(?:\s|$)", raw_override, re.I) else []
    else:
        _, txts = resolve(d)
        spfs = [t.strip() for t in txts if re.match(r"^v=spf1(?:\s|$)", t.strip(), re.I)]
    lookups = 0
    void_lookups = 0
    dangerous_plus_all = False

    def walk_spf(rec: str, stack: frozenset[str]):
        nonlocal lookups, void_lookups, dangerous_plus_all
        for tok in rec.split()[1:]:
            tl = tok.lower()
            if tl in ("+all", "all"):
                dangerous_plus_all = True
                continue
            m = tl.lstrip("+-~?")
            if m.startswith("include:"):
                lookups += 1
                inc = m[8:].strip(".")
                if inc not in stack and "%{" not in inc and len(stack) < 12:
                    rc, sub_all = resolve(inc)
                    if rc == 3 or not sub_all:
                        void_lookups += 1
                    else:
                        sub = [x for x in sub_all if re.match(r"^v=spf1(?:\s|$)", x.strip(), re.I)]
                        if sub:
                            walk_spf(sub[0], stack | {inc})
            elif tl.startswith("redirect="):
                lookups += 1
                red = tl.split("=", 1)[1].strip(".")
                if red and red not in stack and "%{" not in red and len(stack) < 12:
                    rc, sub_all = resolve(red)
                    if rc == 3 or not sub_all:
                        void_lookups += 1
                    else:
                        sub = [x for x in sub_all if re.match(r"^v=spf1(?:\s|$)", x.strip(), re.I)]
                        if sub:
                            walk_spf(sub[0], stack | {red})
            elif m == "a" or m.startswith(("a:", "a/", "mx", "ptr", "exists:")):
                lookups += 1

    if len(spfs) == 1:
        walk_spf(spfs[0], frozenset({d}))

    if spf_record_override is not None and not d:
        pol = "skipped_preflight"
        dmarc_fail = False
    else:
        _, dm_raw = resolve(f"_dmarc.{d}")
        dmarc_txts = [t.strip() for t in dm_raw if re.match(r"^v=dmarc1(?:\s*;|$)", t.strip(), re.I)]
        pol = "missing"
        if len(dmarc_txts) > 1:
            pol = "multiple_permerror"
        elif len(dmarc_txts) == 1:
            mp = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", dmarc_txts[0], re.I)
            pol = mp.group(1).lower() if mp else "invalid"
        dmarc_fail = pol in ("missing", "invalid", "multiple_permerror") or (
            require_dmarc_enforce and pol not in ("quarantine", "reject")
        )

    spf_fail = (not spfs) or (len(spfs) > 1) or (lookups > max_lookups) or (void_lookups > 2) or dangerous_plus_all

    return {
        "domain": d or "(preflight-spf)",
        "preflight_override": spf_record_override is not None,
        "spf_present": len(spfs) > 0,
        "multiple_spf_permerror": len(spfs) > 1,
        "dangerous_plus_all": dangerous_plus_all,
        "spf_dns_lookups": lookups,
        "spf_void_lookups": void_lookups,
        "spf_limit": max_lookups,
        "spf_status": "FAIL" if spf_fail else ("WARN" if lookups >= max(1, max_lookups - 2) else "PASS"),
        "dmarc_policy": pol,
        "dmarc_status": "SKIP" if pol == "skipped_preflight" else ("FAIL" if dmarc_fail else ("PASS" if pol in ("quarantine", "reject") else "WARN")),
    }


def audit_header_alignment(raw_headers: str) -> dict:
    """Offline RFC 5322 / RFC 7489 email header alignment inspector."""
    msg = email.message_from_string(raw_headers)
    _, from_addr = email.utils.parseaddr(msg.get("From", ""))
    from_dom = from_addr.split("@", 1)[1].lower().strip() if "@" in from_addr else ""
    _, rp_addr = email.utils.parseaddr(msg.get("Return-Path", ""))
    rp_dom = rp_addr.split("@", 1)[1].lower().strip() if "@" in rp_addr else ""

    auth_joined = " \n ".join(msg.get_all("Authentication-Results") or [])
    m_spf = re.search(r"\bspf=(pass|fail|softfail|neutral|none|permerror|temperror)\b", auth_joined, re.I)
    spf_res = m_spf.group(1).lower() if m_spf else "unknown"
    if not rp_dom:
        m_mf = re.search(r"smtp\.mailfrom=([^\s;]+)", auth_joined, re.I)
        if m_mf:
            v = m_mf.group(1).strip("<>")
            rp_dom = v.split("@", 1)[1].lower() if "@" in v else v.lower()

    dkim_doms = [d.lower().lstrip("@") for d in re.findall(r"dkim=pass[^;\n]*?header\.(?:i|d)=([^\s;]+)", auth_joined, re.I)]
    spf_aligned = check_dmarc_alignment(from_dom, rp_dom, "r")
    dkim_aligned = any(check_dmarc_alignment(from_dom, dd, "r") for dd in dkim_doms)
    dmarc_pass = (spf_res == "pass" and spf_aligned) or dkim_aligned

    return {
        "from_domain": from_dom,
        "return_path_domain": rp_dom,
        "spf_auth": spf_res,
        "spf_aligned": spf_aligned,
        "dkim_pass_domains": dkim_doms,
        "dkim_aligned": dkim_aligned,
        "dmarc_overall_pass": dmarc_pass,
        "alignment_trap_detected": (not dmarc_pass) and (spf_res == "pass" or len(dkim_doms) > 0),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CI/CLI Auditor for RFC 7208 SPF 10-lookup limits, DMARC & RFC 5322 alignment.")
    ap.add_argument("domains", nargs="*", help="Domain(s) to audit (e.g. company.com)")
    ap.add_argument("--max-lookups", type=int, default=10, help="Fail if SPF DNS lookups exceed this ceiling (default: 10)")
    ap.add_argument("--require-dmarc-enforce", action="store_true", help="Fail unless DMARC is p=quarantine or p=reject")
    ap.add_argument("--spf-record", type=str, default="", help="Pre-flight audit a proposed SPF TXT record before deploying DNS changes (zero API key)")
    ap.add_argument("--header-file", type=str, default="", help="Inspect an offline raw .eml / email header file for DMARC alignment")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    if args.header_file:
        raw = Path(args.header_file).read_text(encoding="utf-8", errors="replace")
        res = audit_header_alignment(raw)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            st = "PASS" if res["dmarc_overall_pass"] else "FAIL"
            print(f"[Header Alignment: {st}] From={res['from_domain']} | Return-Path={res['return_path_domain']} (aligned={res['spf_aligned']}) | DKIM={res['dkim_pass_domains']} (aligned={res['dkim_aligned']})")
        return 0 if res["dmarc_overall_pass"] else 1

    if args.spf_record:
        target_domains = args.domains or [""]
        results = [
            audit_domain(
                x,
                max_lookups=args.max_lookups,
                require_dmarc_enforce=args.require_dmarc_enforce,
                spf_record_override=args.spf_record,
            )
            for x in target_domains
        ]
    else:
        if not args.domains:
            ap.print_help()
            return 2
        results = [
            audit_domain(x, max_lookups=args.max_lookups, require_dmarc_enforce=args.require_dmarc_enforce)
            for x in args.domains
        ]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(
                f"[{r['domain']}] SPF: {r['spf_status']} ({r['spf_dns_lookups']}/{r['spf_limit']} lookups, {r['spf_void_lookups']} void) "
                f"| DMARC: {r['dmarc_status']} (p={r['dmarc_policy']})"
            )
    return 1 if any(r["spf_status"] == "FAIL" or r["dmarc_status"] == "FAIL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
