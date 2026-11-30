#!/usr/bin/env python3
"""
mxwarden-cli — Zero-dependency RFC 7208 SPF Lookup Budget, DMARC & Alignment Auditor (MIT License)
 Companion OSS CLI for https://mxwarden.com
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import struct
import sys

DNS_SERVERS = ("1.1.1.1", "8.8.8.8")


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


def query_txt(domain: str) -> list[str]:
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
            if flags & 0x0200:  # RFC 7766: TC (Truncated) -> retry over TCP port 53
                buf = _query_tcp(srv, pkt)
                _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", buf[:12])
            if (flags & 0x000F) not in (0, 3):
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
            return out
        except Exception:
            continue
    return []


def audit_domain(domain: str) -> dict:
    d = domain.strip().lower().strip(".")
    txts = query_txt(d)
    spfs = [t.strip() for t in txts if re.match(r"^v=spf1(?:\s|$)", t.strip(), re.I)]
    lookups = 0

    def walk_spf(rec: str, stack: frozenset[str]):
        nonlocal lookups
        for tok in rec.split()[1:]:
            m = tok.lstrip("+-~?").lower()
            if m.startswith("include:"):
                lookups += 1
                inc = m[8:].strip(".")
                if inc not in stack and "%{" not in inc and len(stack) < 12:
                    sub = [x for x in query_txt(inc) if re.match(r"^v=spf1(?:\s|$)", x.strip(), re.I)]
                    if sub:
                        walk_spf(sub[0], stack | {inc})
            elif m == "a" or m.startswith(("a:", "a/", "mx", "ptr", "exists:")) or tok.lower().startswith("redirect="):
                lookups += 1

    if len(spfs) == 1:
        walk_spf(spfs[0], frozenset({d}))

    dmarc_txts = [t.strip() for t in query_txt(f"_dmarc.{d}") if "v=dmarc1" in t.lower()]
    pol = "missing"
    if len(dmarc_txts) == 1:
        mp = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", dmarc_txts[0], re.I)
        pol = mp.group(1).lower() if mp else "invalid"

    return {
        "domain": d,
        "spf_present": len(spfs) > 0,
        "multiple_spf_permerror": len(spfs) > 1,
        "spf_dns_lookups": lookups,
        "spf_limit": 10,
        "spf_status": "FAIL" if (not spfs or len(spfs) > 1 or lookups > 10) else ("WARN" if lookups >= 8 else "PASS"),
        "dmarc_policy": pol,
        "dmarc_status": "PASS" if pol in ("quarantine", "reject") else ("WARN" if pol == "none" else "FAIL"),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit SPF 10-lookup ceiling & DMARC policy for one or more domains.")
    ap.add_argument("domains", nargs="+", help="Domain(s) to check (e.g. company.com)")
    ap.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = ap.parse_args()
    results = [audit_domain(x) for x in args.domains]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"[{r['domain']}] SPF: {r['spf_status']} ({r['spf_dns_lookups']}/10 lookups) | DMARC: {r['dmarc_status']} (p={r['dmarc_policy']})")
    return 1 if any(r["spf_status"] == "FAIL" or r["dmarc_status"] == "FAIL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
