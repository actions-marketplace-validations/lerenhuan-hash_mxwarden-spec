# RFC 7208 SPF 10-DNS-Lookup PermError & Void-Lookup Specification

> Engineering reference for preventing production email outages caused by SPF `PermError: Too Many DNS Lookups`. Companion documentation for [`mxwarden-spec`](https://github.com/lerenhuan-hash/mxwarden-spec) and [MXWarden](https://mxwarden.com/lp/fix-spf-permerror-too-many-dns-lookups).

---

## 1. Why Adding One More SaaS `include:` Breaks Production Email

Under **RFC 7208 Section 4.6.4**, every receiving mail server MUST enforce a hard ceiling of **10 DNS-querying mechanisms** per SPF evaluation, including **all recursively nested `include:` and `redirect=` hops**.

When a domain reaches **11 lookups**, compliant receivers (Gmail, Microsoft 365 / Outlook, Yahoo, and enterprise mail gateways) immediately return **`SPF PermError`** — invalidating the entire SPF record even for primary corporate mail servers listed first.

### Exact RFC 7208 Lookup Cost Table

| SPF Mechanism / Modifier | Counts Toward 10-Lookup Limit? | Notes |
| :--- | :---: | :--- |
| `include:<domain>` | **Yes (+1 + all nested lookups)** | A single vendor `include:` often consumes 2–4 lookups recursively |
| `a` / `a:<domain>` | **Yes (+1)** | Queries A / AAAA records |
| `mx` / `mx:<domain>` | **Yes (+1)** | Plus implicit A/AAAA lookups for MX targets (capped at 10 per `mx` term) |
| `ptr` / `ptr:<domain>` | **Yes (+1) — Deprecated** | Explicitly discouraged by RFC 7208 §5.5; remove immediately |
| `exists:<domain>` | **Yes (+1)** | Triggers an A lookup |
| `redirect=<domain>` | **Yes (+1 + target lookups)** | Replaces default fallback evaluation |
| `ip4:<cidr>` / `ip6:<cidr>` | **No (0)** | Pure CIDR match — zero DNS queries |
| `all` (`-all`, `~all`) | **No (0)** | Never use `+all` (authorizes the entire internet) |
| `v=spf1` | **No (0)** | Exactly ONE `v=spf1` TXT record may exist at a hostname (`>=2` triggers `PermError`) |

---

## 2. The Two Silent Failure Modes Most Static Checkers Miss

1. **RFC 7208 Void-Lookup Ceiling (`> 2` `NXDOMAIN` / empty answers)**:
   Even if total lookups are `<= 10`, referencing more than 2 retired or mistyped `include:` targets that return `NXDOMAIN` or empty TXT sets triggers `PermError`.
2. **RFC 7766 UDP Truncation (`> 512 bytes`)**:
   Enterprise apex domains with multiple verification TXT records (Google, Apple, Stripe, Atlassian, Salesforce) regularly exceed the 512-byte classic UDP DNS payload ceiling. Evaluators that fail to set EDNS0 and retry over **TCP port 53** silently miss the `v=spf1` record.

---

## 3. Preventing SPF Regressions in CI/CD (Zero API Key)

### Pre-Flight Proposed SPF Record in a Pull Request
Validate a proposed Terraform / DNSControl / octoDNS SPF string **before** pushing to production DNS:

```yaml
- uses: lerenhuan-hash/mxwarden-spec@v1.2.0
  with:
    spf-record: "v=spf1 include:_spf.google.com include:sendgrid.net ~all"
    max-lookups: "9"
```

### Scheduled Live Domain Guardrail
```yaml
- uses: lerenhuan-hash/mxwarden-spec@v1.2.0
  with:
    domains: "example.com mail.example.com"
    max-lookups: "9"
    require-dmarc-enforce: "true"
```

---

## 4. Safe Remediation When You Genuinely Need >10 Lookups

- **Step 1 — Merge & Prune**: Consolidate duplicate `v=spf1` records and drop decommissioned SaaS `include:` entries using the browser-local [SPF Record Merger & Chunker](https://mxwarden.com/tools/spf-record-flattener-merger) (handles RFC 1035 `<255`-byte string splitting).
- **Step 2 — Split Subdomains by Traffic Class**: Move high-volume marketing or transactional mail to dedicated subdomains (`mail.example.com`, `notify.example.com`) with independent 10-lookup budgets.
- **Step 3 — Automated CIDR Compression (Avoid Static One-Time Flattening)**: Static IP snapshots go stale whenever cloud mail providers rotate outbound IP ranges. If your apex domain still exceeds 10 lookups, use automated scheduled CIDR-tree compression with rollback safety ([MXWarden Dynamic SPF](https://mxwarden.com/lp/fix-spf-permerror-too-many-dns-lookups)) or inspect your live recursive lookup tree at [MXWarden](https://mxwarden.com/).
