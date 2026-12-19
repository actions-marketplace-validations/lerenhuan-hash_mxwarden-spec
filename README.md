# mxwarden-spec — Zero-Dependency SPF 10-Lookup, DMARC & Header Alignment CI Gate

[![CI](https://github.com/lerenhuan-hash/mxwarden-spec/actions/workflows/ci.yml/badge.svg)](https://github.com/lerenhuan-hash/mxwarden-spec/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mxwarden-spec.svg)](https://pypi.org/project/mxwarden-spec/)
[![npm](https://img.shields.io/npm/v/mxwarden-spec.svg)](https://www.npmjs.com/package/mxwarden-spec)
[![Google Workspace](https://img.shields.io/badge/Google%20Workspace-Live-4285F4.svg)](https://workspace.google.com/marketplace/app/mxwarden_dns_auditor/38699287890)
[![Firefox Add-on](https://img.shields.io/badge/Firefox%20AMO-v1.1.0%20Live-FF7139.svg)](https://addons.mozilla.org/en-US/firefox/addon/mxwarden-spf-dmarc-email-auth/)
[![Edge Add-on](https://img.shields.io/badge/Edge%20Add--ons-Live-0078D7.svg)](https://microsoftedge.microsoft.com/addons/detail/mfffbefmocebnlgihbciiphbahclagfh)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Prevent accidental corporate email outages in CI/CD before a new SaaS `include:` pushes your domain past RFC 7208's 10-DNS-lookup `PermError` ceiling, pre-flight proposed SPF records in Terraform/DNSControl PRs **with zero API keys**, or diagnose `SPF/DKIM Auth PASS + Alignment FAIL` header traps offline.

- **Zero external dependencies & zero API key required** (pure Python 3.9+ stdlib & pure Node.js 18+ ESM)
- **Composite GitHub Action (`action.yml`)** with automatic Markdown Job Summary (`$GITHUB_STEP_SUMMARY`)
- **Pre-flight SPF PR Gate (`--spf-record`)** for DNS-as-Code pipelines before pushing DNS changes
- **RFC 7766 TCP fallback** for large multi-TXT enterprise domains (`>512B` / `>4096B`)
- **RFC 7208 void-lookup counter** (`>2` `NXDOMAIN` lookups fail before hitting production)
- **Offline RFC 5322 / RFC 7489 Header Alignment Inspector** (`--header-file sample.eml`)

---

## 1. GitHub Actions (1-Line Drop-In, Zero API Key)

### Live Domain Schedule / PR Guardrail
```yaml
name: Domain Email Auth Gate
on:
  schedule:
    - cron: "0 8 * * 1"
  workflow_dispatch:
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: lerenhuan-hash/mxwarden-spec@v1.2.0
        with:
          domains: "example.com mail.example.com"
          max-lookups: "9"
          require-dmarc-enforce: "true"
```

### Pre-Flight Proposed SPF Record (Terraform / DNSControl / octoDNS PRs)
```yaml
      - uses: lerenhuan-hash/mxwarden-spec@v1.2.0
        with:
          spf-record: "v=spf1 include:_spf.google.com include:sendgrid.net ~all"
          max-lookups: "9"
```

### Offline Email Header Alignment Audit
```yaml
      - uses: actions/checkout@v4
      - uses: lerenhuan-hash/mxwarden-spec@v1.2.0
        with:
          header-file: "examples/sample_aligned_header.eml"
```

---

## 2. Local CLI Quick Start

### Python (`pipx` / `pip`)
```bash
pipx run mxwarden-spec company.com --require-dmarc-enforce
mxwarden-spec --spf-record "v=spf1 include:_spf.google.com ~all" --max-lookups 9
mxwarden-spec --header-file raw_email.eml --json
```

### Node.js (`npx`)
```bash
npx mxwarden-spec company.com --max-lookups 9 --require-dmarc-enforce
npx mxwarden-spec --header-file raw_email.eml --json
```

---

## 3. RFC & Troubleshooting Reference Specifications (`docs/`)

- [RFC 7208 SPF 10-DNS-Lookup PermError & Void-Lookup Specification](./docs/spf-10-lookup-permerror-rfc7208.md)
- [RFC 7489 DMARC Identifier Alignment & SMTP 550 Error Reference](./docs/dmarc-alignment-and-550-errors.md)
- [BIMI SVG Tiny 1.2 PS, MTA-STS (RFC 8461) & Parked-Domain Lockdown Spec](./docs/bimi-svg-tiny-ps-and-mta-sts-spec.md)

---

## 4. Live Web Diagnostics, Official Add-ons & Free Browser-Local Utilities (16 Languages)

Need zero-body disposable SMTP test inboxes (in-RAM DKIM `bh=` verification discarded in `0ms`), passive RUA custom DKIM selector & shadow-subdomain discovery, actionable RFC 8460 TLS-RPT prescriptions, automatic 15-minute Anycast CIDR-tree SPF compression, 50-domain parked lockdown (BIND / Terraform), or flat-rate unlimited-volume DMARC monitoring with white-label MSP PDF reports?
- [MXWarden 1-Second Recursive Scanner, Zero-Body Test Inbox & Header X-Ray](https://mxwarden.com/)
- [MXWarden DNS Auditor for Google Sheets (Google Workspace Marketplace)](https://workspace.google.com/marketplace/app/mxwarden_dns_auditor/38699287890)
- [MXWarden Firefox Add-on (Mozilla AMO)](https://addons.mozilla.org/en-US/firefox/addon/mxwarden-spf-dmarc-email-auth/)
- [MXWarden Microsoft Edge Extension](https://microsoftedge.microsoft.com/addons/detail/mfffbefmocebnlgihbciiphbahclagfh)
- [Free Browser-Local BIMI SVG Tiny 1.2 PS Converter](https://mxwarden.com/tools/bimi-svg-tiny-ps-converter)
- [Free Browser-Local DMARC `.xml`/`.gz`/`.zip` Report Reader](https://mxwarden.com/tools/dmarc-xml-report-reader)
- [Free SMTP 550 Bounce Error Decoder](https://mxwarden.com/tools/smtp-bounce-error-decoder)
- [Free Bulk Parked-Domain Anti-Spoofing Lockdown Generator (BIND & Terraform)](https://mxwarden.com/tools/parked-domain-lockdown-generator)
- [Complete Technical Specification (`/llms-full.txt`)](https://mxwarden.com/llms-full.txt)

## License
MIT
