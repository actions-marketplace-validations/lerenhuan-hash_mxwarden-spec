# mxwarden-spec — Zero-Dependency SPF 10-Lookup, DMARC & Header Alignment CI Gate

Prevent accidental corporate email outages in CI/CD before a 4th SaaS `include:` pushes your domain past RFC 7208's 10-DNS-lookup `PermError` limit, or diagnose `SPF/DKIM Auth PASS + Alignment FAIL` header traps offline.

- **Zero external dependencies** (pure Python 3.9+ stdlib & pure Node.js 18+ ESM)
- **RFC 7766 TCP fallback** for large multi-TXT enterprise domains (`>512B` / `>4096B`)
- **RFC 7208 void-lookup counter** (`>2` `NXDOMAIN` lookups fail before hitting production)
- **Offline RFC 5322 Header Alignment Inspector** (`--header-file sample.eml`)

## Quick Start

### Python (`pipx` / `pip`)
```bash
pipx run mxwarden-spec company.com --require-dmarc-enforce
mxwarden-spec --header-file raw_email.eml
```

### Node.js (`npx`)
```bash
npx mxwarden-spec company.com --max-lookups 9 --require-dmarc-enforce
npx mxwarden-spec --spf-record "v=spf1 include:_spf.google.com ~all" --max-lookups 9
npx mxwarden-spec --header-file raw_email.eml --json
```

### Zero-API-Key GitHub Action (PR & Scheduled Gate)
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
      - uses: lerenhuan-hash/mxwarden-spec@v1
        with:
          domains: "yourcompany.com"
          max-lookups: "9"
          require-dmarc-enforce: "true"
```

## Live Web Diagnostics & Free Browser Utilities
Need automatic 15-minute CIDR-tree SPF compression, 3-Bucket DMARC RUA triage, Hosted MTA-STS, or browser-local BIMI SVG Tiny 1.2 PS conversion?
- [MXWarden 1-Second Recursive Scanner & Header X-Ray](https://mxwarden.com/)
- [Free Browser-Local BIMI SVG Tiny 1.2 PS Converter](https://mxwarden.com/tools/bimi-svg-tiny-ps-converter)
- [Free Browser-Local DMARC XML / .GZ / .ZIP Reader](https://mxwarden.com/tools/dmarc-xml-report-reader)
- [Complete Technical Specification (`/llms-full.txt`)](https://mxwarden.com/llms-full.txt)

## License
MIT
