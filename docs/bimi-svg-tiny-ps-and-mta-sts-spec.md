# BIMI SVG Tiny 1.2 PS, MTA-STS (RFC 8461) & Parked-Domain Lockdown Spec

> Engineering checklist for modern email security standards beyond SPF/DKIM/DMARC. Companion documentation for [`mxwarden-spec`](https://github.com/lerenhuan-hash/mxwarden-spec) and [MXWarden](https://mxwarden.com/).

---

## 1. BIMI SVG Tiny 1.2 Portable/Secure (`tiny-ps`) Hard Requirements

Standard SVGs exported by Illustrator or Figma fail mailbox provider BIMI validators (Gmail, Apple Mail, Yahoo) because they contain CSS `<style>` blocks, `x`/`y` attributes, embedded bitmaps, or scripts. A valid BIMI asset MUST satisfy every constraint below:

1. **XML Declaration & Root Attributes**:
   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <svg version="1.2" baseProfile="tiny-ps" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
     <title>Brand Name</title>
     ...
   </svg>
   ```
2. **Strict Prohibitions**:
   - Zero `<script>`, `<style>`, `onclick*` event handlers, `<foreignObject>`, `<image>` (no base64 raster PNGs), `<filter>`, or external `xlink:href` URLs.
   - All CSS properties (`fill`, `stroke`, `stroke-width`) MUST be explicit XML presentation attributes.
3. **Geometry & Rendering**:
   - Square `viewBox` (`width == height`), solid non-transparent background recommended for dark-mode circular inbox avatars, total file size `<= 32 KB`.
4. **Prerequisite Enforcement**:
   - `_dmarc.<domain>` MUST be at enforcement (`p=quarantine; pct=100` or `p=reject`, never `p=none`).

Browser-local zero-upload converter with iPhone dark-mode avatar preview:
[MXWarden BIMI SVG Tiny 1.2 PS Converter](https://mxwarden.com/tools/bimi-svg-tiny-ps-converter)

---

## 2. MTA-STS (RFC 8461) Minimal Valid Deployment

MTA-STS prevents downgrade / MITM attacks on inbound SMTP TLS connections:

1. **DNS TXT Record at `_mta-sts.<domain>`**:
   ```text
   v=STSv1; id=20261201000000Z
   ```
2. **HTTPS Policy File at `https://mta-sts.<domain>/.well-known/mta-sts.txt`** (valid TLS cert, `Content-Type: text/plain`, zero redirects):
   ```text
   version: STSv1
   mode: testing
   mx: *.mail.protection.outlook.com
   max_age: 604800
   ```
   *(Graduate `mode: testing` -> `mode: enforce` and `max_age: 2419200` after verifying TLS-RPT reports at `_smtp._tls.<domain>`.)*

---

## 3. Parked / Defensive Domain Anti-Spoofing Lockdown Template

Every unused or defensive domain you own should publish these 4 DNS records so attackers cannot spoof it for phishing:

```bind
@            IN  MX   0 .
@            IN  TXT  "v=spf1 -all"
*._domainkey IN  TXT  "v=DKIM1; p="
_dmarc       IN  TXT  "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@primary-domain.com"
```

- **Null MX (`0 .`, RFC 7505)**: Signals the domain receives no mail.
- **`v=spf1 -all`**: Hard-fails every IP attempting to send as the domain.
- **Revoked Wildcard DKIM (`*._domainkey` with empty `p=`)**: Prevents forged DKIM keys.
- **Strict DMARC (`p=reject; sp=reject`)**: Blocks both apex and arbitrary subdomain spoofing.

Generate bulk BIND/Cloudflare zone files locally for up to 50 parked domains (zero upload):
[MXWarden Parked Domain Lockdown Generator](https://mxwarden.com/tools/parked-domain-lockdown-generator)
