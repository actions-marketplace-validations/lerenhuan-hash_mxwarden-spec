# RFC 7489 DMARC Identifier Alignment & SMTP 550 Error Reference

> Engineering reference explaining why emails pass both SPF and DKIM yet still fail DMARC or bounce with Gmail `550-5.7.26` / Outlook `550 5.7.515`. Companion documentation for [`mxwarden-spec`](https://github.com/lerenhuan-hash/mxwarden-spec) and [MXWarden](https://mxwarden.com/).

---

## 1. The Alignment Trap: `SPF=PASS + DKIM=PASS` Can Still Yield `DMARC=FAIL`

**RFC 7489** does not evaluate whether *any* server passed SPF or DKIM — it checks whether at least one passing mechanism **aligns** with the visible **`Header From:`** organizational domain:

| Check | Authenticated Domain Checked | Relaxed Alignment (`adkim=r`, `aspf=r`) | Strict Alignment (`adkim=s`, `aspf=s`) |
| :--- | :--- | :--- | :--- |
| **SPF Alignment** | `Return-Path` (`RFC5321.MailFrom`) | Same Organizational Domain as `Header From` (`bounces.shop.com` == `shop.com`) | Exact FQDN match |
| **DKIM Alignment** | `DKIM-Signature d=` tag | Same Organizational Domain as `Header From` (`mail.shop.com` == `shop.com`) | Exact FQDN match |
| **DMARC Result** | Logical `OR` | **PASS** if `(SPF=pass AND SPF_aligned) OR (DKIM=pass AND DKIM_aligned)` | Same `OR` with strict match |

### Classic Real-World Failure Example (Default ESP Setup)
```text
From: Billing <billing@lumacandle.com>
Return-Path: <bounces@esp-shared-domain.net>
Authentication-Results: mx.google.com;
  spf=pass smtp.mailfrom=bounces@esp-shared-domain.net;
  dkim=pass header.i=@esp-shared-domain.net;
  dmarc=fail (p=REJECT) header.from=lumacandle.com
```
- SPF passed for `esp-shared-domain.net`, **NOT** `lumacandle.com` -> **Unaligned**.
- DKIM passed for `esp-shared-domain.net`, **NOT** `lumacandle.com` -> **Unaligned**.
- **Result**: DMARC fails even though both underlying checks passed. Fix by enabling custom domain authentication (branded sending domain + custom DKIM CNAME selectors) in your email provider (e.g., Klaviyo, SendGrid, Shopify, Google Workspace, Microsoft 365).

---

## 2. High-Frequency SMTP 550 Rejection Codes & Root Causes

| SMTP Error Code | Provider | Exact Root Cause | Deterministic Fix |
| :--- | :--- | :--- | :--- |
| **`550-5.7.26`** | Gmail / Google Workspace | Unauthenticated sender (`SPF` and `DKIM` both fail/missing) or strict DMARC alignment failure for bulk senders (`>=5,000/day`) | Configure aligned DKIM (`2048-bit` recommended) + valid `<=10`-lookup SPF + `_dmarc` TXT record |
| **`550 5.7.515`** | Microsoft Outlook / Hotmail / Live | Missing or failing SPF/DKIM/DMARC authentication required for high-volume consumer Outlook domains | Publish `_dmarc` (`p=none` -> `p=quarantine`/`p=reject`) and verify DKIM `d=` aligns with `Header From` |
| **`554 5.7.9`** | Yahoo / AOL | Message failed DMARC `p=reject` policy | Align DKIM `d=` domain on all third-party ESPs and verify forwarding uses ARC (`RFC 8617`) |
| **`550 5.7.1`** | Multiple Receivers | IP/domain DNSBL listing, missing PTR/rDNS, or policy block | Check DNSBL status, verify forward-confirmed rDNS, and inspect live headers |

---

## 3. Offline & Browser-Local Diagnostic Tools

- **Offline CLI Header Alignment Audit** (zero network calls):
  ```bash
  npx mxwarden-spec --header-file raw_message.eml
  # or
  pipx run mxwarden-spec --header-file raw_message.eml --json
  ```
- **Interactive Browser-Local Tools (Zero Upload)**:
  - [SMTP 550 Bounce & Error Decoder](https://mxwarden.com/tools/smtp-bounce-error-decoder)
  - [Browser-Local DMARC `.xml` / `.xml.gz` / `.zip` Report Reader](https://mxwarden.com/tools/dmarc-xml-report-reader)
  - [Klaviyo & Shopify DMARC Alignment Guide](https://mxwarden.com/lp/fix-klaviyo-dmarc-alignment-shopify)
  - [SendGrid Return-Path & DKIM Alignment Guide](https://mxwarden.com/lp/fix-sendgrid-dmarc-return-path-alignment)
