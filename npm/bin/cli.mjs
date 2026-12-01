#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { auditDomain, auditHeaderAlignment, auditSpfRecord } from "../index.mjs";

const args = process.argv.slice(2);
const asJson = args.includes("--json");
const reqEnforce = args.includes("--require-dmarc-enforce");
let maxLookups = 10;
let headerFile = "";
let spfRecord = "";
const domains = [];

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--max-lookups" && args[i + 1]) {
    maxLookups = Number(args[++i]) || 10;
  } else if (args[i] === "--header-file" && args[i + 1]) {
    headerFile = args[++i];
  } else if (args[i] === "--spf-record" && args[i + 1]) {
    spfRecord = args[++i];
  } else if (!args[i].startsWith("--")) {
    domains.push(args[i]);
  }
}

if (spfRecord) {
  const res = await auditSpfRecord(spfRecord, { maxLookups });
  console.log(asJson ? JSON.stringify(res, null, 2) : `[SPF Pre-Flight: ${res.spf_status}] ${res.spf_dns_lookups}/${res.spf_limit} DNS lookups, ${res.spf_void_lookups} void lookups, +all=${res.dangerous_plus_all}`);
  process.exit(res.spf_status === "FAIL" ? 1 : 0);
}

if (headerFile) {
  const raw = readFileSync(headerFile, "utf8");
  const res = auditHeaderAlignment(raw);
  console.log(asJson ? JSON.stringify(res, null, 2) : `[Header Alignment: ${res.dmarc_overall_pass ? "PASS" : "FAIL"}] From=${res.from_domain} | Return-Path=${res.return_path_domain} (aligned=${res.spf_aligned}) | DKIM=${res.dkim_pass_domains.join(",") || "none"} (aligned=${res.dkim_aligned})`);
  process.exit(res.dmarc_overall_pass ? 0 : 1);
}

if (!domains.length) {
  console.error("Usage: npx mxwarden-spec <domain...> [--max-lookups 10] [--require-dmarc-enforce] [--spf-record \"v=spf1 ...\"] [--header-file sample.eml] [--json]");
  process.exit(2);
}

const results = [];
for (const d of domains) {
  results.push(await auditDomain(d, { maxLookups, requireDmarcEnforce: reqEnforce }));
}
if (asJson) {
  console.log(JSON.stringify(results, null, 2));
} else {
  for (const r of results) {
    console.log(`[${r.domain}] SPF: ${r.spf_status} (${r.spf_dns_lookups}/${r.spf_limit} lookups, ${r.spf_void_lookups} void) | DMARC: ${r.dmarc_status} (p=${r.dmarc_policy})`);
  }
}
process.exit(results.some((r) => r.spf_status === "FAIL" || r.dmarc_status === "FAIL") ? 1 : 0);
