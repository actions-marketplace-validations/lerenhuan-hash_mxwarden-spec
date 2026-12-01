import assert from "node:assert/strict";
import { auditDomain, auditHeaderAlignment, auditSpfRecord, checkDmarcAlignment } from "./index.mjs";

assert.equal(checkDmarcAlignment("acme.com", "em1.acme.com", "r"), true);
assert.equal(checkDmarcAlignment("acme.com", "em1.acme.com", "s"), false);
assert.equal(checkDmarcAlignment("a.co.uk", "b.co.uk", "r"), false);

const fakeZone = {
  "overflow.example": { rcode: 0, records: ["v=spf1 include:a.example a mx ptr exists:x.example ~all"] },
  "a.example": { rcode: 0, records: ["v=spf1 a mx include:dead1.example include:dead2.example include:dead3.example include:dead4.example include:dead5.example ~all"] },
  "clean.example": { rcode: 0, records: ["v=spf1 ip4:203.0.113.0/24 ~all"] },
  "_dmarc.overflow.example": { rcode: 0, records: ["v=DMARC1; p=none;"] }
};

const rBad = await auditDomain("overflow.example", { resolver: async (q) => fakeZone[q] || { rcode: 3, records: [] } });
assert.equal(rBad.spf_status, "FAIL");
assert.ok(rBad.spf_dns_lookups > 10);
assert.ok(rBad.spf_void_lookups >= 3);

const pfPass = await auditSpfRecord("v=spf1 include:clean.example -all", {
  resolver: async (q) => fakeZone[q] || { rcode: 3, records: [] }
});
assert.equal(pfPass.spf_status, "PASS");
assert.equal(pfPass.spf_dns_lookups, 1);

const pfFail = await auditSpfRecord("v=spf1 include:a.example a mx ptr exists:x.example ~all", {
  resolver: async (q) => fakeZone[q] || { rcode: 3, records: [] }
});
assert.equal(pfFail.spf_status, "FAIL");
assert.ok(pfFail.spf_dns_lookups > 10);

const pfPlusAll = await auditSpfRecord("v=spf1 ip4:203.0.113.0/24 +all", {
  resolver: async (q) => fakeZone[q] || { rcode: 3, records: [] }
});
assert.equal(pfPlusAll.spf_status, "FAIL");
assert.equal(pfPlusAll.dangerous_plus_all, true);

const trap = auditHeaderAlignment(
  "Return-Path: <bounces@sendgrid.net>\n" +
  "Authentication-Results: mx.google.com; dkim=pass header.i=@sendgrid.info; spf=pass smtp.mailfrom=bounces@sendgrid.net\n" +
  "From: Store <orders@lumacandle.com>\n"
);
assert.equal(trap.dmarc_overall_pass, false);
assert.equal(trap.alignment_trap_detected, true);

console.log("NPM_MXWARDEN_SPEC_TESTS_OK");
