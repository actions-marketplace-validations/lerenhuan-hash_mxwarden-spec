import { Resolver } from "node:dns/promises";

const MULTI_PART_TLDS = new Set([
  "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz", "co.jp", "ne.jp",
  "com.br", "com.mx", "com.sg", "com.hk", "co.in", "co.za", "co.il", "co.kr"
]);

export function getOrgDomain(host) {
  const labels = String(host || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "").split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const last2 = labels.slice(-2).join(".");
  return MULTI_PART_TLDS.has(last2) ? labels.slice(-3).join(".") : last2;
}

export function checkDmarcAlignment(fromDom, authDom, mode = "r") {
  const f = String(fromDom || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  const a = String(authDom || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!f || !a) return false;
  return String(mode).toLowerCase().startsWith("s") ? f === a : getOrgDomain(f) === getOrgDomain(a);
}

export async function defaultTxtResolver(qname) {
  const r = new Resolver();
  r.setServers(["1.1.1.1", "8.8.8.8"]);
  try {
    const chunks = await r.resolveTxt(qname);
    return { rcode: 0, records: chunks.map((parts) => parts.join("")) };
  } catch (err) {
    if (err && (err.code === "ENOTFOUND" || err.code === "ENODATA")) {
      return { rcode: 3, records: [] };
    }
    return { rcode: 2, records: [] };
  }
}

export async function auditDomain(domain, opts = {}) {
  const maxLookups = opts.maxLookups ?? 10;
  const requireEnforce = Boolean(opts.requireDmarcEnforce);
  const resolve = opts.resolver || defaultTxtResolver;
  const d = String(domain || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");

  const rootRes = await resolve(d);
  const spfs = (rootRes.records || []).map((t) => t.trim()).filter((t) => /^v=spf1(?:\s|$)/i.test(t));
  let lookups = 0;
  let voidLookups = 0;
  let dangerousPlusAll = false;

  async function walkSpf(rec, stack) {
    const tokens = rec.trim().split(/\s+/).slice(1);
    for (const tok of tokens) {
      const tl = tok.toLowerCase();
      if (tl === "+all" || tl === "all") {
        dangerousPlusAll = true;
        continue;
      }
      const m = tl.replace(/^[+\-~?]/, "");
      if (m.startsWith("include:")) {
        lookups += 1;
        const inc = m.slice(8).replace(/\.+$/, "");
        if (!stack.has(inc) && !inc.includes("%{") && stack.size < 12) {
          const subRes = await resolve(inc);
          if (subRes.rcode === 3 || !subRes.records.length) {
            voidLookups += 1;
          } else {
            const subSpf = subRes.records.find((x) => /^v=spf1(?:\s|$)/i.test(x.trim()));
            if (subSpf) {
              const nextStack = new Set(stack);
              nextStack.add(inc);
              await walkSpf(subSpf, nextStack);
            }
          }
        }
      } else if (tl.startsWith("redirect=")) {
        lookups += 1;
        const red = tl.split("=")[1]?.replace(/\.+$/, "") || "";
        if (red && !stack.has(red) && !red.includes("%{") && stack.size < 12) {
          const subRes = await resolve(red);
          if (subRes.rcode === 3 || !subRes.records.length) voidLookups += 1;
        }
      } else if (m === "a" || m.startsWith("a:") || m.startsWith("a/") || m.startsWith("mx") || m.startsWith("ptr") || m.startsWith("exists:")) {
        lookups += 1;
      }
    }
  }

  if (spfs.length === 1) {
    await walkSpf(spfs[0], new Set([d]));
  }

  const dmRes = await resolve(`_dmarc.${d}`);
  const dmRecs = (dmRes.records || []).map((t) => t.trim()).filter((t) => /^v=dmarc1(?:\s*;|$)/i.test(t));
  let pol = "missing";
  if (dmRecs.length > 1) {
    pol = "multiple_permerror";
  } else if (dmRecs.length === 1) {
    const mp = dmRecs[0].match(/(?:^|;)\s*p\s*=\s*([a-z]+)/i);
    pol = mp ? mp[1].toLowerCase() : "invalid";
  }

  const spfFail = spfs.length !== 1 || lookups > maxLookups || voidLookups > 2 || dangerousPlusAll;
  const dmarcFail = ["missing", "invalid", "multiple_permerror"].includes(pol) || (requireEnforce && !["quarantine", "reject"].includes(pol));

  return {
    domain: d,
    spf_present: spfs.length > 0,
    multiple_spf_permerror: spfs.length > 1,
    spf_dns_lookups: lookups,
    spf_void_lookups: voidLookups,
    spf_limit: maxLookups,
    spf_status: spfFail ? "FAIL" : lookups >= Math.max(1, maxLookups - 2) ? "WARN" : "PASS",
    dmarc_policy: pol,
    dmarc_status: dmarcFail ? "FAIL" : ["quarantine", "reject"].includes(pol) ? "PASS" : "WARN"
  };
}

export async function auditSpfRecord(rawSpf, opts = {}) {
  const maxLookups = opts.maxLookups ?? 10;
  const resolve = opts.resolver || defaultTxtResolver;
  const rec = String(rawSpf || "").trim();
  const validPrefix = /^v=spf1(?:\s|$)/i.test(rec);
  let lookups = 0;
  let voidLookups = 0;
  let dangerousPlusAll = false;

  async function walk(r, stack) {
    const tokens = r.trim().split(/\s+/).slice(1);
    for (const tok of tokens) {
      const tl = tok.toLowerCase();
      if (tl === "+all" || tl === "all") {
        dangerousPlusAll = true;
        continue;
      }
      const m = tl.replace(/^[+\-~?]/, "");
      if (m.startsWith("include:")) {
        lookups += 1;
        const inc = m.slice(8).replace(/\.+$/, "");
        if (!stack.has(inc) && !inc.includes("%{") && stack.size < 12) {
          const subRes = await resolve(inc);
          if (subRes.rcode === 3 || !subRes.records.length) {
            voidLookups += 1;
          } else {
            const subSpf = subRes.records.find((x) => /^v=spf1(?:\s|$)/i.test(x.trim()));
            if (subSpf) {
              const nextStack = new Set(stack);
              nextStack.add(inc);
              await walk(subSpf, nextStack);
            }
          }
        }
      } else if (tl.startsWith("redirect=")) {
        lookups += 1;
        const red = tl.split("=")[1]?.replace(/\.+$/, "") || "";
        if (red && !stack.has(red) && !red.includes("%{") && stack.size < 12) {
          const subRes = await resolve(red);
          if (subRes.rcode === 3 || !subRes.records.length) voidLookups += 1;
        }
      } else if (m === "a" || m.startsWith("a:") || m.startsWith("a/") || m.startsWith("mx") || m.startsWith("ptr") || m.startsWith("exists:")) {
        lookups += 1;
      }
    }
  }

  if (validPrefix) {
    await walk(rec, new Set(["<draft>"]));
  }
  const fail = !validPrefix || lookups > maxLookups || voidLookups > 2 || dangerousPlusAll;
  return {
    mode: "spf_record_preflight",
    spf_record: rec,
    valid_prefix: validPrefix,
    spf_dns_lookups: lookups,
    spf_void_lookups: voidLookups,
    spf_limit: maxLookups,
    dangerous_plus_all: dangerousPlusAll,
    spf_status: fail ? "FAIL" : lookups >= Math.max(1, maxLookups - 2) ? "WARN" : "PASS"
  };
}

export function auditHeaderAlignment(rawHeaders) {
  const unfolded = String(rawHeaders || "").replace(/\r?\n[ \t]+/g, " ");
  const fromMatch = unfolded.match(/^From:.*?([a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,}))/im);
  const rpMatch = unfolded.match(/^Return-Path:.*?([a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,}))/im);
  const fromDom = fromMatch ? fromMatch[2].toLowerCase() : "";
  let rpDom = rpMatch ? rpMatch[2].toLowerCase() : "";

  const authLines = (unfolded.match(/^Authentication-Results:.*$/gim) || []).join(" ; ");
  const spfM = authLines.match(/\bspf=(pass|fail|softfail|neutral|none|permerror|temperror)\b/i);
  const spfAuth = spfM ? spfM[1].toLowerCase() : "unknown";
  if (!rpDom) {
    const mf = authLines.match(/smtp\.mailfrom=([^\s;]+)/i);
    if (mf) {
      const clean = mf[1].replace(/^<|>$/g, "");
      rpDom = clean.includes("@") ? clean.split("@")[1].toLowerCase() : clean.toLowerCase();
    }
  }
  const dkimDoms = [];
  const dkRe = /dkim=pass[^;]*?header\.(?:i|d)=@?([^\s;]+)/gi;
  let m;
  while ((m = dkRe.exec(authLines)) !== null) {
    dkimDoms.push(m[1].toLowerCase());
  }
  const spfAligned = checkDmarcAlignment(fromDom, rpDom, "r");
  const dkimAligned = dkimDoms.some((dd) => checkDmarcAlignment(fromDom, dd, "r"));
  const dmarcPass = (spfAuth === "pass" && spfAligned) || dkimAligned;
  return {
    from_domain: fromDom,
    return_path_domain: rpDom,
    spf_auth: spfAuth,
    spf_aligned: spfAligned,
    dkim_pass_domains: dkimDoms,
    dkim_aligned: dkimAligned,
    dmarc_overall_pass: dmarcPass,
    alignment_trap_detected: !dmarcPass && (spfAuth === "pass" || dkimDoms.length > 0)
  };
}
