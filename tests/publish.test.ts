import { describe, expect, test } from "bun:test";
// eslint-disable-next-line @typescript-eslint/no-var-requires
const D = require("../docs/publish.js");

describe("provider detection", () => {
  const cases: [string[], string | null][] = [
    [["aurora.ns.cloudflare.com."], "cloudflare"],
    [["ns-1234.awsdns-12.org"], "route53"],
    [["ns-cloud-a1.googledomains.com."], "gcp"],
    [["ns1-05.azure-dns.com."], "azure"],
    [["ns1.digitalocean.com"], "digitalocean"],
    [["ns07.domaincontrol.com"], "godaddy"],
    [["ns-1and1.ui-dns.de"], "ionos"],
    [["dns1.registrar-servers.com"], "namecheap"],
    [["ns1.vercel-dns.com"], "vercel"],
    [["a.ns.example.net"], null],
  ];
  for (const [ns, id] of cases) test(`${ns[0]} -> ${id}`, () => {
    const p = D.providerFromNS(ns);
    expect(p ? p.id : null).toBe(id);
  });
});

describe("TXT handling", () => {
  test("short value is one string", () => expect(D.splitTxt("abc")).toEqual(["abc"]));
  test("300-byte value splits at 255", () => {
    const v = "security_contact=https://example.com/" + "a".repeat(263);
    const parts = D.splitTxt(v);
    expect(parts.length).toBe(2);
    expect(parts[0].length).toBe(255);
    expect(parts.join("")).toBe(v);
    expect(D.bindLine("_security.example.com", v, 300)).toMatch(/TXT  "[^"]{255}" "[^"]+"$/);
  });
  test("DoH data with chunks is joined", () => {
    expect(D.parseTxtData('"security_contact=ab" "cd"')).toBe("security_contact=abcd");
    expect(D.parseTxtData('"a\\"b"')).toBe('a"b');
  });
});

describe("zone cut", () => {
  test("authority SOA gives the zone", () => {
    expect(D.zoneFromSoa({ Status: 3, Authority: [{ name: "example.com.", type: 6, data: "x" }] })).toBe("example.com");
  });
  test("answer SOA wins", () => {
    expect(D.zoneFromSoa({ Answer: [{ name: "sub.example.com.", type: 6 }], Authority: [{ name: "example.com.", type: 6 }] })).toBe("sub.example.com");
  });
  test("relative names", () => {
    expect(D.relativeName("_security.app.example.com", "example.com")).toBe("_security.app");
    expect(D.hostBelowZone("app.example.com", "example.com")).toBe("app");
    expect(D.hostBelowZone("example.com", "example.com")).toBe("");
  });
});

describe("verify diff", () => {
  const now = Date.parse("2026-12-06T00:00:00Z");
  const exp = ["security_contact=mailto:a@b.co", "security_expires=2027-06-01T00:00:00Z"];
  test("all present", () => {
    const d = D.diffRecords(exp, [...exp, "v=spf1 -all"], now);
    expect(d.missing).toEqual([]); expect(d.extra).toEqual([]); expect(d.duplicateExpires).toBe(false);
  });
  test("duplicate and expired expiry flagged, extra listed", () => {
    const d = D.diffRecords(exp, [exp[0], exp[1], "security_expires=2026-01-01T00:00:00Z"], now);
    expect(d.duplicateExpires).toBe(true); expect(d.expired).toBe(true);
    expect(d.extra).toEqual(["security_expires=2026-01-01T00:00:00Z"]);
  });
  test("missing", () => expect(D.diffRecords(exp, [], now).missing.length).toBe(2));
});

describe("recipes", () => {
  const ctx = { owner: "_security.app.example.com", zone: "example.com",
    values: ["security_contact=mailto:sec@example.com", "security_policy=https://example.com/p,q", "security_expires=2027-06-01T00:00:00Z"] };
  test("route53 UPSERT holds every value in one record set", () => {
    const r = D.recipesFor("route53", ctx)[0].text;
    const json = JSON.parse(r.split("<<'EOF'\n")[1].split("\nEOF")[0]);
    const rrs = json.Changes[0].ResourceRecordSet;
    expect(json.Changes[0].Action).toBe("UPSERT");
    expect(rrs.Name).toBe("_security.app.example.com.");
    expect(rrs.ResourceRecords.length).toBe(3);
    expect(rrs.ResourceRecords[0].Value).toBe('"security_contact=mailto:sec@example.com"');
  });
  test("gcloud uses ; delimiter so commas survive", () => {
    expect(D.recipesFor("gcp", ctx)[0].text).toContain("^;^");
  });
  test("azure and doctl use the zone-relative name", () => {
    expect(D.recipesFor("azure", ctx)[0].text).toContain("-z example.com -n _security.app");
    expect(D.recipesFor("digitalocean", ctx)[0].text).toContain("records create example.com --record-type TXT --record-name _security.app");
  });
  test("cloudflare api body is valid JSON with quoted content", () => {
    const t = D.recipesFor("cloudflare", ctx)[0].text;
    const body = JSON.parse(t.split("--data '")[1].split("'")[0]);
    expect(body).toEqual({ type: "TXT", name: "_security.app.example.com", content: '"security_contact=mailto:sec@example.com"', ttl: 3600 });
  });
  test("single quote in a value is shell-escaped", () => {
    const t = D.recipesFor("digitalocean", { ...ctx, values: ["security_policy=https://x.co/it's"] })[0].text;
    expect(t).toContain("'security_policy=https://x.co/it'\\''s'");
  });
  test("unknown provider has no recipes", () => expect(D.recipesFor("godaddy", ctx)).toEqual([]));
  test("domain connect groups", () => {
    expect(D.dcGroups(1, false)).toBe("c1,e");
    expect(D.dcGroups(3, true)).toBe("c1,c2,c3,p,e");
  });
});

describe("sign-in deploys", () => {
  const ctx = { domain: "app.example.com", zone: "example.com", owner: "_security.app.example.com",
    contacts: ["mailto:sec@example.com", "https://example.com/r"], policy: "https://example.com/p", expires: "2027-06-01T00:00:00Z" };
  test("aws stack name is a legal stack name", () => {
    expect(D.awsStackName("App.Example.com")).toBe("dnssecuritytxt-app-example-com");
    expect(D.awsStackName("a".repeat(200) + ".com").length).toBe(128);
  });
  test("aws link carries every template parameter", () => {
    const link = D.awsLaunchUrl("https://b.s3.amazonaws.com/t.json", ctx);
    expect(link.startsWith("https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create/review?")).toBe(true);
    const u = { searchParams: new URLSearchParams(link.split("#/stacks/create/review?")[1]) };
    expect(u.searchParams.get("templateURL")).toBe("https://b.s3.amazonaws.com/t.json");
    expect(u.searchParams.get("param_HostedZoneName")).toBe("example.com.");
    expect(u.searchParams.get("param_RecordName")).toBe("_security.app.example.com.");
    expect(u.searchParams.get("param_Contact2")).toBe("https://example.com/r");
    expect(u.searchParams.get("param_Contact3")).toBe("");
    expect(u.searchParams.get("param_Expires")).toBe("2027-06-01T00:00:00Z");
  });
  test("aws link param names match the template", async () => {
    const t = await Bun.file(import.meta.dir + "/../dc/aws/dnssecuritytxt-route53.template.json").json();
    const u = D.awsLaunchUrl("x", ctx);
    const names = [...u.matchAll(/param_([A-Za-z0-9]+)=/g)].map((m) => m[1]).sort();
    expect(names).toEqual(Object.keys(t.Parameters).sort());
  });
  test("aws template patterns accept what the page sends and reject quotes", async () => {
    const t = await Bun.file(import.meta.dir + "/../dc/aws/dnssecuritytxt-route53.template.json").json();
    const P = t.Parameters;
    const ok = (k: string, v: string) => new RegExp(P[k].AllowedPattern).test(v);
    expect(ok("HostedZoneName", "example.com.")).toBe(true);
    expect(ok("RecordName", "_security.app.example.com.")).toBe(true);
    expect(ok("Contact1", "mailto:sec@example.com")).toBe(true);
    expect(ok("Contact1", 'mailto:a@b.co" x')).toBe(false);
    expect(ok("Contact2", "")).toBe(true);
    expect(ok("Policy", "http://x.co")).toBe(false);
    expect(ok("Expires", "2027-06-01T00:00:00Z")).toBe(true);
  });
  test("deploy plan replaces only security_ values", () => {
    const p = D.deployPlan(["security_contact=mailto:a@b.co", "security_expires=2027-06-01T00:00:00Z"],
      ["security_contact=mailto:a@b.co", "security_expires=2027-01-01T00:00:00Z", "v=spf1 -all"]);
    expect(p).toEqual({ add: ["security_expires=2027-06-01T00:00:00Z"], remove: ["security_expires=2027-01-01T00:00:00Z"], keep: ["security_contact=mailto:a@b.co"] });
  });
  test("PKCE challenge is the RFC 7636 test vector", async () => {
    expect(await D.pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });
  test("cloudflare authorize URL", () => {
    const u = new URL(D.cfAuthorizeUrl({ authorize: "https://dash.cloudflare.com/oauth2/auth", clientId: "cid", redirect: "https://dnssecuritytxt.org/cf-return.html", scopes: "zone.read dns.read dns.write", state: "st", challenge: "ch" }));
    expect(u.searchParams.get("code_challenge_method")).toBe("S256");
    expect(u.searchParams.get("scope")).toBe("zone.read dns.read dns.write");
    expect(u.searchParams.get("response_type")).toBe("code");
  });
});

describe("google cloud dns and azure", () => {
  const desired = ["security_contact=mailto:sec@example.com", "security_expires=2027-06-01T00:00:00Z"];
  test("merge keeps other TXT and replaces the security_ set", () => {
    expect(D.mergeTxt(["google-site-verification=x", "security_expires=2027-01-01T00:00:00Z"], desired))
      .toEqual(["google-site-verification=x", ...desired]);
  });
  test("gcp change deletes the set exactly as read and adds the merged set", () => {
    const ex = { kind: "dns#resourceRecordSet", name: "_security.example.com.", type: "TXT", ttl: 300, rrdatas: ['"security_expires=2027-01-01T00:00:00Z"', '"v=other"'] };
    const ch = D.gcpChange("_security.example.com.", ex, desired);
    expect(ch.deletions).toEqual([ex]);
    expect(ch.additions[0]).toEqual({ name: "_security.example.com.", type: "TXT", ttl: 300,
      rrdatas: ['"v=other"', '"security_contact=mailto:sec@example.com"', '"security_expires=2027-06-01T00:00:00Z"'] });
  });
  test("gcp change on a new name has no deletions", () => {
    const ch = D.gcpChange("_security.example.com.", null, desired);
    expect(ch.deletions).toEqual([]);
    expect(ch.additions[0].ttl).toBe(3600);
  });
  test("long gcp value is split into 255-byte strings", () => {
    const v = "security_contact=https://example.com/" + "a".repeat(260);
    expect(D.gcpChange("n.", null, [v]).additions[0].rrdatas[0].split('" "').length).toBe(2);
  });
  test("azure body merges, keeps TTL and metadata, chunks values", () => {
    const ex = { properties: { TTL: 600, metadata: { owner: "x" }, TXTRecords: [{ value: ["security_expires=2027-01-01T00:00:00Z"] }, { value: ["ms=abc"] }] } };
    const b = D.azRecordBody(ex, desired);
    expect(b.properties.TTL).toBe(600);
    expect(b.properties.metadata).toEqual({ owner: "x" });
    expect(b.properties.TXTRecords).toEqual([{ value: ["ms=abc"] }, { value: [desired[0]] }, { value: [desired[1]] }]);
    expect(D.azExisting(ex)).toEqual(["security_expires=2027-01-01T00:00:00Z", "ms=abc"]);
    expect(D.azRecordBody(null, desired).properties.TTL).toBe(3600);
  });
  test("sign-in URLs ask only for DNS access", () => {
    const g = new URL(D.gcpAuthorizeUrl({ clientId: "c", redirect: "https://dnssecuritytxt.org/oauth-return.html", state: "s" }));
    expect(g.searchParams.get("scope")).toBe("https://www.googleapis.com/auth/ndev.clouddns.readwrite");
    expect(g.searchParams.get("response_type")).toBe("token");
    const a = new URL(D.azAuthorizeUrl({ clientId: "c", redirect: "https://dnssecuritytxt.org/oauth-return.html", state: "s", challenge: "ch" }));
    expect(a.searchParams.get("scope")).toBe("https://management.azure.com/user_impersonation");
    expect(a.searchParams.get("code_challenge_method")).toBe("S256");
  });
});
