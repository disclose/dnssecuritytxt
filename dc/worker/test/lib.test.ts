import { describe, expect, test } from "bun:test";
import { applyBase, applyQuery, check, groups, importPrivateKey, isContact, pubKeyTxt, signedUrl, toPem } from "../src/lib";

const now = Date.parse("2026-12-06T00:00:00Z");
const good = { domain: "example.com", host: "app", contacts: ["mailto:sec@example.com", "https://example.com/report"], policy: "https://example.com/policy", expires: "2027-06-01T00:00:00Z" };

describe("check", () => {
  test("accepts a good request", () => expect(check(good, now).ok).toBe(true));
  const bad: [string, object][] = [
    ["bad domain", { ...good, domain: "not a domain" }],
    ["ip domain", { ...good, domain: "10.0.0.1" }],
    ["no contacts", { ...good, contacts: [] }],
    ["4 contacts", { ...good, contacts: ["mailto:a@b.co", "mailto:c@b.co", "mailto:d@b.co", "mailto:e@b.co"] }],
    ["http contact", { ...good, contacts: ["http://example.com/r"] }],
    ["javascript contact", { ...good, contacts: ["javascript:alert(1)"] }],
    ["quote injection", { ...good, contacts: ['mailto:a@b.co" evil'] }],
    ["http policy", { ...good, policy: "http://x.co" }],
    ["past expiry", { ...good, expires: "2026-01-01T00:00:00Z" }],
    ["expiry over a year", { ...good, expires: "2028-01-01T00:00:00Z" }],
    ["bad host", { ...good, host: "-bad" }],
  ];
  for (const [name, b] of bad) test(`rejects ${name}`, () => expect(check(b, now).ok).toBe(false));
  test("contact forms", () => {
    expect(isContact("mailto:security@example.com")).toBe(true);
    expect(isContact("https://example.com/.well-known/security.txt")).toBe(true);
    expect(isContact("ftp://x.co")).toBe(false);
  });
});

describe("apply URL", () => {
  test("groups", () => { expect(groups(2, true)).toBe("c1,c2,p,e"); expect(groups(1, false)).toBe("c1,e"); });
  test("query order and encoding", () => {
    const c = check(good, now); if (!c.ok) throw new Error();
    expect(applyQuery(c.req)).toBe("domain=example.com&host=app&groupId=c1%2Cc2%2Cp%2Ce&contact1=mailto%3Asec%40example.com&contact2=https%3A%2F%2Fexample.com%2Freport&policy=https%3A%2F%2Fexample.com%2Fpolicy&expires=2027-06-01T00%3A00%3A00Z&redirect_uri=https%3A%2F%2Fdnssecuritytxt.org%2F%3Fdc%3Dreturn");
  });
  test("apex omits host", () => {
    const c = check({ ...good, host: "" }, now); if (!c.ok) throw new Error();
    expect(applyQuery(c.req).startsWith("domain=example.com&groupId=")).toBe(true);
  });
  test("base URL", () => expect(applyBase("https://dash.cloudflare.com/domainconnect")).toBe("https://dash.cloudflare.com/domainconnect/v2/domainTemplates/providers/dnssecuritytxt.org/services/security-txt/apply"));
  test("non-https base refused", () => expect(() => applyBase("http://x.co")).toThrow());
});

describe("signing", () => {
  test("signature verifies over the query string, key then sig last, public key reassembles from TXT", async () => {
    const kp = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", kp.privateKey)).toString("base64");
    const key = await importPrivateKey(toPem(pkcs8));
    const c = check(good, now); if (!c.ok) throw new Error();
    const q = applyQuery(c.req);
    const url = await signedUrl("https://dash.cloudflare.com/domainconnect/v2/x/apply", q, key);
    const qs = url.split("?")[1];
    expect(qs.startsWith(q + "&key=_dck1&sig=")).toBe(true);
    const sig = Buffer.from(decodeURIComponent(qs.split("&sig=")[1]), "base64");
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", kp.publicKey, sig, new TextEncoder().encode(q))).toBe(true);
    const spki = Buffer.from(await crypto.subtle.exportKey("spki", kp.publicKey)).toString("base64");
    const recs = pubKeyTxt(spki);
    expect(recs.length).toBeGreaterThan(1);
    expect(recs[0].startsWith("p=1,a=RS256,d=")).toBe(true);
    expect(recs.map((r) => r.split(",d=")[1]).join("")).toBe(spki);
  });
});
