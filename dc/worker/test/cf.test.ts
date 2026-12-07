import { describe, expect, test } from "bun:test";
import { cfApply, planChanges, quoteChunks, unquote } from "../src/cf";

const now = Date.parse("2026-12-07T00:00:00Z");
const env = { CF_CLIENT_ID: "client-123", CF_REDIRECT_URIS: "https://dnssecuritytxt.org/cf-return.html" };
const body = {
  code: "auth-code-abcdef", code_verifier: "v".repeat(64), redirect_uri: "https://dnssecuritytxt.org/cf-return.html",
  domain: "example.com", host: "", contacts: ["mailto:sec@example.com"], policy: null, expires: "2027-06-01T00:00:00Z",
};

// Fake Cloudflare: one zone, existing TXT records at _security.example.com.
function fakeCf(existing: { id: string; name: string; content: string }[], opts: { zones?: string[]; tokenOk?: boolean } = {}) {
  const calls: { method: string; url: string; body?: string; auth?: string | null }[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input), method = init?.method || "GET";
    const auth = new Headers(init?.headers).get("authorization");
    calls.push({ method, url, body: typeof init?.body === "string" ? init.body : init?.body?.toString(), auth });
    const j = (d: unknown, s = 200) => new Response(JSON.stringify(d), { status: s });
    if (url.endsWith("/oauth2/token")) return opts.tokenOk === false ? j({ error: "invalid_grant" }, 400) : j({ access_token: "tok-secret", token_type: "bearer" });
    if (url.endsWith("/oauth2/revoke")) return new Response(null, { status: 200 });
    if (url.includes("/zones?name=")) return j({ success: true, result: (opts.zones ?? ["example.com"]).map((n) => ({ id: "z1", name: n })) });
    if (url.includes("/dns_records?")) return j({ success: true, result: existing.map((e) => ({ ...e, type: "TXT" })) });
    if (method === "POST" && url.endsWith("/dns_records")) return j({ success: true, result: { id: "new" } });
    if (method === "DELETE") return j({ success: true });
    return j({ success: false }, 404);
  }) as typeof fetch;
  return { f, calls };
}

describe("helpers", () => {
  test("quote and unquote round trip, split at 255", () => {
    const v = "security_contact=https://example.com/" + "a".repeat(260);
    const q = quoteChunks(v);
    expect(q.split('" "').length).toBe(2);
    expect(unquote(q)).toBe(v);
    expect(unquote("security_expires=2027-01-01T00:00:00Z")).toBe("security_expires=2027-01-01T00:00:00Z");
  });
  test("plan replaces only security_ values", () => {
    const p = planChanges([{ id: "a", value: "security_expires=2027-01-01T00:00:00Z" }, { id: "b", value: "v=spf1 -all" }, { id: "c", value: "security_contact=mailto:sec@example.com" }],
      ["security_contact=mailto:sec@example.com", "security_expires=2027-06-01T00:00:00Z"]);
    expect(p.add).toEqual(["security_expires=2027-06-01T00:00:00Z"]);
    expect(p.remove.map((r) => r.id)).toEqual(["a"]);
    expect(p.keep).toEqual(["security_contact=mailto:sec@example.com"]);
  });
});

describe("cfApply", () => {
  test("renewal: adds the new expiry, removes the old one, keeps the contact, revokes", async () => {
    const { f, calls } = fakeCf([
      { id: "old", name: "_security.example.com", content: '"security_expires=2027-01-01T00:00:00Z"' },
      { id: "keep", name: "_security.example.com", content: '"security_contact=mailto:sec@example.com"' },
      { id: "other", name: "_security.example.com", content: '"some-verification=xyz"' },
    ]);
    const r = await cfApply(body, env, now, f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.added).toEqual(["security_expires=2027-06-01T00:00:00Z"]);
    expect(r.removed).toEqual(["security_expires=2027-01-01T00:00:00Z"]);
    expect(r.revoked).toBe(true);
    const deletes = calls.filter((c) => c.method === "DELETE");
    expect(deletes.map((c) => c.url.split("/").pop())).toEqual(["old"]);
    const post = calls.find((c) => c.method === "POST" && c.url.endsWith("/dns_records"))!;
    expect(JSON.parse(post.body!)).toMatchObject({ type: "TXT", name: "_security.example.com", content: '"security_expires=2027-06-01T00:00:00Z"' });
    // add happens before remove, and revoke is the last call
    expect(calls.findIndex((c) => c.method === "POST" && c.url.endsWith("/dns_records"))).toBeLessThan(calls.findIndex((c) => c.method === "DELETE"));
    expect(calls[calls.length - 1].url).toContain("/oauth2/revoke");
  });
  test("subdomain host writes at _security.app.example.com", async () => {
    const { f, calls } = fakeCf([]);
    const r = await cfApply({ ...body, host: "app" }, env, now, f);
    expect(r.ok).toBe(true);
    const post = calls.find((c) => c.method === "POST" && c.url.endsWith("/dns_records"))!;
    expect(JSON.parse(post.body!).name).toBe("_security.app.example.com");
    expect(calls.find((c) => c.url.includes("/dns_records?"))!.url).toContain("name.exact=_security.app.example.com");
  });
  test("refuses an unregistered redirect", async () => {
    const { f, calls } = fakeCf([]);
    const r = await cfApply({ ...body, redirect_uri: "https://evil.example/cb" }, env, now, f);
    expect(r.ok).toBe(false);
    expect(calls.length).toBe(0);
  });
  test("refuses bad record values before any call", async () => {
    const { f, calls } = fakeCf([]);
    const r = await cfApply({ ...body, contacts: ['mailto:a@b.co" x'] }, env, now, f);
    expect(r.ok).toBe(false);
    expect(calls.length).toBe(0);
  });
  test("zone not in the approved account: no writes, still revokes", async () => {
    const { f, calls } = fakeCf([], { zones: [] });
    const r = await cfApply(body, env, now, f);
    expect(r.ok).toBe(false);
    expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/dns_records"))).toBe(false);
    expect(calls[calls.length - 1].url).toContain("/oauth2/revoke");
  });
  test("bad code: stops at the token exchange", async () => {
    const { f, calls } = fakeCf([], { tokenOk: false });
    const r = await cfApply(body, env, now, f);
    expect(r.ok).toBe(false);
    expect(calls.length).toBe(1);
  });
  test("not configured: 503 and no calls", async () => {
    const { f, calls } = fakeCf([]);
    const r = await cfApply(body, {}, now, f);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(503);
    expect(calls.length).toBe(0);
  });
  test("the token never appears in the result", async () => {
    const { f } = fakeCf([]);
    const r = await cfApply(body, env, now, f);
    expect(JSON.stringify(r)).not.toContain("tok-secret");
  });
});
