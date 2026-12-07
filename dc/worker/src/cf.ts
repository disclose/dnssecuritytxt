// Cloudflare OAuth deploy: exchange the visitor's code for a short-lived token,
// write ONLY _security TXT records in the zone they named, revoke the token.
// The token lives in memory for this one request; it is never stored or logged.
import { check } from "./lib";

export const CF_TOKEN_URL = "https://dash.cloudflare.com/oauth2/token";
export const CF_REVOKE_URL = "https://dash.cloudflare.com/oauth2/revoke";
export const CF_API = "https://api.cloudflare.com/client/v4";
export const CF_SCOPES = "zone.read dns.read dns.write";

type Fetch = typeof fetch;
export interface CfEnv { CF_CLIENT_ID?: string; CF_REDIRECT_URIS?: string }
export interface Existing { id: string; value: string }
export interface Plan { add: string[]; remove: Existing[]; keep: string[] }

// TXT content as Cloudflare stores it: quoted 255-byte chunks.
export function quoteChunks(value: string): string {
  const enc = new TextEncoder();
  const out: string[] = []; let cur = "";
  for (const ch of value) {
    if (enc.encode(cur + ch).length > 255) { out.push(cur); cur = ""; }
    cur += ch;
  }
  out.push(cur);
  return out.map((c) => `"${c.replace(/(["\\])/g, "\\$1")}"`).join(" ");
}
export function unquote(content: string): string {
  const parts = [...content.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, "$1"));
  return parts.length ? parts.join("") : content;
}

// Replace the security_* set: add what's missing, remove security_* values not wanted,
// never touch other TXT values at the name.
export function planChanges(existing: Existing[], desired: string[]): Plan {
  const have = new Set(existing.map((e) => e.value));
  const want = new Set(desired);
  return {
    add: desired.filter((v) => !have.has(v)),
    remove: existing.filter((e) => /^security_/.test(e.value) && !want.has(e.value)),
    keep: desired.filter((v) => have.has(v)),
  };
}

export function desiredValues(r: { contacts: string[]; policy: string | null; expires: string }): string[] {
  return [...r.contacts.map((c) => `security_contact=${c}`), ...(r.policy ? [`security_policy=${r.policy}`] : []), `security_expires=${r.expires}`];
}

export interface ApplyBody { code: string; code_verifier: string; redirect_uri: string; domain: string; host?: string; contacts: string[]; policy?: string | null; expires: string }
export type ApplyResult = { ok: true; zone: string; name: string; added: string[]; removed: string[]; kept: string[]; revoked: boolean } | { ok: false; status: number; error: string };

export async function cfApply(body: ApplyBody, env: CfEnv, now: number, f: Fetch = fetch): Promise<ApplyResult> {
  if (!env.CF_CLIENT_ID) return { ok: false, status: 503, error: "Cloudflare deploy isn't set up yet." };
  const allowed = (env.CF_REDIRECT_URIS || "https://dnssecuritytxt.org/cf-return.html").split(",").map((s) => s.trim());
  if (!allowed.includes(body.redirect_uri)) return { ok: false, status: 400, error: "Bad redirect." };
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(body.code_verifier || "")) return { ok: false, status: 400, error: "Bad sign-in state. Start again." };
  if (typeof body.code !== "string" || body.code.length < 8 || body.code.length > 2048) return { ok: false, status: 400, error: "Bad sign-in code. Start again." };
  const c = check({ domain: body.domain, host: body.host, contacts: body.contacts, policy: body.policy, expires: body.expires }, now);
  if (!c.ok) return { ok: false, status: 400, error: c.error };
  const zone = c.req.domain;
  const name = `_security.${c.req.host ? c.req.host + "." : ""}${zone}`;

  // 1. code -> token (public client, PKCE, no secret)
  const tr = await f(CF_TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: body.code, redirect_uri: body.redirect_uri, client_id: env.CF_CLIENT_ID, code_verifier: body.code_verifier }),
  });
  if (!tr.ok) return { ok: false, status: 401, error: "Cloudflare didn't accept the sign-in. Start again." };
  const token = ((await tr.json()) as { access_token?: string }).access_token;
  if (!token) return { ok: false, status: 401, error: "Cloudflare didn't return access. Start again." };
  const result = await writeRecords(token, zone, name, desiredValues(c.req), f);
  // 5. give the access back, whatever happened
  let revoked = false;
  try {
    const rv = await f(CF_REVOKE_URL, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token, client_id: env.CF_CLIENT_ID }) });
    revoked = rv.ok;
  } catch { revoked = false; }
  return result.ok ? { ...result, revoked } : result;
}

async function writeRecords(token: string, zone: string, name: string, desired: string[], f: Fetch): Promise<ApplyResult> {
  const auth = { Authorization: `Bearer ${token}` };
  {
    // 2. the zone the visitor named, and only that zone
    const zr = await f(`${CF_API}/zones?name=${encodeURIComponent(zone)}`, { headers: auth });
    const zj = (await zr.json()) as { success: boolean; result?: { id: string; name: string }[] };
    const zones = (zj.result || []).filter((z) => z.name === zone);
    if (!zj.success || zones.length !== 1) return { ok: false, status: 404, error: `The Cloudflare account you approved doesn't hold the ${zone} zone.` };
    const zid = zones[0].id;
    // 3. existing TXT at exactly _security.<domain>
    const lr = await f(`${CF_API}/zones/${zid}/dns_records?type=TXT&name.exact=${encodeURIComponent(name)}&per_page=100`, { headers: auth });
    const lj = (await lr.json()) as { success: boolean; result?: { id: string; name: string; type: string; content: string }[] };
    if (!lj.success) return { ok: false, status: 502, error: "Couldn't read your current records." };
    const existing = (lj.result || []).filter((r) => r.type === "TXT" && r.name === name).map((r) => ({ id: r.id, value: unquote(r.content) }));
    const plan = planChanges(existing, desired);
    // 4. write: add first, then remove, so the name is never empty
    for (const v of plan.add) {
      const r = await f(`${CF_API}/zones/${zid}/dns_records`, { method: "POST", headers: { ...auth, "content-type": "application/json" }, body: JSON.stringify({ type: "TXT", name, content: quoteChunks(v), ttl: 3600, comment: "dnssecuritytxt.org" }) });
      if (!r.ok) return { ok: false, status: 502, error: `Cloudflare refused a record (${r.status}). Nothing after it was changed.` };
    }
    for (const e of plan.remove) {
      const r = await f(`${CF_API}/zones/${zid}/dns_records/${e.id}`, { method: "DELETE", headers: auth });
      if (!r.ok) return { ok: false, status: 502, error: `Added your records, but couldn't remove an old one (${e.value}).` };
    }
    return { ok: true, zone, name, added: plan.add, removed: plan.remove.map((e) => e.value), kept: plan.keep, revoked: false };
  }
}
