// dnssecuritytxt Domain Connect signer (Cloudflare Worker).
// GET  /dc/check?domain=<zone>  -> { supported, providerName }
// POST /dc/sign  {domain, host, contacts[], policy, expires} -> { url }
// Stateless. Logs nothing about the request beyond the outcome.
import { PROVIDER_ID, SERVICE_ID, applyBase, applyQuery, check, importPrivateKey, isHostname, signedUrl } from "./lib";
import { CF_SCOPES, cfApply, type ApplyBody } from "./cf";

interface Env {
  DC_PRIVATE_KEY: string;            // PKCS#8 PEM, set with a Worker secret
  CF_CLIENT_ID?: string;             // Cloudflare OAuth public client (PKCE, no secret)
  CF_REDIRECT_URIS?: string;         // comma list; must match the client's registered redirect URLs
  ALLOWED_ORIGINS?: string;          // comma list; default https://dnssecuritytxt.org
  RATE_LIMITER?: { limit(o: { key: string }): Promise<{ success: boolean }> };
}
interface Settings { providerId?: string; providerDisplayName?: string; providerName?: string; urlSyncUX?: string; urlAPI?: string }

let keyCache: Promise<CryptoKey> | null = null;

function cors(origin: string | null, env: Env): Record<string, string> {
  const allowed = (env.ALLOWED_ORIGINS || "https://dnssecuritytxt.org").split(",").map((s) => s.trim());
  const h: Record<string, string> = { "vary": "origin" };
  if (origin && allowed.includes(origin)) {
    h["access-control-allow-origin"] = origin;
    h["access-control-allow-methods"] = "GET, POST, OPTIONS";
    h["access-control-allow-headers"] = "content-type";
    h["access-control-max-age"] = "86400";
  }
  return h;
}
function json(data: unknown, status: number, h: Record<string, string>): Response {
  return new Response(JSON.stringify(data), { status, headers: { ...h, "content-type": "application/json", "cache-control": "no-store" } });
}

async function txt(name: string): Promise<string[]> {
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, { headers: { accept: "application/dns-json" } });
  if (!r.ok) return [];
  const j = (await r.json()) as { Answer?: { type: number; data: string }[] };
  return (j.Answer || []).filter((a) => a.type === 16).map((a) => a.data.replace(/^"|"$/g, "").replace(/" "/g, ""));
}

// Domain Connect discovery: _domainconnect TXT -> settings JSON.
async function discover(zone: string): Promise<Settings | null> {
  const [api] = await txt(`_domainconnect.${zone}`);
  if (!api || !/^[a-z0-9.-]+(\/[A-Za-z0-9._~\/-]*)?$/i.test(api)) return null;
  const r = await fetch(`https://${api}/v2/${encodeURIComponent(zone)}/settings`, { headers: { accept: "application/json" } });
  if (!r.ok) return null;
  return (await r.json()) as Settings;
}
async function templateSupported(s: Settings): Promise<boolean> {
  if (!s.urlAPI) return false;
  const r = await fetch(`${s.urlAPI.replace(/\/$/, "")}/v2/domainTemplates/providers/${PROVIDER_ID}/services/${SERVICE_ID}`);
  return r.ok;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const h = cors(req.headers.get("origin"), env);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: h });

    if (env.RATE_LIMITER) {
      const ip = req.headers.get("cf-connecting-ip") || "unknown";
      const { success } = await env.RATE_LIMITER.limit({ key: ip });
      if (!success) return json({ error: "Too many requests. Try again in a minute." }, 429, h);
    }

    if (req.method === "GET" && url.pathname === "/dc/check") {
      const zone = (url.searchParams.get("domain") || "").toLowerCase();
      if (!isHostname(zone)) return json({ error: "Bad domain." }, 400, h);
      const s = await discover(zone);
      if (!s || !s.urlSyncUX) return json({ supported: false }, 200, h);
      const supported = await templateSupported(s);
      return json({ supported, providerName: s.providerDisplayName || s.providerName || null }, 200, h);
    }

    if (req.method === "POST" && url.pathname === "/dc/sign") {
      let body: unknown;
      try { body = await req.json(); } catch { return json({ error: "Bad request." }, 400, h); }
      const c = check(body, Date.now());
      if (!c.ok) return json({ error: c.error }, 400, h);
      const s = await discover(c.req.domain);
      if (!s || !s.urlSyncUX) return json({ error: "Your DNS provider doesn't support one-click setup." }, 422, h);
      if (!keyCache) keyCache = importPrivateKey(env.DC_PRIVATE_KEY);
      const url2 = await signedUrl(applyBase(s.urlSyncUX), applyQuery(c.req), await keyCache);
      console.log(JSON.stringify({ event: "signed", provider: s.providerId || "unknown" }));
      return json({ url: url2 }, 200, h);
    }

    if (req.method === "GET" && url.pathname === "/cf/config") {
      return json({ clientId: env.CF_CLIENT_ID || null, scopes: CF_SCOPES, authorize: "https://dash.cloudflare.com/oauth2/auth" }, 200, h);
    }

    if (req.method === "POST" && url.pathname === "/cf/apply") {
      let body: ApplyBody;
      try { body = (await req.json()) as ApplyBody; } catch { return json({ error: "Bad request." }, 400, h); }
      const r = await cfApply(body, env, Date.now());
      console.log(JSON.stringify({ event: "cf-apply", ok: r.ok, status: r.ok ? 200 : r.status }));
      return r.ok ? json(r, 200, h) : json({ error: r.error }, r.status, h);
    }

    return json({ error: "Not found." }, 404, h);
  },
};
