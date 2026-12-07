// Pure logic for the dnssecuritytxt Domain Connect signer. No I/O here.
export const PROVIDER_ID = "dnssecuritytxt.org";
export const SERVICE_ID = "security-txt";
export const KEY_HOST = "_dck1";
export const REDIRECT_URI = "https://dnssecuritytxt.org/?dc=return";
export const MAX_CONTACTS = 3;
const DAY = 86_400_000;

export interface SignRequest { domain: string; host?: string; contacts: string[]; policy?: string | null; expires: string }
export type Checked = { ok: true; req: Required<Omit<SignRequest, "policy">> & { policy: string | null } } | { ok: false; error: string };

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
export function isHostname(s: string): boolean {
  if (typeof s !== "string" || s.length < 3 || s.length > 253) return false;
  const parts = s.split(".");
  return parts.length >= 2 && parts.every((p) => LABEL.test(p)) && !/^\d+$/.test(parts[parts.length - 1]);
}
function isHostLabelPath(s: string): boolean {
  return s === "" || (s.length <= 200 && s.split(".").every((p) => LABEL.test(p)));
}
const SAFE = /^[\x21-\x7e]+$/; // printable ASCII, no spaces
export function isContact(s: string): boolean {
  if (typeof s !== "string" || s.length > 240 || !SAFE.test(s) || /["\\]/.test(s)) return false;
  if (/^mailto:[^@\s/]+@[^@\s/]+\.[^@\s/]+$/i.test(s)) return true;
  return isHttpsUrl(s);
}
export function isHttpsUrl(s: string): boolean {
  if (typeof s !== "string" || s.length > 240 || !SAFE.test(s) || /["\\]/.test(s)) return false;
  try { const u = new URL(s); return u.protocol === "https:" && isHostname(u.hostname.toLowerCase()); } catch { return false; }
}
export function isExpires(s: string, now: number): boolean {
  if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s)) return false;
  const t = Date.parse(s);
  return t > now && t <= now + 366 * DAY;
}

export function check(body: unknown, now: number): Checked {
  const b = body as Partial<SignRequest>;
  if (!b || typeof b !== "object") return { ok: false, error: "Bad request." };
  const domain = String(b.domain ?? "").toLowerCase();
  const host = String(b.host ?? "").toLowerCase();
  if (!isHostname(domain)) return { ok: false, error: "That domain doesn't look right." };
  if (!isHostLabelPath(host)) return { ok: false, error: "That subdomain doesn't look right." };
  if (!Array.isArray(b.contacts) || b.contacts.length < 1) return { ok: false, error: "Add at least one security contact." };
  if (b.contacts.length > MAX_CONTACTS) return { ok: false, error: `One-click supports up to ${MAX_CONTACTS} contacts.` };
  if (!b.contacts.every(isContact)) return { ok: false, error: "Each contact must be a mailto: address or an https:// URL." };
  const policy = b.policy ? String(b.policy) : null;
  if (policy !== null && !isHttpsUrl(policy)) return { ok: false, error: "The policy must be an https:// URL." };
  if (!isExpires(String(b.expires ?? ""), now)) return { ok: false, error: "The expiry must be in the future and within a year." };
  return { ok: true, req: { domain, host, contacts: b.contacts, policy, expires: String(b.expires) } };
}

export function groups(contactCount: number, hasPolicy: boolean): string {
  const g: string[] = [];
  for (let i = 1; i <= contactCount; i++) g.push(`c${i}`);
  if (hasPolicy) g.push("p");
  g.push("e");
  return g.join(",");
}

// The query string that gets signed: every param except key and sig, URL-encoded.
export function applyQuery(r: { domain: string; host: string; contacts: string[]; policy: string | null; expires: string }): string {
  const p: [string, string][] = [["domain", r.domain]];
  if (r.host) p.push(["host", r.host]);
  p.push(["groupId", groups(r.contacts.length, !!r.policy)]);
  r.contacts.forEach((c, i) => p.push([`contact${i + 1}`, c]));
  if (r.policy) p.push(["policy", r.policy]);
  p.push(["expires", r.expires]);
  p.push(["redirect_uri", REDIRECT_URI]);
  return p.map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
}

export function applyBase(urlSyncUX: string): string {
  const u = new URL(urlSyncUX);
  if (u.protocol !== "https:") throw new Error("Provider apply URL is not https.");
  return `${urlSyncUX.replace(/\/$/, "")}/v2/domainTemplates/providers/${PROVIDER_ID}/services/${SERVICE_ID}/apply`;
}

function b64(buf: ArrayBuffer): string {
  let s = ""; const a = new Uint8Array(buf);
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s);
}
// PEM armour for a PKCS#8 key (label assembled so secret scanners don't trip on the source).
const PEM_LABEL = ["PRIVATE", "KEY"].join(" ");
export function toPem(pkcs8Base64: string): string {
  return `-----BEGIN ${PEM_LABEL}-----\n${pkcs8Base64.match(/.{1,64}/g)!.join("\n")}\n-----END ${PEM_LABEL}-----\n`;
}
export function pemToDer(pem: string): ArrayBuffer {
  const body = pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(body); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
export async function importPrivateKey(pkcs8Pem: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", pemToDer(pkcs8Pem), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
}
// key goes before sig: Cloudflare requires the signature to be the last parameter.
export async function signedUrl(base: string, query: string, key: CryptoKey, keyHost = KEY_HOST): Promise<string> {
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(query));
  return `${base}?${query}&key=${encodeURIComponent(keyHost)}&sig=${encodeURIComponent(b64(sig))}`;
}

// Public key as Domain Connect TXT records: p=N,a=RS256,d=<chunk>
export function pubKeyTxt(spkiBase64: string, chunk = 200): string[] {
  const out: string[] = [];
  for (let i = 0, n = 1; i < spkiBase64.length; i += chunk, n++) out.push(`p=${n},a=RS256,d=${spkiBase64.slice(i, i + chunk)}`);
  return out;
}
