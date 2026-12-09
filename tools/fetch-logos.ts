// Fetch one logo per "In the wild" organization from logo.dev and store our own copy in docs/logos/.
//
//   LOGO_DEV_SECRET=sk_... bun tools/fetch-logos.ts            fetch logos that are not in docs/logos/ yet
//   LOGO_DEV_SECRET=sk_... bun tools/fetch-logos.ts --refresh  fetch all of them again
//
// The domains are read from the adopter rows in docs/index.html (<div class="org">domain</div>), so the
// list of logos always matches the page. Self-hosting follows logo.dev's documented route: GET
// /v2/brands/logo with the secret key returns a short-lived download url, and we keep the file, never
// the url. Nothing is hot-linked, so the page loads no third-party asset. The page credits Logo.dev.
// The key comes from the environment only; it is never written to this repo.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "fs";
import { join } from "path";

const ROOT = join(import.meta.dir, "..");
const OUT = join(ROOT, "docs", "logos");
const SIZE = 192; // shown at 56px, so 192px covers 3x screens
const key = process.env.LOGO_DEV_SECRET ?? "";
if (!key.startsWith("sk_")) { console.error("LOGO_DEV_SECRET (sk_...) is not set"); process.exit(1); }

const page = readFileSync(join(ROOT, "docs", "index.html"), "utf8");
const wild = page.slice(page.indexOf('<section id="wild"'), page.indexOf('<section id="sectors"'));
const domains = [...wild.matchAll(/<div class="org">([a-z0-9.-]+)<\/div>/g)].map((m) => m[1]);
if (!domains.length) { console.error("no adopter domains found in docs/index.html"); process.exit(1); }

const refresh = process.argv.includes("--refresh");
mkdirSync(OUT, { recursive: true });
let failed = 0;
for (const d of domains) {
  const file = join(OUT, `${d}.webp`);
  if (existsSync(file) && !refresh) { console.log(`${d}: already have it`); continue; }
  const r = await fetch(`https://api.logo.dev/v2/brands/logo?domain=${encodeURIComponent(d)}`, { headers: { Authorization: `Bearer ${key}` } });
  if (r.status !== 200) { console.error(`${d}: lookup returned ${r.status}`); failed++; continue; }
  const { data } = (await r.json()) as any;
  if (data?.status !== "ready" || !data?.url) { console.error(`${d}: logo.dev has no logo ready (${data?.status ?? "no status"})`); failed++; continue; }
  const u = new URL(data.url);
  u.searchParams.set("size", String(SIZE));
  u.searchParams.set("format", "webp");
  const f = await fetch(u);
  const type = (f.headers.get("content-type") ?? "").split(";")[0];
  if (!f.ok || type !== "image/webp") { console.error(`${d}: download returned ${f.status} ${type}`); failed++; continue; }
  const bytes = new Uint8Array(await f.arrayBuffer());
  writeFileSync(file, bytes);
  console.log(`${d}: saved ${bytes.length} bytes`);
  await new Promise((res) => setTimeout(res, 700)); // stay well under 100 requests a minute
}
process.exit(failed ? 1 : 0);
