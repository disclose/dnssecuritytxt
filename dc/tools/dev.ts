// Local demo: serves docs/ on :8787 and the signer Worker on :8788.
// Usage: DC_KEY_FILE=<pem path> bun dc/tools/dev.ts [host]
// One-click on the page appears with ?dc=preview.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import worker from "../worker/src/index";

const host = process.argv[2] || "127.0.0.1";
const root = join(import.meta.dir, "../../docs");
const key = readFileSync(process.env.DC_KEY_FILE || "", "utf8");
const origin = `http://${host}:8787`;
// localhost is a secure context (PKCE needs crypto.subtle); reach it from another machine with ssh -L 8787 -L 8788.
const origins = [origin, "http://localhost:8787"];

Bun.serve({ hostname: host, port: 8787, fetch(req) {
  let path = new URL(req.url).pathname;
  if (path.endsWith("/")) path += "index.html";
  if (path.includes("..")) return new Response("no", { status: 400 });
  const f = Bun.file(join(root, path));
  return f.exists().then((ok) => ok ? new Response(f) : new Response("not found", { status: 404 }));
} });
Bun.serve({ hostname: host, port: 8788, fetch(req) {
  return worker.fetch(req, { DC_PRIVATE_KEY: key, ALLOWED_ORIGINS: origins.join(","), CF_CLIENT_ID: process.env.CF_CLIENT_ID || "", CF_REDIRECT_URIS: origins.map((o) => `${o}/cf-return.html`).join(",") });
} });
console.log(`page ${origin}/?dc=preview#generator  signer http://${host}:8788`);
