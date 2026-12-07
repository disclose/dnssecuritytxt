// Generate the Domain Connect signing key pair.
// Private key -> a file OUTSIDE the repo (mode 600), never printed.
// Public key  -> dc/keys/_dck1.dc.dnssecuritytxt.org.txt (TXT records to publish).
// Usage: bun dc/tools/keygen.ts <private-key-out-path>
import { writeFileSync, existsSync, chmodSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { pubKeyTxt, toPem, KEY_HOST } from "../worker/src/lib";

const out = process.argv[2];
if (!out) { console.error("usage: bun dc/tools/keygen.ts <private-key-out-path>"); process.exit(2); }
if (resolve(out).startsWith(resolve(import.meta.dir, "../.."))) { console.error("refusing: private key path is inside the repo"); process.exit(2); }
if (existsSync(out)) { console.error(`refusing: ${out} exists (rotate with a new key host instead)`); process.exit(2); }

const kp = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
const b64 = (b: ArrayBuffer) => Buffer.from(b).toString("base64");
const pkcs8 = b64(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
const spki = b64(await crypto.subtle.exportKey("spki", kp.publicKey));
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, toPem(pkcs8), { mode: 0o600 });
chmodSync(out, 0o600);
const pubFile = join(import.meta.dir, "../keys", `${KEY_HOST}.dc.dnssecuritytxt.org.txt`);
mkdirSync(dirname(pubFile), { recursive: true });
writeFileSync(pubFile, `; Publish each line as a TXT record at ${KEY_HOST}.dc.dnssecuritytxt.org\n` + pubKeyTxt(spki).join("\n") + "\n");
console.log(`private key written (mode 600); public TXT records: ${pubFile}`);
