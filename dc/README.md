# One-click deploy (Domain Connect)

The generator on dnssecuritytxt.org has three steps: **Configure** (the form), **Publish** and **Verify**. Publish offers three routes:

1. **One-click**, through the [Domain Connect](https://www.domainconnect.org/) synchronous flow, at providers that have onboarded our template. The visitor approves the records on their own provider's screen; we never see a DNS login.
2. **Provider commands**: AWS CLI, Terraform, gcloud, Azure CLI, doctl and the Cloudflare API, generated in the browser.
3. **Manual**: the records table, the BIND zone file and a dig command. This route is always shown.

The browser code is `docs/publish.js`. This folder holds what one-click needs on the server side.

| Path | What it is |
|---|---|
| `template/dnssecuritytxt.org.security-txt.json` | The Domain Connect template. providerId `dnssecuritytxt.org`, serviceId `security-txt`, groups `c1` `c2` `c3` `p` `e` (up to 3 contacts, an optional policy, the expiry). Signed (`syncPubKeyDomain`), `warnPhishing: true`, prefix conflict mode on `security_`. |
| `worker/` | Stateless signing Worker for `dc.dnssecuritytxt.org`. `GET /dc/check?domain=` reports whether the zone's provider supports our template. `POST /dc/sign` validates the values and returns a signed apply URL. It stores and logs nothing about the request. |
| `keys/_dck1.dc.dnssecuritytxt.org.txt` | Public key TXT records to publish at `_dck1.dc.dnssecuritytxt.org`. |
| `tools/keygen.ts` | Generates a key pair. The private key goes outside the repo, with mode 600. |
| `tools/dev.ts` | Local demo: serves the page on :8787 and the signer on :8788. Open `/?dc=preview#generator`. |

## Status

- One-click is **off** in production. `CONFIG.oneClickProviders` in `docs/publish.js` is empty, so the button never shows. `?dc=preview` shows it for demos.
- None of these steps has been done yet, and each needs Casey's go:
  - deploy the Worker (disclose.io Cloudflare account; deploy via the REST API, because wrangler hangs on jarvis)
  - set the `DC_PRIVATE_KEY` secret
  - publish the `_dck1` TXT records
  - open the PR to [Domain-Connect/Templates](https://github.com/Domain-Connect/Templates) (needs the Online Editor test link and `dc-template-linter`)
  - email domain-connect@cloudflare.com
- After a provider onboards the template, add it to `oneClickProviders`.

## Known limits

- **Cloudflare ignores TXT conflict matching**, per its Domain Connect docs. Re-applying with a new expiry adds a second `security_expires` record instead of replacing the old one. Verify flags duplicates. Renewals are cleanest through the AWS CLI (UPSERT) or by hand.
- **The signer is an open oracle.** Anyone can get a signed link for any domain. The provider's consent screen is the real control, and `warnPhishing` asks providers to warn on it. The Worker is rate-limited.
- **Cloudflare's template-support check has no positive control yet.** Every template I tried at Cloudflare returned 404. IONOS returns 200 for the spec's example template and 404 for ours, so the check is proven there.

## Tests

`bun test` from the repo root runs `tests/publish.test.ts` (browser helpers) and `dc/worker/test/lib.test.ts` (validation, query building, signing round trip).

## Sign-in deploys (branch one-click-deploy, local, 2026-12-07)

- **Deploy to Cloudflare** (OAuth, PKCE public client, scopes `zone.read dns.read dns.write`, checked against Cloudflare's live scope list). The page shows the add/remove/keep plan first, the visitor signs in at Cloudflare, `docs/cf-return.html` (no analytics) hands the code back, and the Worker's `POST /cf/apply` exchanges it, writes only TXT at `_security.<name>` (adds first, then removes stale `security_` values, never touches other TXT), then revokes the token. Off until `CF_CLIENT_ID` is set; `GET /cf/config` tells the page.
- **Deploy with AWS** (CloudFormation create-review link, template `dc/aws/dnssecuritytxt-route53.template.json`). Only offered when `_security` has no records yet, because CloudFormation can't create over an existing record set; otherwise the AWS CLI UPSERT is shown. Off until `CONFIG.awsTemplateURL` points at a public S3 copy.
- Not built yet: Google Cloud DNS and Azure (each needs its own OAuth app registration).
