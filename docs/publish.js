/* dnssecuritytxt.org publish + verify.
 * Step 2 (Publish) and step 3 (Verify) for the on-page generator.
 * No dependencies. Pure helpers are exported for bun tests; the UI wiring
 * only runs in a browser.
 *
 * Privacy: nothing leaves the page until the visitor clicks a button.
 * "Find my DNS provider" and "Check my records" query public DNS over HTTPS
 * (Cloudflare 1.1.1.1, Google Public DNS as a second check). One-click sends
 * the record values to the signing service and then to the DNS provider.
 */
(function (root) {
  "use strict";

  // ---------------------------------------------------------------- config
  var CONFIG = {
    // Signing service (dc/worker). One-click stays dark until a provider
    // has onboarded the template AND is listed here.
    worker: "https://dc.dnssecuritytxt.org",
    // ?dc=preview lights the one-click button for any Domain Connect provider
    // (demo only). Off the production host, the local dev signer is used.
    oneClickProviders: {}, // e.g. { cloudflare: true } once onboarded
    doh: [
      { name: "Cloudflare", url: "https://cloudflare-dns.com/dns-query" },
      { name: "Google", url: "https://dns.google/resolve" }
    ],
    maxOneClickContacts: 3,
    // AWS CloudFormation template in a public S3 bucket (empty until hosted).
    awsTemplateURL: "",
    awsPreviewTemplateURL: "https://dnssecuritytxt-templates.s3.amazonaws.com/route53.json",
    cfReturnPath: "/cf-return.html",
    // Browser-only sign-in routes. Empty = button hidden (shown as preview with ?dc=preview).
    gcpClientId: "",
    azureClientId: "",
    oauthReturnPath: "/oauth-return.html"
  };

  // ---------------------------------------------------------------- providers
  var PROVIDERS = [
    { id: "cloudflare", name: "Cloudflare", ns: /\.ns\.cloudflare\.com$/, console: "https://dash.cloudflare.com/?to=/:account/:zone/dns/records" },
    { id: "route53", name: "Amazon Route 53", ns: /(^|\.)awsdns-\d+\./, console: "https://console.aws.amazon.com/route53/v2/hostedzones" },
    { id: "gcp", name: "Google Cloud DNS", ns: /^ns-cloud-[a-e]\d\.googledomains\.com$/, console: "https://console.cloud.google.com/net-services/dns/zones" },
    { id: "azure", name: "Azure DNS", ns: /\.azure-dns\.(com|net|org|info)$/, console: "https://portal.azure.com/#browse/Microsoft.Network%2FdnsZones" },
    { id: "digitalocean", name: "DigitalOcean", ns: /^ns\d\.digitalocean\.com$/, console: "https://cloud.digitalocean.com/networking/domains" },
    { id: "godaddy", name: "GoDaddy", ns: /\.domaincontrol\.com$/, console: "https://dcc.godaddy.com/control/portfolio" },
    { id: "ionos", name: "IONOS", ns: /\.ui-dns\.(com|de|org|biz)$/, console: "https://my.ionos.com/domains" },
    { id: "namecheap", name: "Namecheap", ns: /\.registrar-servers\.com$/, console: "https://ap.www.namecheap.com/domains/list/" },
    { id: "vercel", name: "Vercel", ns: /\.vercel-dns\.com$/, console: "https://vercel.com/dashboard/domains" },
    { id: "porkbun", name: "Porkbun", ns: /\.porkbun\.com$/, console: "https://porkbun.com/account/domainsSpeedy" },
    { id: "gandi", name: "Gandi", ns: /\.gandi\.net$/, console: "https://admin.gandi.net/domain/" },
    { id: "hetzner", name: "Hetzner DNS", ns: /\.(hetzner\.com|your-server\.de|first-ns\.de)$/, console: "https://dns.hetzner.com/" },
    { id: "dnsimple", name: "DNSimple", ns: /\.dnsimple(-edge)?\.(com|net|org|info)$/, console: "https://dnsimple.com/dashboard" }
  ];

  function providerFromNS(nsList) {
    var i, j, ns;
    for (i = 0; i < nsList.length; i++) {
      ns = String(nsList[i]).toLowerCase().replace(/\.$/, "");
      for (j = 0; j < PROVIDERS.length; j++) if (PROVIDERS[j].ns.test(ns)) return PROVIDERS[j];
    }
    return null;
  }
  function providerById(id) {
    for (var j = 0; j < PROVIDERS.length; j++) if (PROVIDERS[j].id === id) return PROVIDERS[j];
    return null;
  }

  // ---------------------------------------------------------------- DNS helpers
  function byteLength(s) {
    if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(s).length;
    return unescape(encodeURIComponent(s)).length;
  }
  // Split a TXT value into <=255-byte character-strings (RFC 1035 3.3.14).
  function splitTxt(value) {
    var out = [], cur = "", i, ch;
    for (i = 0; i < value.length; i++) {
      ch = value[i];
      if (byteLength(cur + ch) > 255) { out.push(cur); cur = ""; }
      cur += ch;
    }
    out.push(cur);
    return out;
  }
  function quoteChunks(value) {
    return splitTxt(value).map(function (c) { return "\"" + c.replace(/(["\\])/g, "\\$1") + "\""; }).join(" ");
  }
  function bindLine(owner, value, ttl) {
    return owner + ".  " + (ttl || 300) + "  IN  TXT  " + quoteChunks(value);
  }
  // DoH JSON TXT data arrives as one string holding quoted chunks.
  function parseTxtData(data) {
    var m, out = "", re = /"((?:[^"\\]|\\.)*)"/g, found = false;
    while ((m = re.exec(data)) !== null) { out += m[1].replace(/\\(.)/g, "$1"); found = true; }
    return found ? out : String(data);
  }
  function txtAnswers(json) {
    var out = [], a = (json && json.Answer) || [], i;
    for (i = 0; i < a.length; i++) if (a[i].type === 16) out.push(parseTxtData(a[i].data));
    return out;
  }
  // Zone cut from an SOA query: answer section if the name is a zone apex,
  // otherwise the SOA in the authority section (NXDOMAIN or NODATA).
  function zoneFromSoa(json) {
    var secs = [(json && json.Answer) || [], (json && json.Authority) || []], s, i;
    for (s = 0; s < secs.length; s++)
      for (i = 0; i < secs[s].length; i++)
        if (secs[s][i].type === 6) return String(secs[s][i].name).toLowerCase().replace(/\.$/, "");
    return null;
  }
  function nsAnswers(json) {
    var out = [], a = (json && json.Answer) || [], i;
    for (i = 0; i < a.length; i++) if (a[i].type === 2) out.push(String(a[i].data).toLowerCase().replace(/\.$/, ""));
    return out;
  }
  // Owner label relative to the zone: _security.app.example.com in example.com -> _security.app
  function relativeName(fqdn, zone) {
    if (fqdn === zone) return "@";
    var suffix = "." + zone;
    return fqdn.slice(-suffix.length) === suffix ? fqdn.slice(0, -suffix.length) : fqdn;
  }
  // Domain Connect host param: the part of the domain below the zone ("" at the apex).
  function hostBelowZone(domain, zone) {
    if (domain === zone) return "";
    var suffix = "." + zone;
    return domain.slice(-suffix.length) === suffix ? domain.slice(0, -suffix.length) : "";
  }

  // ---------------------------------------------------------------- verify
  // expected/published: arrays of full TXT values. now: ms epoch.
  function diffRecords(expected, published, now) {
    var res = { present: [], missing: [], extra: [], duplicateExpires: false, expired: false, expiresCount: 0 };
    var pubSec = published.filter(function (v) { return /^security_/.test(v); });
    expected.forEach(function (v) { (pubSec.indexOf(v) >= 0 ? res.present : res.missing).push(v); });
    pubSec.forEach(function (v) { if (expected.indexOf(v) < 0) res.extra.push(v); });
    pubSec.forEach(function (v) {
      var m = /^security_expires=(.+)$/.exec(v);
      if (!m) return;
      res.expiresCount++;
      var t = Date.parse(m[1]);
      if (!(t > now)) res.expired = true;
    });
    res.duplicateExpires = res.expiresCount > 1;
    return res;
  }

  // ---------------------------------------------------------------- recipes
  function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
  function dq(s) { return "\"" + String(s).replace(/(["\\$`])/g, "\\$1") + "\""; }
  function tfStr(s) { return "\"" + String(s).replace(/(["\\])/g, "\\$1").replace(/\$\{/g, "$${").replace(/%\{/g, "%%{") + "\""; }

  // ctx: { owner (fqdn), zone, values: [] }
  var RECIPES = {
    route53: function (ctx) {
      var batch = {
        Comment: "dnssecuritytxt records for " + ctx.zone,
        Changes: [{
          Action: "UPSERT",
          ResourceRecordSet: {
            Name: ctx.owner + ".", Type: "TXT", TTL: 3600,
            ResourceRecords: ctx.values.map(function (v) { return { Value: quoteChunks(v) }; })
          }
        }]
      };
      return [{
        id: "route53-cli", label: "AWS CLI",
        note: "UPSERT replaces the whole _security record set, so renewals and contact changes stay clean. Find the hosted zone ID with: aws route53 list-hosted-zones-by-name --dns-name " + ctx.zone,
        text: "cat > dnssecuritytxt.json <<'EOF'\n" + JSON.stringify(batch, null, 2) + "\nEOF\n" +
          "aws route53 change-resource-record-sets --hosted-zone-id YOUR_ZONE_ID --change-batch file://dnssecuritytxt.json"
      }, RECIPES._tfAws(ctx)];
    },
    _tfAws: function (ctx) {
      return {
        id: "route53-tf", label: "Terraform (AWS)",
        note: "The provider splits values over 255 characters for you.",
        text: "resource \"aws_route53_record\" \"dnssecuritytxt\" {\n  zone_id = var.zone_id\n  name    = " + tfStr(ctx.owner) + "\n  type    = \"TXT\"\n  ttl     = 3600\n  records = [\n" +
          ctx.values.map(function (v) { return "    " + tfStr(v); }).join(",\n") + "\n  ]\n}"
      };
    },
    gcp: function (ctx) {
      var rr = ctx.values.map(quoteChunks).join(";");
      return [{
        id: "gcp-cli", label: "gcloud",
        note: "Use update instead of create if _security already has TXT records. The ^;^ prefix makes ; the list separator, so commas in URLs are safe.",
        text: "gcloud dns record-sets create " + ctx.owner + ". \\\n  --zone=YOUR_ZONE_NAME --type=TXT --ttl=3600 \\\n  --rrdatas=" + shq("^;^" + rr)
      }];
    },
    azure: function (ctx) {
      var name = relativeName(ctx.owner, ctx.zone);
      return [{
        id: "azure-cli", label: "Azure CLI",
        note: "One command per value; each adds to the same _security record set.",
        text: ctx.values.map(function (v) {
          return "az network dns record-set txt add-record -g YOUR_RESOURCE_GROUP -z " + ctx.zone + " -n " + name + " -v " + shq(v);
        }).join("\n")
      }];
    },
    digitalocean: function (ctx) {
      var name = relativeName(ctx.owner, ctx.zone);
      return [{
        id: "do-cli", label: "doctl",
        note: "One command per value.",
        text: ctx.values.map(function (v) {
          return "doctl compute domain records create " + ctx.zone + " --record-type TXT --record-name " + name + " --record-ttl 3600 --record-data " + shq(v);
        }).join("\n")
      }];
    },
    cloudflare: function (ctx) {
      var api = {
        id: "cloudflare-api", label: "Cloudflare API",
        note: "Needs an API token with Zone.DNS edit on this zone, kept in CF_API_TOKEN. One request per value.",
        text: ctx.values.map(function (v) {
          var body = JSON.stringify({ type: "TXT", name: ctx.owner, content: quoteChunks(v), ttl: 3600 });
          return "curl -sS -X POST \"https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records\" \\\n  -H \"Authorization: Bearer $CF_API_TOKEN\" -H \"Content-Type: application/json\" \\\n  --data " + shq(body);
        }).join("\n\n")
      };
      var tf = {
        id: "cloudflare-tf", label: "Terraform (Cloudflare)",
        note: "cloudflare provider v5 resource names.",
        text: ctx.values.map(function (v, i) {
          return "resource \"cloudflare_dns_record\" \"dnssecuritytxt_" + (i + 1) + "\" {\n  zone_id = var.zone_id\n  name    = " + tfStr(ctx.owner) + "\n  type    = \"TXT\"\n  ttl     = 3600\n  content = " + tfStr(quoteChunks(v)) + "\n}";
        }).join("\n\n")
      };
      return [api, tf];
    }
  };
  var RECIPE_PROVIDERS = ["cloudflare", "route53", "gcp", "azure", "digitalocean"];
  function recipesFor(providerId, ctx) {
    var f = RECIPES[providerId];
    return f ? f(ctx) : [];
  }

  // ---------------------------------------------------------------- one-click
  function dcGroups(contactCount, hasPolicy) {
    var g = [], i;
    for (i = 1; i <= contactCount; i++) g.push("c" + i);
    if (hasPolicy) g.push("p");
    g.push("e");
    return g.join(",");
  }

  // ---------------------------------------------------------------- sign-in deploys
  function awsStackName(domain) {
    var n = ("dnssecuritytxt-" + domain.toLowerCase().replace(/[^a-z0-9]+/g, "-")).replace(/-+$/, "");
    return n.slice(0, 128);
  }
  // CloudFormation create-review link (AWS docs: quick-create links).
  function awsLaunchUrl(templateURL, ctx) {
    var q = [
      ["templateURL", templateURL],
      ["stackName", awsStackName(ctx.domain)],
      ["param_HostedZoneName", ctx.zone + "."],
      ["param_RecordName", ctx.owner + "."],
      ["param_Contact1", ctx.contacts[0] || ""],
      ["param_Contact2", ctx.contacts[1] || ""],
      ["param_Contact3", ctx.contacts[2] || ""],
      ["param_Policy", ctx.policy || ""],
      ["param_Expires", ctx.expires]
    ].map(function (kv) { return kv[0] + "=" + encodeURIComponent(kv[1]); }).join("&");
    return "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create/review?" + q;
  }
  // Plan shown before sign-in: what a replace-style deploy will do.
  function deployPlan(desired, published) {
    var sec = published.filter(function (v) { return /^security_/.test(v); });
    return {
      add: desired.filter(function (v) { return sec.indexOf(v) < 0; }),
      remove: sec.filter(function (v) { return desired.indexOf(v) < 0; }),
      keep: desired.filter(function (v) { return sec.indexOf(v) >= 0; })
    };
  }
  function b64url(bytes) {
    var s = "", i;
    for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function randomString(n) {
    var a = new Uint8Array(n); crypto.getRandomValues(a); return b64url(a);
  }
  function pkceChallenge(verifier) {
    if (!(root.crypto && root.crypto.subtle)) return Promise.reject(new Error("Sign-in needs a secure page (https or localhost)."));
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)).then(function (d) { return b64url(new Uint8Array(d)); });
  }
  function cfAuthorizeUrl(o) {
    return o.authorize + "?" + [
      ["response_type", "code"], ["client_id", o.clientId], ["redirect_uri", o.redirect],
      ["scope", o.scopes], ["state", o.state], ["code_challenge", o.challenge], ["code_challenge_method", "S256"]
    ].map(function (kv) { return kv[0] + "=" + encodeURIComponent(kv[1]); }).join("&");
  }

  // Google Cloud DNS and Azure DNS: the browser talks to the provider directly.
  var GCP_SCOPE = "https://www.googleapis.com/auth/ndev.clouddns.readwrite";
  var AZ_SCOPE = "https://management.azure.com/user_impersonation";
  function qs(pairs) { return pairs.map(function (kv) { return kv[0] + "=" + encodeURIComponent(kv[1]); }).join("&"); }
  // Keep every non-security_ value at the name, replace the security_ set.
  function mergeTxt(existing, desired) {
    var out = existing.filter(function (v) { return !/^security_/.test(v); }).concat(desired);
    return out.filter(function (v, i) { return out.indexOf(v) === i; });
  }
  function gcpAuthorizeUrl(o) {
    return "https://accounts.google.com/o/oauth2/v2/auth?" + qs([["response_type", "token"], ["client_id", o.clientId],
      ["redirect_uri", o.redirect], ["scope", GCP_SCOPE], ["state", o.state], ["include_granted_scopes", "false"]]);
  }
  // One atomic Cloud DNS change: delete the current TXT set (exactly as read), add the merged one.
  function gcpChange(name, existing, desired) {
    var have = existing ? existing.rrdatas.map(parseTxtData) : [];
    return { deletions: existing ? [existing] : [],
      additions: [{ name: name, type: "TXT", ttl: existing && existing.ttl ? existing.ttl : 3600, rrdatas: mergeTxt(have, desired).map(quoteChunks) }] };
  }
  function azAuthorizeUrl(o) {
    return "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize?" + qs([["client_id", o.clientId], ["response_type", "code"],
      ["redirect_uri", o.redirect], ["response_mode", "query"], ["scope", AZ_SCOPE], ["state", o.state],
      ["code_challenge", o.challenge], ["code_challenge_method", "S256"]]);
  }
  function azExisting(rec) {
    return rec ? ((rec.properties && rec.properties.TXTRecords) || []).map(function (r) { return (r.value || []).join(""); }) : [];
  }
  function azRecordBody(existing, desired) {
    var props = { TTL: existing && existing.properties && existing.properties.TTL ? existing.properties.TTL : 3600,
      TXTRecords: mergeTxt(azExisting(existing), desired).map(function (v) { return { value: splitTxt(v) }; }) };
    if (existing && existing.properties && existing.properties.metadata) props.metadata = existing.properties.metadata;
    return { properties: props };
  }

  var api = {
    CONFIG: CONFIG,
    mergeTxt: mergeTxt, gcpAuthorizeUrl: gcpAuthorizeUrl, gcpChange: gcpChange, azAuthorizeUrl: azAuthorizeUrl, azRecordBody: azRecordBody, azExisting: azExisting,
    awsStackName: awsStackName, awsLaunchUrl: awsLaunchUrl, deployPlan: deployPlan,
    b64url: b64url, pkceChallenge: pkceChallenge, cfAuthorizeUrl: cfAuthorizeUrl, PROVIDERS: PROVIDERS, RECIPE_PROVIDERS: RECIPE_PROVIDERS,
    providerFromNS: providerFromNS, providerById: providerById,
    splitTxt: splitTxt, quoteChunks: quoteChunks, bindLine: bindLine,
    parseTxtData: parseTxtData, txtAnswers: txtAnswers, zoneFromSoa: zoneFromSoa, nsAnswers: nsAnswers,
    relativeName: relativeName, hostBelowZone: hostBelowZone,
    diffRecords: diffRecords, recipesFor: recipesFor, dcGroups: dcGroups
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.DNSSEC = api;

  if (typeof document === "undefined") return;

  // ================================================================ browser UI
  var STATE_KEY = "dnssecgen";
  var detected = null; // { domain, zone, provider, dc }

  function $(id) { return document.getElementById(id); }
  function track(name, params) {
    // Provider names and outcomes only: never the domain or contact values.
    if (typeof root.gtag === "function") root.gtag("event", name, params || {});
  }
  function doh(type, name, idx) {
    var r = CONFIG.doh[idx || 0];
    var url = r.url + "?name=" + encodeURIComponent(name) + "&type=" + type;
    return fetch(url, { headers: { accept: "application/dns-json" }, cache: "no-store" })
      .then(function (res) { if (!res.ok) throw new Error("DNS lookup failed (" + res.status + ")"); return res.json(); });
  }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function gen() { return root.dnssecGen ? root.dnssecGen.get() : null; }

  function copyButton(getText) {
    var b = el("button", "copy-btn", "Copy");
    b.type = "button";
    b.addEventListener("click", function () {
      var t = getText();
      function ok() { b.textContent = "Copied"; b.classList.add("did"); setTimeout(function () { b.textContent = "Copy"; b.classList.remove("did"); }, 1600); }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(ok, function () {});
    });
    return b;
  }

  function renderRecipes(providerId) {
    var box = $("g-recipes"), g = gen();
    box.textContent = "";
    if (!g || !g.real) {
      box.appendChild(el("p", "hint", "Enter your domain and a contact above to get commands for your provider."));
      return;
    }
    var zone = detected && detected.domain === g.domain ? detected.zone : g.domain;
    var list = recipesFor(providerId, { owner: "_security." + g.domain, zone: zone, values: g.recs });
    if (!list.length) {
      box.appendChild(el("p", "hint", "No command-line recipe for this provider. Use the records table on the right in its DNS console."));
      return;
    }
    list.forEach(function (r) {
      var blk = el("div", "blk");
      var bh = el("div", "bh");
      bh.appendChild(el("h3", null, r.label));
      var pre = el("pre", null, r.text);
      bh.appendChild(copyButton(function () { return pre.textContent; }));
      blk.appendChild(bh);
      if (r.note) blk.appendChild(el("p", "note", r.note));
      blk.appendChild(pre);
      box.appendChild(blk);
    });
  }

  function showOneClick(show, providerName) {
    $("g-oneclick").hidden = !show;
    if (show) $("g-oneclick-name").textContent = providerName;
  }

  function preview() { return typeof location !== "undefined" && /[?&]dc=preview\b/.test(location.search); }
  if (typeof location !== "undefined" && location.hostname && location.hostname !== "dnssecuritytxt.org" && location.protocol === "http:")
    CONFIG.worker = "http://" + location.hostname + ":8788";
  function oneClickEnabled(providerId) {
    if (/[?&]dc=preview\b/.test(location.search)) return true;
    return !!CONFIG.oneClickProviders[providerId];
  }

  function detect() {
    var g = gen(), out = $("g-detect-out");
    if (!g || !g.domainTyped) { out.textContent = "Enter your domain first."; return Promise.resolve(null); }
    out.textContent = "Looking up " + g.domain + " in public DNS...";
    var owner = "_security." + g.domain, zone;
    return doh("SOA", owner).then(function (soa) {
      zone = zoneFromSoa(soa);
      if (!zone) throw new Error("Couldn't find the DNS zone for " + g.domain + ". Check the spelling.");
      return Promise.all([doh("NS", zone), doh("TXT", "_domainconnect." + zone)]);
    }).then(function (res) {
      var ns = nsAnswers(res[0]), dcTxt = txtAnswers(res[1]);
      var p = providerFromNS(ns);
      detected = { domain: g.domain, zone: zone, provider: p, dc: dcTxt.length > 0 };
      track("dnssec_provider_detected", { provider: p ? p.id : "unknown", domain_connect: detected.dc });
      var msg = p ? "Your DNS for " + zone + " is hosted at " + p.name + "." :
        "Your DNS for " + zone + " is hosted on " + (ns[0] || "an unrecognised server") + ". Use the records table or the BIND zone file.";
      if (zone !== g.domain) msg += " Records go in the " + zone + " zone as " + relativeName(owner, zone) + ".";
      out.textContent = msg;
      $("g-recipe-pick").value = p && RECIPE_PROVIDERS.indexOf(p.id) >= 0 ? p.id : "";
      renderRecipes($("g-recipe-pick").value);
      showOneClick(false);
      renderDeploy();
      if (p && p.id !== "cloudflare" && detected.dc && oneClickEnabled(p.id) && g.contacts.length <= CONFIG.maxOneClickContacts) {
        return fetch(CONFIG.worker + "/dc/check?domain=" + encodeURIComponent(zone))
          .then(function (r) { return r.ok ? r.json() : null; })
          .then(function (c) {
            if (c && c.supported) showOneClick(true, c.providerName || p.name);
            else if (preview()) { showOneClick(true, (c && c.providerName) || p.name); $("g-oneclick-msg").textContent = "Preview: the template is not onboarded at " + p.name + " yet, so their approval page will show an error."; }
          })
          .catch(function () {});
      }
    }).catch(function (e) { out.textContent = e.message; });
  }

  // ------------------------------------------------ deploy buttons (Cloudflare OAuth, AWS)
  var cfConfig = null, pendingPlan = null, deployGen = 0;
  function getCfConfig() {
    if (cfConfig) return Promise.resolve(cfConfig);
    return fetch(CONFIG.worker + "/cf/config").then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) { cfConfig = j || { clientId: null }; return cfConfig; }, function () { cfConfig = { clientId: null }; return cfConfig; });
  }
  function publishedNow(owner) {
    return doh("TXT", owner, 0).then(txtAnswers, function () { return []; });
  }
  function clearDeploy() {
    deployGen++;
    $("g-deploy").hidden = true; $("g-cf-btn").hidden = true; $("g-aws-btn").hidden = true;
    $("g-gcp-btn").hidden = true; $("g-az-btn").hidden = true; $("g-gcp-proj-wrap").hidden = true;
    $("g-deploy-plan").textContent = ""; $("g-deploy-go").hidden = true; $("g-deploy-msg").textContent = "";
    pendingPlan = null;
  }
  function renderDeploy() {
    clearDeploy();
    var g = gen();
    if (!detected || !detected.provider || !g || !g.real) return;
    var id = detected.provider.id, owner = "_security." + g.domain, my = deployGen;
    if (id === "cloudflare") {
      getCfConfig().then(function (c) {
        if (my !== deployGen) return;
        if (!(c && c.clientId) && !preview()) return;
        $("g-deploy").hidden = false; $("g-cf-btn").hidden = false;
        $("g-deploy-note").textContent = "You sign in at Cloudflare and approve DNS access for this one change. Our signing service uses that access once to write only the _security records shown below, then hands it back. Nothing is stored.";
        if (!(c && c.clientId)) $("g-deploy-msg").textContent = "Preview: the Cloudflare sign-in app isn't set up on this server yet.";
      });
    } else if (id === "gcp" || id === "azure") {
      var cid = id === "gcp" ? CONFIG.gcpClientId : CONFIG.azureClientId, who = id === "gcp" ? "Google" : "Microsoft";
      if (!cid && !preview()) return;
      $("g-deploy").hidden = false;
      $(id === "gcp" ? "g-gcp-btn" : "g-az-btn").hidden = false;
      if (id === "gcp") $("g-gcp-proj-wrap").hidden = false;
      $("g-deploy-note").textContent = "You sign in at " + who + " and approve DNS access. This page then writes only the _security records shown below, straight to " +
        (id === "gcp" ? "Google Cloud DNS" : "Azure") + ": the access never reaches our servers" + (id === "gcp" ? ", and it is handed back when the change is made." : " and expires on its own within the hour.");
      if (!cid) $("g-deploy-msg").textContent = "Preview: the " + who + " sign-in app isn't registered yet.";
    } else if (id === "route53") {
      publishedNow(owner).then(function (pub) {
        if (my !== deployGen) return;
        $("g-deploy").hidden = false;
        if (pub.length) {
          $("g-deploy-note").textContent = "_security." + g.domain + " already has TXT records, and CloudFormation can't create over an existing record set. Use the AWS CLI command below: it replaces the whole set in one step.";
          return;
        }
        if (!CONFIG.awsTemplateURL && !preview()) { $("g-deploy").hidden = true; return; }
        $("g-aws-btn").hidden = false;
        $("g-deploy-note").textContent = "Opens the AWS console in a new tab with your records filled in. Sign in, review, and choose Create stack. When the stack shows CREATE_COMPLETE, come back and press Check my records. Deleting the stack later removes the records.";
        if (!CONFIG.awsTemplateURL) $("g-deploy-msg").textContent = "Preview: the template isn't hosted yet, so AWS will say it can't load it.";
      });
    }
  }
  function showPlan(plan) {
    var box = $("g-deploy-plan"); box.textContent = "";
    var ul = el("ul", "vlist");
    plan.add.forEach(function (v) { var li = el("li", "ok"); li.appendChild(el("strong", null, "Add ")); li.appendChild(el("code", null, v)); ul.appendChild(li); });
    plan.remove.forEach(function (v) { var li = el("li", "miss"); li.appendChild(el("strong", null, "Remove ")); li.appendChild(el("code", null, v)); ul.appendChild(li); });
    plan.keep.forEach(function (v) { var li = el("li", "extra"); li.appendChild(el("strong", null, "Keep ")); li.appendChild(el("code", null, v)); ul.appendChild(li); });
    box.appendChild(ul);
  }
  function cfDeployStart() {
    var g = gen();
    if (!g || g.warnings.length) { $("g-deploy-msg").textContent = "Fix the warnings above first."; return; }
    $("g-deploy-msg").textContent = "Checking what's published now...";
    publishedNow("_security." + g.domain).then(function (pub) {
      pendingPlan = deployPlan(g.recs, pub);
      showPlan(pendingPlan);
      if (!pendingPlan.add.length && !pendingPlan.remove.length) { $("g-deploy-msg").textContent = "Your records already match. Nothing to deploy."; return; }
      $("g-deploy-msg").textContent = "Here's what will change at _security." + g.domain + ". Other TXT records there are left alone.";
      $("g-deploy-go").hidden = false;
    });
  }
  var pendingProvider = "cloudflare";
  var GO_LABEL = { cloudflare: "Continue to Cloudflare sign-in", gcp: "Continue to Google sign-in", azure: "Continue to Microsoft sign-in" };
  function deployStart(prov) {
    pendingProvider = prov;
    $("g-deploy-go").textContent = GO_LABEL[prov];
    cfDeployStart();
  }
  function deployGo() {
    if (pendingProvider === "gcp") return gcpGo();
    if (pendingProvider === "azure") return azGo();
    return cfDeployGo();
  }
  function stash(o) { try { sessionStorage.setItem("dnssec-oauth", JSON.stringify(o)); } catch (e) {} }
  function gcpGo() {
    var g = gen(), project = $("g-gcp-project").value.trim();
    if (!/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(project)) { $("g-deploy-msg").textContent = "Enter your Google Cloud project ID (lowercase, like my-project-123)."; return; }
    if (!CONFIG.gcpClientId) { $("g-deploy-msg").textContent = "Preview: the Google sign-in app isn't registered yet, so this stops here."; return; }
    var state = randomString(24), redirect = location.origin + CONFIG.oauthReturnPath;
    stash({ p: "gcp", state: state, redirect: redirect, project: project, zone: detected.zone, preview: preview(), at: Date.now() });
    saveState(g);
    track("dnssec_deploy_clicked", { provider: "gcp", route: "oauth" });
    location.assign(gcpAuthorizeUrl({ clientId: CONFIG.gcpClientId, redirect: redirect, state: state }));
  }
  function azGo() {
    var g = gen();
    if (!CONFIG.azureClientId) { $("g-deploy-msg").textContent = "Preview: the Microsoft sign-in app isn't registered yet, so this stops here."; return; }
    var verifier = randomString(48), state = randomString(24), redirect = location.origin + CONFIG.oauthReturnPath;
    pkceChallenge(verifier).catch(function (e) { $("g-deploy-msg").textContent = e.message; throw e; }).then(function (challenge) {
      stash({ p: "azure", state: state, verifier: verifier, redirect: redirect, zone: detected.zone, preview: preview(), at: Date.now() });
      saveState(g);
      track("dnssec_deploy_clicked", { provider: "azure", route: "oauth" });
      location.assign(azAuthorizeUrl({ clientId: CONFIG.azureClientId, redirect: redirect, state: state, challenge: challenge }));
    });
  }
  function getJson(url, init, what) {
    return fetch(url, init).then(function (r) {
      if (r.status === 404 && init && init.allow404) return null;
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(what + " failed (" + r.status + (j && j.error && j.error.message ? ": " + j.error.message : "") + ").");
        j.__etag = r.headers.get("etag"); return j;
      });
    });
  }
  function gcpApply(token, st, fqdn, desired) {
    var h = { Authorization: "Bearer " + token }, name = fqdn + ".", zdot = st.zone + ".";
    var base = "https://dns.googleapis.com/dns/v1/projects/" + encodeURIComponent(st.project);
    var done = getJson(base + "/managedZones?dnsName=" + encodeURIComponent(zdot), { headers: h }, "Listing your zones").then(function (j) {
      var zones = (j.managedZones || []).filter(function (z) { return z.dnsName === zdot && z.visibility !== "private"; });
      if (zones.length !== 1) throw new Error("Project " + st.project + " has no public Cloud DNS zone for " + st.zone + ". Nothing was changed.");
      var zbase = base + "/managedZones/" + encodeURIComponent(zones[0].name);
      return getJson(zbase + "/rrsets?type=TXT&name=" + encodeURIComponent(name), { headers: h }, "Reading your records").then(function (rj) {
        var ex = (rj.rrsets || []).filter(function (r) { return r.name === name && r.type === "TXT"; })[0] || null;
        var have = ex ? ex.rrdatas.map(parseTxtData) : [];
        return getJson(zbase + "/changes", { method: "POST", headers: { Authorization: h.Authorization, "content-type": "application/json" },
          body: JSON.stringify(gcpChange(name, ex, desired)) }, "Writing your records").then(function () { return deployPlan(desired, have); });
      });
    });
    var revoke = function () {
      return fetch("https://oauth2.googleapis.com/revoke", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "token=" + encodeURIComponent(token) }).then(function (r) { return r.ok; }, function () { return false; });
    };
    return done.then(function (plan) { return revoke().then(function (ok) { plan.revoked = ok; return plan; }); },
      function (e) { return revoke().then(function () { throw e; }); });
  }
  function azApply(code, st, fqdn, desired) {
    var tokenBody = qs([["client_id", CONFIG.azureClientId], ["grant_type", "authorization_code"], ["code", code],
      ["redirect_uri", st.redirect], ["code_verifier", st.verifier], ["scope", AZ_SCOPE]]);
    return getJson("https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
      { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: tokenBody }, "Microsoft sign-in").then(function (t) {
      var h = { Authorization: "Bearer " + t.access_token }, arm = "https://management.azure.com";
      return getJson(arm + "/subscriptions?api-version=2022-12-01", { headers: h }, "Listing your subscriptions").then(function (sj) {
        var subs = (sj.value || []).map(function (x) { return x.subscriptionId; }), found = [];
        return subs.reduce(function (pr, id) {
          return pr.then(function () {
            return getJson(arm + "/subscriptions/" + id + "/providers/Microsoft.Network/dnszones?api-version=2018-05-01", { headers: h }, "Listing zones")
              .then(function (zj) { (zj.value || []).forEach(function (z) { if (z.name === st.zone) found.push(z); }); }, function () {});
          });
        }, Promise.resolve()).then(function () {
          if (found.length !== 1) throw new Error((found.length ? "More than one" : "No") + " Azure DNS zone named " + st.zone + " in the subscriptions you approved. Nothing was changed.");
          var url = arm + found[0].id + "/TXT/" + relativeName(fqdn, st.zone) + "?api-version=2018-05-01";
          return getJson(url, { headers: h, allow404: true }, "Reading your records").then(function (ex) {
            var hdr = { Authorization: h.Authorization, "content-type": "application/json" };
            if (ex && ex.__etag) hdr["If-Match"] = ex.__etag; else hdr["If-None-Match"] = "*";
            return getJson(url, { method: "PUT", headers: hdr, body: JSON.stringify(azRecordBody(ex, desired)) }, "Writing your records")
              .then(function () { var plan = deployPlan(desired, azExisting(ex)); plan.revoked = false; return plan; });
          });
        });
      });
    });
  }
  function handleOAuthReturn() {
    if (!/[?&]oauth=done\b/.test(location.search)) return false;
    var ret = null, st = null;
    try { ret = JSON.parse(sessionStorage.getItem("dnssec-oauth-return") || "null"); st = JSON.parse(sessionStorage.getItem("dnssec-oauth") || "null"); } catch (e) {}
    sessionStorage.removeItem("dnssec-oauth-return"); sessionStorage.removeItem("dnssec-oauth");
    var s = loadState();
    if (s && root.dnssecGen) root.dnssecGen.set(s);
    history.replaceState(null, "", location.pathname + (st && st.preview ? "?dc=preview" : "") + "#generator");
    var msg = $("g-oneclick-msg"), who = st && st.p === "gcp" ? "Google Cloud DNS" : "Azure";
    showResult(msg);
    if (!ret || !st || Date.now() - st.at > 900000) { msg.textContent = "The sign-in expired. Start again."; return true; }
    if (ret.error) { msg.textContent = ret.error === "access_denied" ? "Cancelled at sign-in. Nothing was changed." : "Sign-in reported an error (" + ret.error + "). Nothing was changed."; track("dnssec_deploy_return", { provider: st.p, result: ret.error === "access_denied" ? "cancelled" : "error" }); return true; }
    if (ret.state !== st.state) { msg.textContent = "The sign-in didn't match this page. Nothing was changed. Start again."; return true; }
    var g = gen(), fqdn = "_security." + g.domain;
    msg.textContent = "Writing your records at " + who + "...";
    var run = st.p === "gcp" ? gcpApply(ret.access_token, st, fqdn, g.recs) : azApply(ret.code, st, fqdn, g.recs);
    run.then(function (plan) {
      msg.textContent = "Done at " + who + ": " + plan.add.length + " added, " + plan.remove.length + " removed, " + plan.keep.length + " already right." +
        (st.p === "gcp" ? (plan.revoked ? " Access handed back." : " Couldn't confirm the access was handed back; it expires within the hour.") : " The access expires on its own within the hour.");
      track("dnssec_deploy_return", { provider: st.p, result: "applied" });
      detect().then(function () { verify(1); });
    }, function (e) { msg.textContent = e.message; track("dnssec_deploy_return", { provider: st.p, result: "error" }); });
    return true;
  }
  function cfDeployGo() {
    var g = gen(), c = cfConfig || {};
    if (!c.clientId) { $("g-deploy-msg").textContent = "Preview: the Cloudflare sign-in app isn't set up yet, so this stops here."; return; }
    var verifier = randomString(48), state = randomString(24);
    var redirect = location.origin + CONFIG.cfReturnPath;
    pkceChallenge(verifier).catch(function (e) { $("g-deploy-msg").textContent = e.message; throw e; }).then(function (challenge) {
      try {
        sessionStorage.setItem("dnssec-cf", JSON.stringify({ verifier: verifier, state: state, redirect: redirect, zone: detected.zone,
          host: hostBelowZone(g.domain, detected.zone), preview: preview(), at: Date.now() }));
      } catch (e) {}
      saveState(g);
      track("dnssec_deploy_clicked", { provider: "cloudflare", route: "oauth" });
      location.assign(cfAuthorizeUrl({ authorize: c.authorize, clientId: c.clientId, redirect: redirect, scopes: c.scopes, state: state, challenge: challenge }));
    });
  }
  function awsDeploy() {
    var g = gen();
    if (!g || g.warnings.length) { $("g-deploy-msg").textContent = "Fix the warnings above first."; return; }
    if (g.contacts.length > CONFIG.maxOneClickContacts) { $("g-deploy-msg").textContent = "The AWS button supports up to 3 contacts. Use the AWS CLI command below."; return; }
    var url = awsLaunchUrl(CONFIG.awsTemplateURL || CONFIG.awsPreviewTemplateURL, { domain: g.domain, zone: detected.zone, owner: "_security." + g.domain,
      contacts: g.contacts, policy: g.policy, expires: g.expires });
    track("dnssec_deploy_clicked", { provider: "route53", route: "cloudformation" });
    window.open(url, "_blank", "noopener");
    $("g-deploy-msg").textContent = "AWS opened in a new tab. Come back here and press Check my records once the stack is created.";
  }
  // Land on the result line, and again after load in case the browser restores a scroll position or jumps to an anchor.
  function showResult(msg) {
    var go = function () { msg.scrollIntoView({ block: "center" }); };
    go();
    if (document.readyState !== "complete") window.addEventListener("load", function () { setTimeout(go, 0); }, { once: true });
  }
  function handleCfReturn() {
    if (!/[?&]cf=done\b/.test(location.search)) return false;
    var ret = null, st = null;
    try { ret = JSON.parse(sessionStorage.getItem("dnssec-cf-return") || "null"); st = JSON.parse(sessionStorage.getItem("dnssec-cf") || "null"); } catch (e) {}
    sessionStorage.removeItem("dnssec-cf-return"); sessionStorage.removeItem("dnssec-cf");
    var s = loadState();
    if (s && root.dnssecGen) root.dnssecGen.set(s);
    history.replaceState(null, "", location.pathname + (st && st.preview ? "?dc=preview" : "") + "#generator");
    var msg = $("g-oneclick-msg");
    showResult(msg);
    if (!ret || !st || Date.now() - st.at > 900000) { msg.textContent = "The Cloudflare sign-in expired. Start again."; return true; }
    if (ret.error) { msg.textContent = ret.error === "access_denied" ? "Cancelled at Cloudflare. Nothing was changed." : "Cloudflare reported an error (" + ret.error + "). Nothing was changed."; track("dnssec_deploy_return", { provider: "cloudflare", result: ret.error === "access_denied" ? "cancelled" : "error" }); return true; }
    if (ret.state !== st.state) { msg.textContent = "The sign-in didn't match this page. Nothing was changed. Start again."; return true; }
    var g = gen();
    msg.textContent = "Writing your records at Cloudflare...";
    fetch(CONFIG.worker + "/cf/apply", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: ret.code, code_verifier: st.verifier, redirect_uri: st.redirect, domain: st.zone, host: st.host,
        contacts: g.contacts, policy: g.policy || null, expires: g.expires }) })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || "Deploy failed."); return j; }); })
      .then(function (j) {
        msg.textContent = "Done at Cloudflare: " + j.added.length + " added, " + j.removed.length + " removed, " + j.kept.length + " already right." +
          (j.revoked ? " Access handed back." : " Couldn't confirm the access was handed back; it expires on its own.");
        track("dnssec_deploy_return", { provider: "cloudflare", result: "applied" });
        detect().then(function () { verify(1); });
      })
      .catch(function (e) { msg.textContent = e.message; track("dnssec_deploy_return", { provider: "cloudflare", result: "error" }); });
    return true;
  }

  function saveState(g) {
    try { sessionStorage.setItem(STATE_KEY, JSON.stringify({ domain: g.domain, contacts: g.contacts, policy: g.policy, expiresDate: g.expiresDate, at: Date.now() })); } catch (e) {}
  }
  function loadState() {
    try { var s = JSON.parse(sessionStorage.getItem(STATE_KEY) || "null"); return s && Date.now() - s.at < 3600000 ? s : null; } catch (e) { return null; }
  }

  function oneClick() {
    var g = gen(), msg = $("g-oneclick-msg");
    if (!g || !detected || detected.domain !== g.domain) { msg.textContent = "Run \"Find my DNS provider\" again for this domain."; return; }
    if (g.warnings.length) { msg.textContent = "Fix the warnings above first."; return; }
    msg.textContent = "Preparing your provider's approval page...";
    saveState(g);
    track("dnssec_oneclick_clicked", { provider: detected.provider ? detected.provider.id : "unknown" });
    fetch(CONFIG.worker + "/dc/sign", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        domain: detected.zone, host: hostBelowZone(g.domain, detected.zone),
        contacts: g.contacts, policy: g.policy || null, expires: g.expires
      })
    }).then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || "Signing failed"); return j; }); })
      .then(function (j) { location.assign(j.url); }) // navigate by script: GA4 never sees the URL
      .catch(function (e) { msg.textContent = e.message + " Use the commands or the records table instead."; });
  }

  function verify(attempt) {
    var g = gen(), out = $("g-verify-out");
    attempt = attempt || 0;
    if (!g || !g.domainTyped) { out.textContent = "Enter your domain first."; return; }
    out.textContent = "Checking _security." + g.domain + "...";
    var owner = "_security." + g.domain;
    doh("TXT", owner, 0).then(function (j) {
      var d = diffRecords(g.recs, txtAnswers(j), Date.now());
      if (!d.missing.length) return { d: d, via: "Cloudflare" };
      // Negative answers get cached; ask a second resolver before showing red.
      return doh("TXT", owner, 1).then(function (j2) {
        var d2 = diffRecords(g.recs, txtAnswers(j2), Date.now());
        return d2.missing.length < d.missing.length ? { d: d2, via: "Google" } : { d: d, via: "Cloudflare and Google" };
      }, function () { return { d: d, via: "Cloudflare" }; });
    }).then(function (r) {
      var d = r.d;
      out.textContent = "";
      var ul = el("ul", "vlist");
      d.present.forEach(function (v) { var li = el("li", "ok"); li.appendChild(el("strong", null, "Published ")); li.appendChild(el("code", null, v)); ul.appendChild(li); });
      d.missing.forEach(function (v) { var li = el("li", "miss"); li.appendChild(el("strong", null, "Not found yet ")); li.appendChild(el("code", null, v)); ul.appendChild(li); });
      d.extra.forEach(function (v) { var li = el("li", "extra"); li.appendChild(el("strong", null, "Also published ")); li.appendChild(el("code", null, v)); ul.appendChild(li); });
      out.appendChild(ul);
      var notes = [];
      if (d.duplicateExpires) notes.push("There are " + d.expiresCount + " security_expires records. Delete the old one so researchers see a single expiry date.");
      if (d.expired) notes.push("A published security_expires date has passed.");
      if (d.missing.length) notes.push("Checked through " + r.via + ". New records can take a few minutes to show up (longer if this name was looked up recently). Check again shortly.");
      else notes.push("All your records are live. Checked through " + r.via + ".");
      notes.forEach(function (n) { out.appendChild(el("p", "hint", n)); });
      track("dnssec_verify_result", {
        provider: detected && detected.provider ? detected.provider.id : "unknown",
        result: d.missing.length === 0 ? "pass" : (d.present.length ? "partial" : "missing")
      });
      if (d.missing.length && attempt > 0 && attempt < 4) setTimeout(function () { verify(attempt + 1); }, [0, 10000, 30000, 60000][attempt]);
    }).catch(function (e) { out.textContent = e.message; });
  }

  function handleReturn() {
    var q = location.search;
    if (!/[?&]dc=return\b/.test(q)) return;
    var err = /[?&]error=([^&]*)/.exec(q);
    var s = loadState();
    if (s && root.dnssecGen) root.dnssecGen.set(s);
    history.replaceState(null, "", location.pathname + (preview() ? "?dc=preview" : "") + "#generator");
    var msg = $("g-oneclick-msg");
    showResult(msg);
    if (err) {
      var e = decodeURIComponent(err[1].replace(/\+/g, " "));
      msg.textContent = e === "access_denied" ? "Cancelled at your DNS provider. Nothing was changed." :
        "Your DNS provider reported an error (" + e + "). Nothing may have been changed; use the commands or the records table instead.";
      track("dnssec_oneclick_return", { result: e === "access_denied" ? "cancelled" : "error" });
      return;
    }
    track("dnssec_oneclick_return", { result: "applied" });
    detect().then(function () { verify(1); });
  }

  var lastDomain = null;
  function init() {
    if (!$("g-pub")) return;
    lastDomain = gen() ? gen().domain : null;
    var pick = $("g-recipe-pick");
    RECIPE_PROVIDERS.forEach(function (id) {
      var o = el("option", null, providerById(id).name); o.value = id; pick.appendChild(o);
    });
    pick.addEventListener("change", function () { renderRecipes(pick.value); });
    $("g-detect").addEventListener("click", detect);
    $("g-verify").addEventListener("click", function () { verify(0); });
    $("g-oneclick-btn").addEventListener("click", oneClick);
    $("g-cf-btn").addEventListener("click", function () { deployStart("cloudflare"); });
    $("g-gcp-btn").addEventListener("click", function () { deployStart("gcp"); });
    $("g-az-btn").addEventListener("click", function () { deployStart("azure"); });
    $("g-deploy-go").addEventListener("click", deployGo);
    $("g-aws-btn").addEventListener("click", awsDeploy);
    if (root.dnssecGen) root.dnssecGen.onChange(function () {
      var g = gen();
      if (g && g.domain !== lastDomain) {
        lastDomain = g.domain;
        detected = null; showOneClick(false);
        $("g-detect-out").textContent = ""; $("g-oneclick-msg").textContent = ""; $("g-verify-out").textContent = ""; clearDeploy();
      }
      renderRecipes(pick.value);
    });
    renderRecipes(pick.value);
    if (!handleCfReturn() && !handleOAuthReturn()) handleReturn();
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})(typeof window !== "undefined" ? window : globalThis);
