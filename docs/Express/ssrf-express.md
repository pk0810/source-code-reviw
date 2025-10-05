---
id: express-ssrf
title: SSRF in Express.js
description: Server-Side Request Forgery risks for Express.js apps fetching user-supplied URLs.
tags: [security, vulnerability, express]
---

# SSRF in Express.js ⚠️

## Description
Server-Side Request Forgery risks for Express.js apps fetching user-supplied URLs.

---

## Attack Scenario 🔍
1. Attacker finds an HTTP endpoint that accepts user-controlled input.
2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
- Server-side code fetching URLs from user input via `node-fetch`, `axios`, `http`/`https` modules without validation; allowing redirects; not checking resolved IPs.

**Not applicable when:**
- Fetching only from allowlisted domains, or routing outbound through proxy that enforces policies.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: fetch user URL directly
app.post('/fetch', async (req, res) => {
  const url = req.body.url;
  const resp = await fetch(url);
  const body = await resp.text();
  res.send(body);
});
```


<summary>Safe examples</summary>

```js
// Safe: allowlist hostnames / validate scheme and resolved IPs
const allowed = new Set(['example.com']);
app.post('/fetch', async (req, res) => {
  const url = new URL(req.body.url);
  if (!allowed.has(url.hostname)) return res.status(400).send('not allowed');
  const resp = await fetch(url.toString(), { redirect: 'manual' });
  res.send(await resp.text());
});
```

```text
// Safe (arch): route outbound through an egress proxy that enforces allowlist/blocks metadata IPs.
```


---

## Security Recommendations 🔐
- Implement domain allowlist, resolve DNS and deny private IPs, disallow dangerous schemes, disable auto-redirects, use proxy for egress control.

---

## Extra Notes 📚
- **CWE:** CWE-918
- **OWASP:** Refer to OWASP guidance for this category.
- **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
