---
id: express-hardcoded-secrets
title: Hardcoded Secrets & Passwords in Express.js
description: Hardcoded credentials and secrets in code/config.
tags: [security, vulnerability, express]
---

# Hardcoded Secrets & Passwords in Express.js 🔐

## Description
Hardcoded credentials and secrets in code/config.

---

## Attack Scenario 🔍
1. Attacker finds an HTTP endpoint that accepts user-controlled input.
2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
- Secrets stored in source code (API keys, DB passwords, JWT secret literals), config files checked into VCS, or client-side bundles exposing keys.

**Not applicable when:**
- Secrets stored in env vars, secret managers, or injected at run-time through CI/CD securely.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: hardcoded secret
const JWT_SECRET = 'supersecret123';
const DB_PASS = 'P4ssw0rd';
```


<summary>Safe examples</summary>

```js
// Safe: read from environment variables
const JWT_SECRET = process.env.JWT_SECRET;
const pool = new Pool({ password: process.env.DB_PASSWORD, /* ... */ });
```

```text
// Safe (arch): use HashiCorp Vault / AWS Secrets Manager and inject via IAM roles or env at runtime.
```


---

## Security Recommendations 🔐
- Never commit secrets; use env vars for local dev and secrets managers for production; scan repos for secrets; rotate and limit scope of credentials.

---

## Extra Notes 📚
- **CWE:** CWE-798
- **OWASP:** Refer to OWASP guidance for this category.
- **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
