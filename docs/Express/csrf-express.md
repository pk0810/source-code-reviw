---
id: express-csrf
title: CSRF in Express.js
description: Cross-Site Request Forgery (CSRF) risks in Express.js apps with cookie-based auth.
tags: [security, vulnerability, express]
---

# CSRF in Express.js ⚠️
---

## Description
 Cross-Site Request Forgery (CSRF) risks in Express.js apps with cookie-based auth.


 ## Attack Scenario 🔍
 1. Attacker finds an HTTP endpoint that accepts user-controlled input.
 2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
 3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
 4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
 - Cookie-based session authentication for state-changing endpoints without CSRF tokens or missing `csurf` middleware.

**Not applicable when:**
 - APIs that use Authorization headers (Bearer tokens) and don't rely on cookies; endpoints protected by same-site + anti-forgery tokens.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: state-changing route relying on cookies with no CSRF protection
app.post('/transfer', (req, res) => {
  // uses req.session.user
  transfer(req.body);
  res.send('ok');
});
```


<summary>Safe examples</summary>

```js
// Safe: use csurf middleware (express-session required)
const csurf = require('csurf');
app.use(require('cookie-parser')());
app.use(require('express-session')({ secret: 'x', resave: false, saveUninitialized: true }));
app.use(csurf({ cookie: true }));

app.get('/form', (req, res) => {
  res.send(`<form method="POST"><input type="hidden" name="_csrf" value="${req.csrfToken()}"/></form>`);
});

app.post('/transfer', (req, res) => {
  // validated by csurf
  res.send('ok');
});
```

```js
// Safe for APIs: use Authorization Bearer tokens (not automatically sent by browser)
app.post('/api/transfer', authenticateBearer, (req, res) => {
  ...
});
```


---

## Security Recommendations 🔐
 - Enable `csurf` for cookie-based sessions; use SameSite and HttpOnly cookies; prefer token-based auth for APIs; avoid state-changing GET endpoints.

---

## Extra Notes 📚
 - **CWE:** CWE-352
 - **OWASP:** Refer to OWASP guidance for this category.
 - **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
