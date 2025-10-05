---
id: express-xss
title: Cross-Site Scripting (XSS) in Express.js
description: XSS risks for Express.js (server and client-side insertion)
tags: [security, vulnerability, express]
---

# Cross-Site Scripting (XSS) in Express.js ⚠️

## Description
XSS risks for Express.js (server and client-side insertion).

---

## Attack Scenario 🔍
1. Attacker finds an HTTP endpoint that accepts user-controlled input.
2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
- Templates or responses that inject user data into HTML without escaping (e.g., Pug/Handlebars with unescaped tags, manual string building) or client-side `innerHTML` from server data.

**Not applicable when:**
- Using templating engines with auto-escaping and inserting text via textContent on the client, or sanitizing rich HTML with trusted libraries.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: building HTML with user input
app.get('/greet', (req, res) => {
  res.send(`<h1>Hello ${req.query.name}</h1>`);
});
```

```html
<!-- Vulnerable client: inserting server data via innerHTML -->
<script>
  fetch('/api/profile').then(r=>r.json()).then(d=>{
document.getElementById('bio').innerHTML = d.bio;
  });
</script>
```


<summary>Safe examples</summary>

```js
// Safe: escape output or use templating engine auto-escaping
const escapeHtml = require('escape-html');
app.get('/greet', (req, res) => {
  res.send(`<h1>Hello ${escapeHtml(req.query.name)}</h1>`);
});
```

```js
// Safe client-side: use textContent
document.getElementById('bio').textContent = d.bio;
```


---

## Security Recommendations 🔐
- Use auto-escaping templates, context-aware encoding, sanitize rich HTML with libraries (DOMPurify on client, sanitize-html on server), CSP and secure cookies.

---

## Extra Notes 📚
- **CWE:** CWE-79
- **OWASP:** Refer to OWASP guidance for this category.
- **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
