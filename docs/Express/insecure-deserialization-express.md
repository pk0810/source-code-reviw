---
id: express-insecure-deserialization
title: Insecure Deserialization in Express.js
tags: [security, vulnerability, express]
---

# Insecure Deserialization in Express.js ⚠️

## Description
Deserialization risks in Node/Express apps (e.g., eval, node-serialize).

---
## Attack Scenario 🔍
1. Attacker finds an HTTP endpoint that accepts user-controlled input.
2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
- Using `eval`, `vm` on untrusted strings, `serialize-javascript` misuse, or deserializing JS objects from untrusted sources (e.g., `JSON.parse` with prototype pollution risks, `node-serialize` vulnerable library).

**Not applicable when:**
- Using `JSON.parse` on simple data from trusted sources, or using typed schemas and validation (Joi, ajv) and avoiding `eval`/`vm` on untrusted inputs.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: using node-serialize (historical vulnerability)
const serialize = require('node-serialize');
app.post('/upload', (req, res) => {
  const obj = serialize.unserialize(req.body.data); // malicious gadget can execute code
  res.send('ok');
});
```

```js
// Vulnerable: eval on data
const data = req.body.payload;
const obj = eval('(' + data + ')'); // dangerous
```


<summary>Safe examples</summary>

```js
// Safe: use JSON.parse for data-only formats and validate with Joi/ajv
const schema = Joi.object({ name: Joi.string().required() });
const data = JSON.parse(req.body);
const { error } = schema.validate(data);
if (error) return res.status(400).send('bad');
```

```js
// Safe: avoid node-serialize and do not use eval/vm for untrusted content
```


---

## Security Recommendations 🔐
- Avoid `eval`/`vm` on untrusted data; do not use insecure libraries (node-serialize); validate and schema-check all deserialized data; use safe formats (JSON) and signing/encryption for serialized blobs.

---

## Extra Notes 📚
- **CWE:** CWE-502
- **OWASP:** Refer to OWASP guidance for this category.
- **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
