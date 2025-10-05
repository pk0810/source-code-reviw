---
id: express-xxe
title: XML External Entity (XXE) in Express.js
description: XXE risks when parsing XML in Node/Express.
tags: [security, vulnerability, express]
---

# XML External Entity (XXE) in Express.js ⚠️

## Description
XXE risks when parsing XML in Node/Express.

---

## Attack Scenario 🔍
1. Attacker finds an HTTP endpoint that accepts user-controlled input.
2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
- Parsing XML from untrusted sources using `xml2js`, `xmldom`, `libxmljs`, `sax` without disabling external entity resolution or using safe parsers.

**Not applicable when:**
- Only processing JSON or using secure XML parsers/configurations (disabling entity resolver) or defused libs.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: parsing XML with libxmljs default might resolve entities
const libxmljs = require('libxmljs');
app.post('/xml', (req, res) => {
  const xml = req.body;
  const doc = libxmljs.parseXml(xml); // may resolve external entities
  res.send('ok');
});
```


<summary>Safe examples</summary>

```js
// Safe: use a library or parser options that disable external entities, or validate/strip <!DOCTYPE>
const xml = req.body;
if (xml.includes('<!DOCTYPE')) return res.status(400).send('DTDs not allowed');
// or use a safe parser configuration
```


---

## Security Recommendations 🔐
- Disable DTD/entity resolution where possible, reject DTDs before parsing, use secure XML libs or sandboxed parsing, restrict file/network access of process.

---

## Extra Notes 📚
- **CWE:** CWE-611
- **OWASP:** Refer to OWASP guidance for this category.
- **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
