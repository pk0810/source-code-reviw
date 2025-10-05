---
id: express-path-traversal
title: Path Traversal in Express.js
description: Path Traversal from user-controlled file paths in Express.js.
tags: [security, vulnerability, express]
---

# Path Traversal in Express.js ⚠️

## Description
Path Traversal from user-controlled file paths in Express.js.

---

## Attack Scenario 🔍
1. Attacker finds an HTTP endpoint that accepts user-controlled input.
2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
- Serving files from disk using user-supplied filenames or paths (static, downloads, uploads) without canonicalization.

**Not applicable when:**
- Files accessed by ID mapped server-side or served from S3 with signed URLs, or when safe path-joining + checks are enforced.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: naive path join
app.get('/download', (req, res) => {
  const filename = req.query.file; // ../../etc/passwd
  res.sendFile(path.join(__dirname, 'uploads', filename));
});
```


<summary>Safe examples</summary>

```js
// Safe: resolve and check base directory
app.get('/download', (req, res) => {
  const filename = req.query.file;
  const base = path.resolve(__dirname, 'uploads');
  const requested = path.resolve(base, filename);
  if (!requested.startsWith(base + path.sep)) return res.status(400).send('invalid');
  res.sendFile(requested);
});
```

```js
// Safe: map IDs to filenames stored in DB
```


---

## Security Recommendations 🔐
- Canonicalize with `path.resolve`, compare to base directory, sanitize filenames, map IDs to files, use storage services with signed URLs.

---

## Extra Notes 📚
- **CWE:** CWE-22
- **OWASP:** Refer to OWASP guidance for this category.
- **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
