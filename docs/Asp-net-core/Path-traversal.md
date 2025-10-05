---
id: path-traversal-aspnetcore
title: Path Traversal in ASP.NET Core
description: Vulnerability triage playbook entry for Path Traversal in ASP.NET Core applications, including exploit paths, detection, and remediation techniques.
tags: [security,path-traversal,aspnetcore]
---
---

# Path Traversal 📁🚫

## Description

**Path Traversal** (directory traversal) happens when user-controlled input is used to access files or directories on the filesystem without adequate normalization and validation. Attackers can craft payloads (`../`, `%2e%2e%2f`, absolute paths) to read or write files outside intended directories, exposing secrets or overwriting files.

---

## Attack Scenario 🔍

1. An HTTP endpoint accepts a filename/path (query param, route segment, uploaded filename).
2. Backend joins user input into filesystem operations (read/write/delete) using `Path.Combine` or string concatenation.
3. The attacker supplies traversal characters (`../../secret.txt`) or absolute paths to escape the intended directory.
4. Server returns file contents or modifies files outside the safe directory, leading to data leakage or code execution (if attacker can replace files used by the app).

---

## Applicability ✅ / ❌

**Applicable when:**

* Serving files directly from disk based on user-supplied paths.
* Saving uploads using the original filename without sanitization.
* Using `File.ReadAllText`, `File.Open`, or `PhysicalFileResult` with concatenated user input.
* Web APIs exposing arbitrary file operations (download/delete) using user-controlled path segments.

**Not applicable when:**

* Filenames are strictly mapped from IDs (e.g., lookup table) rather than raw input.
* Files served from trusted sources (cloud storage with signed URLs) and not local FS.
* Proper canonicalization and checks are performed (see remediation).

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — Direct Path Concatenation</summary>

```csharp
// Vulnerable: naive concatenation allows ../../ escape
[HttpGet("download")]
public IActionResult Download(string filename)
{
    var path = "uploads/" + filename; // attacker => filename = "../../secrets/config.json"
    var bytes = System.IO.File.ReadAllBytes(path);
    return File(bytes, "application/octet-stream");
}
```

<summary>Vulnerable Example 2 — Using user-supplied path in File.Open</summary>

```csharp
// Vulnerable: no validation or canonicalization
public string ReadFile(string filepath)
{
    return System.IO.File.ReadAllText(filepath); // filepath controlled by user
}
```

**Common detection keywords / patterns:**

* `System.IO.File.ReadAllBytes`, `ReadAllText`, `File.Open`
* `Path.Combine` used with unvalidated user input (watch out — Path.Combine alone doesn't prevent traversal)
* Using `Request.Path`, route params, or query params directly in file I/O

---

<summary>Safe Example 1 — Canonicalize & Restrict to base directory</summary>

```csharp
// Safe: ensure resolved path starts with base directory
public IActionResult DownloadSafe(string filename)
{
    var baseDir = Path.GetFullPath(Path.Combine(Environment.ContentRootPath, "uploads"));
    var requested = Path.GetFullPath(Path.Combine(baseDir, filename));

    if (!requested.StartsWith(baseDir, StringComparison.OrdinalIgnoreCase))
        return BadRequest("Invalid filename.");

    var bytes = System.IO.File.ReadAllBytes(requested);
    return File(bytes, "application/octet-stream");
}
```

<summary>Safe Example 2 — Map IDs to filenames (avoid raw filenames)</summary>

```csharp
// Safe: use an ID and lookup file name from trusted store
[HttpGet("file/{id:int}")]
public IActionResult GetFile(int id)
{
    var record = _db.Files.Find(id);
    if (record == null) return NotFound();

    var safePath = Path.Combine(_uploadsRoot, record.StoredFileName); // StoredFileName is sanitized on upload
    return PhysicalFile(safePath, "application/octet-stream");
}
```

<summary>Safe Example 3 — Use IFileProvider / PhysicalFileProvider</summary>

```csharp
// Safe: use ASP.NET Core abstractions
var provider = new PhysicalFileProvider(Path.Combine(Environment.ContentRootPath, "uploads"));
var fileInfo = provider.GetFileInfo(safeFileName); // provider prevents escaping base path
if (!fileInfo.Exists) return NotFound();
return PhysicalFile(fileInfo.PhysicalPath, "application/octet-stream");
```

---

## Security Recommendations 🔐

* **Canonicalize paths** with `Path.GetFullPath` and compare to a known base directory.
* **Reject path separators** or traversal patterns in filenames (whitelist characters).
* **Map user input to IDs** rather than raw filenames; store canonical names server-side.
* **Use `IFileProvider` / `PhysicalFileProvider`** to safely resolve files within root.
* **Sanitize upload filenames**: remove path separators, normalize Unicode, limit length.
* **Limit permissions**: run app with least privilege so file reads are restricted.
* **Audit logging** of failed attempts and unusual filenames.

---

## Extra Notes 📚

* **CWE Reference:** CWE-22 — Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal').
* **OWASP:** Path Traversal is a common insecure direct object reference / file access issue.
* **Compliance:** Access to configuration or key files may expose PII or credentials — check GDPR, PCI, etc.

---
