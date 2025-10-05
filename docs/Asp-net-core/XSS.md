---
id: xss-aspnetcore
title: Cross-Site Scripting (XSS) in ASP.NET Core
description: Vulnerability triage playbook entry for Cross-Site Scripting (XSS) in ASP.NET Core applications — reflected, stored, and DOM XSS detection and mitigation.
tags: [security, vulnerability, xss,aspnetcore]
---

# Cross-Site Scripting (XSS) 😈💬

## Description

**XSS** allows attackers to inject client-side scripts into web pages viewed by other users. In ASP.NET Core, XSS arises when user input is rendered in HTML without proper output encoding or when untrusted data is inserted into the DOM unsafely on the client. Consequences include session theft, phishing, and CSRF elevation.

---

## Attack Scenario 🔍

1. User-supplied data (query param, form, comment, profile) is stored or reflected.
2. The app outputs this data into an HTML response or returns JSON consumed unsafely by client JS (e.g., `innerHTML` with unescaped data).
3. If output is not HTML-encoded or is rendered via `Html.Raw`, the attacker’s payload (`<script>...</script>`, `"><img src=x onerror=...>`) executes in victims’ browsers.
4. Results: cookie/session theft, actions on behalf of user, or drive-by installs.

---

## Applicability ✅ / ❌

**Applicable when:**

* Server-side rendering uses `Html.Raw`, or manually builds HTML strings including user input.
* JavaScript on clients injects server data into DOM using `innerHTML`, `document.write`, or jQuery `.html()` without sanitization.
* Inputs are stored (comments, profiles) and later displayed (stored XSS) or echoed back immediately (reflected XSS).
* Content types `text/html` are returned containing unescaped data.

**Not applicable when:**

* Razor views use `@variable` (default auto-encoding) and no `Html.Raw` is used.
* API returns `application/json` and client JavaScript safely parses and inserts text via `textContent` or creates DOM nodes securely.
* Proper output encoding and CSP are implemented and validated.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — Razor with Html.Raw</summary>

```csharp
// Vulnerable: Html.Raw bypasses Razor encoding
@{
    var comment = Request.Query["comment"];
}
<div>@Html.Raw(comment)</div> <!-- attacker can supply <script>... -->
```

<summary>Vulnerable Example 2 — Returning HTML from controller</summary>

```csharp
// Vulnerable: controller builds HTML string containing user input
[HttpGet("greet")]
public ContentResult Greet(string name)
{
    var html = $"<h1>Hello {name}</h1>"; // name not encoded
    return Content(html, "text/html");
}
```

<summary>Vulnerable Example 3 — DOM XSS via innerHTML</summary>

```javascript
// Vulnerable client-side usage
fetch("/api/profile/1")
  .then(r => r.json())
  .then(data => {
    document.getElementById("bio").innerHTML = data.bio; // if bio contains <script> — executed
  });
```

**Keywords / patterns to search:**

* `Html.Raw`, `IHtmlContent` constructed from user input
* `Response.ContentType = "text/html"` with concatenated input
* Client-side `innerHTML`, `document.write`, `jQuery .html()`
* Unencoded template literals or string concatenation inserting variables into HTML

---

<summary>Safe Example 1 — Razor auto-encoding (recommended)</summary>

```csharp
// Safe: Razor automatically HTML-encodes variables
@{
    var comment = Model.Comment; // user input
}
<div>@comment</div> <!-- encoded by default -->
```

<summary>Safe Example 2 — Explicit encoding in controller</summary>

```csharp
// Safe: use HtmlEncoder to encode before building HTML
[HttpGet("greet-safe")]
public ContentResult GreetSafe(string name)
{
    var encoded = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(name);
    var html = $"<h1>Hello {encoded}</h1>";
    return Content(html, "text/html");
}
```

<summary>Safe Example 3 — Safe client DOM insertion</summary>

```javascript
// Safe: use textContent or setAttribute rather than innerHTML
fetch("/api/profile/1")
  .then(r => r.json())
  .then(data => {
    document.getElementById("bio").textContent = data.bio; // safe: treats as text
  });
```

<summary>Safe Example 4 — Use a well-tested sanitizer for HTML if HTML is allowed</summary>

```csharp
// Safe: sanitize rich HTML on input or before render (example using Ganss.XSS)
var sanitizer = new HtmlSanitizer();
var safeHtml = sanitizer.Sanitize(userProvidedHtml);
viewModel.SanitizedContent = safeHtml;
```

---

## Security Recommendations 🔐

* **Prefer automatic encoding**: Razor `@variable` is encoded by default — avoid `Html.Raw`.
* **Use output encoding**: `HtmlEncoder.Default.Encode(...)` when constructing HTML in code.
* **Sanitize HTML** if rich HTML input is permitted — use well-maintained libs (e.g., Ganss.XSS) with strict allowlists.
* **Client-side safety**: use `textContent`, `setAttribute`, or DOM APIs that don't parse HTML instead of `innerHTML`.
* **CSP (Content Security Policy)**: add CSP headers to mitigate impact of injected scripts.
* **HttpOnly & Secure cookies** to reduce session theft risk.
* **Validate input length and type** and apply context-aware encoding (HTML, attribute, JavaScript, URL).
* **Use security headers**: X-Content-Type-Options, Referrer-Policy, etc.
* **Logging & monitoring**: detect payload patterns and high-risk user submissions.

---

## Extra Notes 📚

* **CWE Reference:** CWE-79 — Cross-site Scripting (XSS).
* **OWASP:** XSS is in OWASP Top 10 (A07:2021 or relevant depending on version).
* **Compliance:** XSS leading to data exfiltration or account takeover may impact GDPR, PCI compliance.

---

