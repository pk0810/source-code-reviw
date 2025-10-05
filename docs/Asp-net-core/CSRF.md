---
id: csrf-aspnetcore
title: Cross‑Site Request Forgery (CSRF) in ASP.NET Core
description: Vulnerability triage playbook entry for Cross‑Site Request Forgery (CSRF) in ASP.NET Core — attack scenarios, detection clues, and remediation guidance.
tags: [security, vulnerability, csrf, aspnetcore]
---

# Cross‑Site Request Forgery (CSRF) 🔁🛡️

## Description

**CSRF** enables an attacker to cause an authenticated user’s browser to perform unwanted state-changing actions (e.g., change password, transfer funds) by sending requests that the victim’s browser will include cookies/credentials with. In ASP.NET Core, CSRF arises when state-changing endpoints accept cookie-based authentication but lack anti‑forgery protections.

---

## Attack Scenario 🔍

1. Victim is authenticated to `bank.example.com` via cookies.
2. Attacker lures victim to malicious page with a form or JS that issues a request to `bank.example.com/transfer`.
3. Browser includes session cookie automatically; server processes the state-changing action because it only relies on cookie authentication.
4. Funds are transferred or settings changed without the victim’s intent.

---

## Applicability ✅ / ❌

**Applicable when:**

* Session authentication uses cookies (ASP.NET Core Identity, cookie auth).
* State-changing endpoints accept `POST`, `PUT`, `DELETE` (or even `GET` in some apps) and lack anti-forgery token validation.
* API endpoints intended for browsers use cookie auth without CSRF protection.

**Not applicable when:**

* API uses only bearer tokens (Authorization: Bearer) in Authorization header — these are not sent automatically by browsers to cross-site requests.
* Requests use SameSite=strict or lax cookies and the use-case is covered by that policy (but SameSite is NOT a full substitute for server-side anti-forgery).
* Anti-forgery tokens (IAntiforgery) are implemented and validated on state-changing endpoints.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — Controller action without anti-forgery</summary>

```csharp
// Vulnerable: state-changing POST endpoint without [ValidateAntiForgeryToken]
[HttpPost("transfer")]
public IActionResult Transfer([FromForm] TransferModel model)
{
    // uses cookie-based auth; no anti-forgery validation
    DoTransfer(model);
    return Ok();
}
```

<summary>Vulnerable Example 2 — Using GET for state-changing action</summary>

```csharp
// Vulnerable: GET changes server state — highly susceptible to CSRF
[HttpGet("delete-account")]
public IActionResult DeleteAccount()
{
    DeleteUserAccount(User.Identity.Name);
    return Ok();
}
```

**Common detection keywords / patterns:**

* State-changing endpoints (`POST`, `PUT`, `DELETE`) that lack `[ValidateAntiForgeryToken]`.
* Use of `Html.AntiForgeryToken()` in views without corresponding server-side validation.
* Cookie authentication + AJAX endpoints that accept cookie-based sessions and do not verify a CSRF token.

---

<summary>Safe Example 1 — Razor + MVC built-in antiforgery (recommended)</summary>

```csharp
// In Razor form
<form asp-action="Transfer" method="post">
  @Html.AntiForgeryToken()
  <!-- form fields -->
  <button type="submit">Send</button>
</form>

// In controller
[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Transfer(TransferModel model) { ... }
```

<summary>Safe Example 2 — APIs: require Authorization header (Bearer) or custom header</summary>

```csharp
// Safe: API endpoints authenticated with bearer tokens (not automatic browser cookies)
[Authorize(AuthenticationSchemes = JwtBearerDefaults.AuthenticationScheme)]
[HttpPost("api/transfer")]
public IActionResult ApiTransfer([FromBody] TransferModel model) { ... }
```

<summary>Safe Example 3 — AJAX + double-submit or XSRF header</summary>

```javascript
// Client: include custom header set by JS reading cookie
fetch('/api/endpoint', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-CSRF-TOKEN': csrfToken // token obtained from server-rendered page or cookie
  },
  body: JSON.stringify(data)
});
```

```csharp
// Server: validate header token (for SPA scenarios)
[HttpPost]
[ValidateAntiForgeryToken] // works with AJAX if token is sent as header 'RequestVerificationToken'
public IActionResult PostData([FromBody] DataModel model) { ... }
```

---

## Security Recommendations 🔐

* **Use ASP.NET Core’s anti-forgery system**:

  * Add `@Html.AntiForgeryToken()` in forms and decorate actions with `[ValidateAntiForgeryToken]`.
  * For APIs consumed by SPA, send the anti-forgery token in a header (default header: `RequestVerificationToken`).
* **Prefer token-based auth** (Bearer/JWT) for APIs — browsers do not send Authorization headers automatically.
* **Avoid state-changing GET endpoints.**
* **Set cookie flags**: `HttpOnly`, `Secure`, and appropriate `SameSite` (Lax or Strict as appropriate) — but don’t rely on SameSite alone.
* **For third-party integrations**, use HMAC signatures or mutual TLS instead of relying on cookies.
* **Test** with CSRF testing tools and include CSRF checks in CI.

---

## Extra Notes 📚

* **CWE Reference:** CWE‑352 — Cross‑Site Request Forgery (CSRF).
* **OWASP:** CSRF guidance and defenses are documented by OWASP.
* **Compliance:** CSRF that enables unauthorized actions may cause GDPR/PCI incidents if it exposes or changes sensitive data.

---
