---
id: django-csrf
title: CSRF in Django
description: Vulnerability triage playbook entry for Cross‑Site Request Forgery (CSRF) in Django applications — attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability,csrf, django]
---

# Cross‑Site Request Forgery (CSRF) 🔁🛡️

## Description

CSRF allows an attacker to trick an authenticated user's browser into performing state-changing requests. Django ships with strong CSRF defenses by default, but developers can accidentally disable or bypass them (e.g., via `@csrf_exempt` or misconfigured APIs). Impact: unauthorized actions performed in victim’s context.

---

## Attack Scenario 🔍

1. Victim is authenticated using session cookies.
2. Attacker crafts a malicious page that issues requests (form submit or JS) to the Django app.
3. Browser sends cookies automatically; if server doesn’t validate a CSRF token, the request succeeds.

---

## Applicability ✅ / ❌

**Applicable when:**

* Views that modify state (POST/PUT/DELETE) are missing CSRF validation.
* Developers use `@csrf_exempt` incorrectly.
* SPA uses cookie-based auth and doesn’t include CSRF token in AJAX headers.
* Forms are rendered without `{% csrf_token %}`.

**Not applicable when:**

* Views use token-based auth (Bearer tokens in Authorization header) and not cookies.
* Django's CSRF middleware is enabled and tokens are present/validated.
* Stateless APIs use secure authentication mechanisms and CORS are configured correctly.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — view without CSRF protection</summary>

```
# Vulnerable: uses session auth but no CSRF enforcement
from django.views.decorators.csrf import csrf_exempt

@csrf_exempt
def transfer(request):
    # state-changing action without CSRF protection

```

<summary>Vulnerable Example 2 — missing csrf_token in template</summary>

```html
<!-- Vulnerable: form missing csrf token -->
<form method="post" action="/transfer/">
  <input name="amount" />
  <button type="submit">Send</button>
</form>
```

<summary>Vulnerable Example 3 — AJAX with cookies but no CSRF header</summary>

```javascript
// Vulnerable: fetch POST without X-CSRFToken header while using session cookie
fetch('/api/transfer/', { method: 'POST', body: JSON.stringify(data), credentials: 'include' });
```

**Patterns to search:**

* Usage of `@csrf_exempt`
* Templates with `<form>` missing `{% csrf_token %}`
* AJAX calls that use `credentials: 'include'` but don't set `X-CSRFToken`

---

<summary>Safe Example 1 — default Django forms / templates</summary>

```html
<!-- Safe: include CSRF token in forms -->
<form method="post" action="/transfer/">
  {% csrf_token %}
  <input name="amount" />
  <button type="submit">Send</button>
</form>
```

<summary>Safe Example 2 — use Django CSRF token with AJAX</summary>

```javascript
// Safe: read CSRF cookie and set header
function getCookie(name) {
  // simple cookie read...
}
const csrftoken = getCookie('csrftoken');

fetch('/api/transfer/', {
  method: 'POST',
  headers: { 'X-CSRFToken': csrftoken, 'Content-Type': 'application/json' },
  credentials: 'include',
  body: JSON.stringify(data)
});
```

<summary>Safe Example 3 — use token-based auth for APIs</summary>

```
# Safe: use DRF token/JWT authentication for APIs (not relying on cookies)
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def api_transfer(request):
    ...
```

---

## Security Recommendations 🔐

* **Keep Django's CSRF middleware enabled** (default).
* **Never use `@csrf_exempt`** on state-changing endpoints unless absolutely necessary and alternatives are mitigated.
* For SPAs: send CSRF token in header (`X-CSRFToken`) and use `csrftoken` cookie from Django templates or endpoint.
* For pure APIs consumed by non-browser clients, **use token-based auth** (Bearer tokens) not cookies.
* **Use SameSite cookie flag** (Lax/Strict) and `HttpOnly`, `Secure`.

---

## Extra Notes 📚

* **CWE:** CWE‑352 — CSRF.
* **OWASP:** CSRF defense guidance.
* **Django docs:** CSRF protection built-in — follow best practices.

---
