---
id: django-xss
title: XSS in Django
description: Vulnerability triage playbook entry for Cross‑Site Scripting (XSS) in Django applications — attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability, xss, django]
---

# Cross‑Site Scripting (XSS) 😈💬

## Description

XSS allows attackers to inject JavaScript or HTML into pages viewed by other users. Django templates auto-escape by default, but XSS can occur when developers use `|safe`, `mark_safe`, or otherwise inject untrusted HTML into responses, or when client-side code uses `innerHTML` on untrusted strings.

---

## Attack Scenario 🔍

1. User-supplied content (comment, profile) is stored or reflected.
2. Template renders this content without escaping (e.g., `{{ value|safe }}`), or JS inserts it via `innerHTML`.
3. Browser executes the injected script -> cookie theft, actions as victim, UI redressing.

---

## Applicability ✅ / ❌

**Applicable when:**

* Using `|safe` / `mark_safe` on untrusted input.
* Rendering user-controlled strings directly into templates or returning HTML responses built via concatenation.
* Client-side insertion via `innerHTML`, `document.write`, or `$.html()`.

**Not applicable when:**

* Using Django templates `{{ var }}` without `safe`.
* APIs return JSON and clients use `textContent` to insert text.
* User input sanitized and/or sanitized libraries (BLEACH) are used before marking safe.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — using mark_safe</summary>

```
# Vulnerable: marking unsanitized content as safe
from django.utils.safestring import mark_safe

def show_comment(request):
    comment = request.GET.get('c')
    return HttpResponse(mark_safe(comment))  # XSS if comment contains <script>
```

<summary>Vulnerable Example 2 — template with |safe</summary>

```html
<!-- Vulnerable: using safe filter on user content -->
<div>{{ comment|safe }}</div>
```

<summary>Vulnerable Example 3 — client innerHTML</summary>

```javascript
// Vulnerable: using innerHTML with server-provided string
fetch('/api/comment/1').then(r => r.json()).then(d => {
  document.getElementById('c').innerHTML = d.comment;
});
```

**Patterns to search:**

* `mark_safe`, `|safe`, `format_html` with user input
* Controller/views returning constructed HTML with user input
* Client-side `innerHTML`, `document.write`, `$.html()`

---

<summary>Safe Example 1 — template auto-escaping</summary>

```html
<!-- Safe: default auto-escaping -->
<div>{{ comment }}</div>
```

<summary>Safe Example 2 — sanitize with Bleach before allowing HTML</summary>

```
# Safe: sanitize input with bleach
import bleach

ALLOWED = ['p', 'b', 'i', 'ul', 'li', 'a']
def save_comment(text):
    clean = bleach.clean(text, tags=ALLOWED, attributes={'a': ['href']}, strip=True)
    return clean
```

<summary>Safe Example 3 — client-side text insertion</summary>

```javascript
// Safe: use textContent instead of innerHTML
fetch('/api/comment/1').then(r => r.json()).then(d => {
  document.getElementById('c').textContent = d.comment;
});
```

---

## Security Recommendations 🔐

* **Avoid `mark_safe` / `|safe`** unless content is sanitized and from trusted sources.
* **Prefer template auto-escaping** and context-aware escaping (HTML, attribute, JS).
* **Sanitize rich HTML** with well-maintained libraries (e.g., `bleach`) and strict allowlists.
* **Client-side**: use `textContent` or DOM APIs that treat data as text.
* Employ **CSP** and secure cookie flags to reduce impact.

---

## Extra Notes 📚

* **CWE:** CWE‑79 — XSS.
* **OWASP:** XSS defensive guidance.

---