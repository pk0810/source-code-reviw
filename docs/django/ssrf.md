---
id: django-ssrf
title: SSRF in Django
description: Vulnerability triage playbook entry for Server‑Side Request Forgery (SSRF) in Django applications — attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability, ssrf, django]
---

# Server‑Side Request Forgery (SSRF) 🌐🪪

## Description

SSRF arises when an application fetches remote resources (URLs) based on user-supplied input without proper validation, allowing attackers to make the server request internal services (metadata endpoints, internal APIs) or otherwise access/reach restricted networks.

---

## Attack Scenario 🔍

1. App accepts a URL (avatar URL, webhook tester, URL preview).
2. Server uses `requests.get`, `urllib` or similar to fetch the resource directly.
3. Attacker provides internal addresses (e.g., 169.254.169.254 for cloud metadata) or private IPs.
4. Server fetches and exposes the internal response.

---

## Applicability ✅ / ❌

**Applicable when:**

* Using `requests`, `urllib`, `http.client`, or `aiohttp` to fetch user-supplied URLs.
* No allowlist or host/IP validation in place.
* Redirects are followed unchecked.

**Not applicable when:**

* Only fetching content from trusted, whitelisted domains.
* All outbound requests pass through a hardened proxy that enforces policies.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — direct requests.get</summary>

```
# Vulnerable: fetching user-provided URL directly
import requests

def fetch(request):
    url = request.GET.get('url')
    r = requests.get(url, timeout=5)
    return HttpResponse(r.content, content_type=r.headers.get('Content-Type', 'text/plain'))
```

<summary>Vulnerable Example 2 — naive image proxy</summary>

```
# Vulnerable: proxying images without validation
def proxy_image(request):
    url = request.GET.get('image_url')
    r = requests.get(url)
    return HttpResponse(r.content, content_type='image/jpeg')
```

**Patterns to flag:**

* `requests.get`, `urllib.request.urlopen` with user input
* Following redirects by default (requests does)
* No check for private IPs, loopback, or cloud metadata IPs

---

<summary>Safe Example 1 — allowlist and hostname check</summary>

```
# Safe: allowlist hosts
ALLOWED_HOSTS = {'example.com', 'images.example.com'}

def fetch_safe(request):
    url = request.GET.get('url')
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        return HttpResponseBadRequest("Host not allowed")
    r = requests.get(url, timeout=5)
    return HttpResponse(r.content)
```

<summary>Safe Example 2 — resolve DNS and block private IPs</summary>

```
# Safe: verify resolved IPs are public
def is_private(ip):
    # implement RFC1918 / IPv6 checks
    ...

def fetch_safe_dns(request):
    parsed = urlparse(request.GET.get('url'))
    ips = socket.getaddrinfo(parsed.hostname, None)
    for family, _, _, _, sockaddr in ips:
        ip = sockaddr[0]
        if is_private(ip) or ip.startswith('169.254.'):
            return HttpResponseBadRequest("Forbidden")
    r = requests.get(parsed.geturl(), timeout=5)
    return HttpResponse(r.content)
```

<summary>Safe Example 3 — force outbound via proxy/gateway</summary>

```text
# Architectural: route outbound traffic through a proxy that enforces allowlist & blocks metadata IPs
```

---

## Security Recommendations 🔐

* **Use an allowlist** of domains; if impossible, validate resolved IPs and block private ranges and cloud metadata addresses.
* **Disallow non-http/https schemes** (`file://`, `gopher://`).
* **Disable automatic redirects** or validate redirect targets.
* **Route traffic through a hardened egress proxy** that blocks internal addresses.
* **Limit response size and timeouts** to reduce DoS risk.
* **Log and alert** attempts to access internal addresses.

---

## Extra Notes 📚

* **CWE:** CWE‑918 — SSRF.
* **Cloud metadata** (AWS/Azure/GCP) endpoints require special attention.

---
