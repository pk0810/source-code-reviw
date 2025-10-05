---
id: ssrf-aspnetcore
title: Server-Side Request Forgery (SSRF) in ASP.NET Core
description: Vulnerability triage playbook entry for Server‑Side Request Forgery (SSRF) in ASP.NET Core — attack scenarios, detection clues, and remediation guidance.
tags: [security, vulnerability, ssrf, aspnetcore]
---

# Server‑Side Request Forgery (SSRF) 🌐🪪

## Description

**SSRF** occurs when an attacker can make the server perform HTTP (or other protocol) requests on their behalf to internal or external systems. In ASP.NET Core, this typically happens when user-supplied URLs/hosts are requested by server code (e.g., via `HttpClient`, `WebClient`, or `SocketsHttpHandler`). SSRF can expose internal services, metadata endpoints (cloud IMDS), or sensitive infrastructure, and can lead to data exfiltration, internal network pivoting, or remote code execution (via chaining).

---

## Attack Scenario 🔍

1. An HTTP endpoint accepts a URL or host (query param, JSON body, file containing URLs).
2. Server code uses `HttpClient`, `WebClient`, or other network APIs to fetch that URL without validating it.
3. Attacker supplies internal addresses (e.g., `http://169.254.169.254/latest/meta-data/`) or `file://`, `gopher://` (depending on handler) or an internal IP like `http://10.0.0.5:2375`.
4. Server performs the request and returns or processes the response, leaking internal data or performing unauthorized actions.
5. Attacker may use redirects or DNS rebinding to access additional internal targets.

---

## Applicability ✅ / ❌

**Applicable when:**

* Server fetches remote content based on user input (image proxy, URL preview, webhook tester, SSR feed, fetcher endpoints).
* `HttpClient`, `WebClient`, `HttpWebRequest`, `SocketsHttpHandler` or custom TCP/UDP sockets are used with user-provided hosts.
* App resolves hostnames with no allowlist or IP checks (including IPv4/IPv6, IPv4-mapped IPv6, and encoded forms).
* Redirects are allowed without validation and can lead to internal addresses.

**Not applicable when:**

* Input is strictly limited to a vetted allowlist of domains/IPs and validated at both DNS and IP levels.
* The application does not perform outbound requests based on user input (user input only stored or displayed).
* Outbound requests are proxied through a hardened gateway that enforces network egress rules and URL validation.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — Simple URL fetch with HttpClient</summary>

```csharp
// Vulnerable: directly using user-supplied URL
[HttpPost("fetch")]
public async Task<IActionResult> Fetch([FromBody] string url)
{
    using var client = new HttpClient();
    var content = await client.GetStringAsync(url); // attacker controls url
    return Content(content);
}
```

<summary>Vulnerable Example 2 — Image proxy without validation</summary>

```csharp
// Vulnerable: naive image proxy
[HttpGet("proxy")]
public async Task<IActionResult> Proxy(string imageUrl)
{
    var bytes = await new HttpClient().GetByteArrayAsync(imageUrl);
    return File(bytes, "image/jpeg");
}
```

<summary>Vulnerable Example 3 — Allowing redirects blindly</summary>

```csharp
// Vulnerable: automatic redirects may hop into internal network
var handler = new HttpClientHandler { AllowAutoRedirect = true };
var client = new HttpClient(handler);
var response = await client.GetAsync(userProvidedUrl);
```

**Common detection keywords / APIs:**

* `HttpClient`, `HttpClient.GetAsync`, `GetStringAsync`, `GetByteArrayAsync`
* `HttpWebRequest`, `WebClient`
* `SocketsHttpHandler`, `HttpClientHandler` (`AllowAutoRedirect`)
* Code that parses/uses `Uri` from untrusted input without host/IP checks

---

<summary>Safe Example 1 — Domain allowlist + IP resolution check (recommended)</summary>

```csharp
// Safe: allowlist domain check + resolve and verify IP is not private
private static readonly HashSet<string> AllowedHosts = new() { "example.com", "images.example.com" };

public async Task<IActionResult> FetchSafe(string url)
{
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        return BadRequest("Invalid URL");

    if (!AllowedHosts.Contains(uri.Host))
        return BadRequest("Host not allowed");

    // Optional: resolve DNS and verify IPs are public & match expected hosts
    using var client = new HttpClient();
    var content = await client.GetStringAsync(uri);
    return Content(content);
}
```

<summary>Safe Example 2 — Block private/internal IPs and disallow dangerous schemes</summary>

```csharp
// Safe: ensure scheme is http/https and IP is not in private ranges
public bool IsAllowedRemote(Uri uri)
{
    if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        return false;

    var hostIPs = Dns.GetHostAddresses(uri.Host);
    foreach (var ip in hostIPs)
    {
        if (IPAddress.IsLoopback(ip) || ip.IsPrivate()) // implement IsPrivate() to check RFC1918/IPv6 equivalents
            return false;
    }
    return true;
}
```

<summary>Safe Example 3 — Use a dedicated egress proxy/firewall</summary>

```text
# Architectural mitigation
- Route all app outbound HTTP(S) traffic through a hardened proxy/gateway.
- The proxy enforces allowlist, header stripping, blocks IMDS, blocks local network, and logs requests.
```

---

## Security Recommendations 🔐

* **Never** perform requests directly to user-supplied URLs without validation.
* **Use an allowlist** of domains (preferred) and resolve DNS to verify returned IPs are expected/public.
* **Deny** private IP ranges, loopback, link-local, and cloud metadata IPs (e.g., 169.254.169.254).
* **Disallow dangerous schemes** (`file://`, `gopher://`, `ftp://`, `dict://`, etc.); only permit `http`/`https` if necessary.
* **Disable automatic redirects** or validate the redirect target before following.
* **Use a proxy/gateway** for outbound requests that enforces security policies and egress controls.
* **Limit response handling** (size limits, timeouts) to avoid DoS.
* **Log and monitor** outbound requests from user-supplied sources and alert on attempts to hit internal addresses.
* **Consider rendering previews server-side by extracting safe metadata** (e.g., content-type, size) via validated sources rather than fetching raw content.

---

## Extra Notes 📚

* **CWE Reference:** CWE‑918 — Server-Side Request Forgery (SSRF).
* **OWASP:** OWASP has an SSRF guidance article describing attack patterns and mitigations.
* **Cloud metadata warning:** In cloud environments (AWS, Azure, GCP) the instance metadata endpoints are high-value targets; block access to metadata service from user-influenced requests.
* **Compliance:** SSRF leading to access of internal PII or secrets can violate GDPR/PCI requirements.

---
