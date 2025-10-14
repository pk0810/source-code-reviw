
---
id: open-redirect-aspnetcore
title: Open Redirect in ASP.NET Core
description: Vulnerability triage playbook entry for Open Redirect in ASP.NET Core applications, including attack scenarios, detection clues, and remediation guidance.
tags:
  - ASP.NET Core
  - Open Redirect
  - Web Security
  - Application Security
---

## 🛑 Vulnerability Name – Open Redirect

### 📘 Description
An **Open Redirect** occurs when an ASP.NET Core application allows user-controlled input to dictate the destination of a redirect without proper validation. Attackers can exploit this to redirect users to malicious websites, facilitating **phishing** or **session hijacking**.

---

### 🎯 Attack Scenario
1. A controller action uses `Redirect()` or `RedirectToAction()` based on a `returnUrl` query parameter.
2. An attacker crafts a link such as:
```

[https://legit-app.com/account/login?returnUrl=https://evil-site.com](https://legit-app.com/account/login?returnUrl=https://evil-site.com)

````
3. After login, the app redirects the victim to the attacker’s site.
4. The victim believes they are still on the legitimate domain.

---

### ⚙️ Applicability

**Applicable when:**
- Redirect URLs are derived from query parameters or request headers.
- The application uses `Redirect(returnUrl)` or `Response.Redirect()` directly.
- The app doesn’t enforce a whitelist or domain validation.

**Not applicable when:**
- Redirect targets are hardcoded or validated against known safe URLs.
- ASP.NET Core’s `Url.IsLocalUrl()` is used before redirection.

---

### 🔍 Detection Clues

**Vulnerable Code Example**
<summary>Vulnerable Redirect Example</summary>

```csharp
public IActionResult Login(string returnUrl)
{
 // ❌ Vulnerable: no validation of returnUrl
 return Redirect(returnUrl);
}
````

**Safe Code Example**

<summary>Safe Redirect Example</summary>

```csharp
public IActionResult Login(string returnUrl)
{
    if (Url.IsLocalUrl(returnUrl))
        return Redirect(returnUrl);

    return RedirectToAction("Index", "Home");
}
```

**Common Indicators**

* Use of `Redirect()` / `Response.Redirect()` with user input.
* Missing validation via `Url.IsLocalUrl()`.

---

### 🛡️ Security Recommendations

* Always validate user-supplied URLs with `Url.IsLocalUrl()`.
* Implement allowlists for permitted redirect destinations.
* Avoid reflecting untrusted URLs in redirects.

---

### 🧾 Extra Notes

* **CWE-601**: URL Redirection to Untrusted Site (‘Open Redirect’)
* **OWASP A10:2021 – Server-Side Request Forgery (SSRF)** (related vector)
* Mitigates phishing and token leakage risks.

````

---

### 🧩 **Path Traversal**

```markdown
---
id: path-traversal-aspnetcore
title: Path Traversal in ASP.NET Core
description: Vulnerability triage playbook entry for Path Traversal in ASP.NET Core applications, including attack scenarios, detection clues, and remediation guidance.
tags:
  - ASP.NET Core
  - Path Traversal
  - File Security
  - Application Security
---

## 🛑 Vulnerability Name – Path Traversal

### 📘 Description
**Path Traversal** occurs when an application constructs file paths using unvalidated user input, allowing attackers to access files outside the intended directory (e.g., `../` sequences).

---

### 🎯 Attack Scenario
1. An ASP.NET Core controller handles file downloads:
   ```csharp
   var path = Path.Combine("uploads", fileName);
   return PhysicalFile(path, "application/octet-stream");
````

2. Attacker supplies `fileName=../../appsettings.json`.
3. The application reads and exposes sensitive configuration files.

---

### ⚙️ Applicability

**Applicable when:**

* File system access uses user-supplied path segments.
* `System.IO` APIs (`File.Open`, `Path.Combine`, etc.) are used without normalization.
* `IFormFile.SaveAs()` saves files to user-controlled paths.

**Not applicable when:**

* Paths are validated or normalized against known directories.
* A storage abstraction (e.g., Azure Blob, AWS S3) isolates user access.

---

### 🔍 Detection Clues

**Vulnerable Code Example**

<summary>Vulnerable File Access Example</summary>

```csharp
public IActionResult Download(string fileName)
{
    var path = Path.Combine("uploads", fileName);
    return PhysicalFile(path, "application/octet-stream");
}
```

**Safe Code Example**

<summary>Safe File Access Example</summary>

```csharp
public IActionResult Download(string fileName)
{
    var uploadsRoot = Path.GetFullPath("uploads");
    var fullPath = Path.GetFullPath(Path.Combine(uploadsRoot, fileName));

    if (!fullPath.StartsWith(uploadsRoot))
        return BadRequest("Invalid file path");

    return PhysicalFile(fullPath, "application/octet-stream");
}
```

**Common Indicators**

* Use of `Path.Combine()` or `File.*()` with request parameters.
* Lack of `Path.GetFullPath()` and prefix validation.

---

### 🛡️ Security Recommendations

* Always normalize and validate paths.
* Restrict access to predefined directories.
* Use virtual storage instead of direct filesystem paths.

---

### 🧾 Extra Notes

* **CWE-22**: Improper Limitation of a Pathname to a Restricted Directory
* **OWASP A05:2021 – Security Misconfiguration**

````

---

### 🧩 **DOM-Based XSS**

```markdown
---
id: dom-xss-aspnetcore
title: DOM-Based XSS in ASP.NET Core
description: Vulnerability triage playbook entry for DOM-Based Cross-Site Scripting (XSS) in ASP.NET Core applications, including attack scenarios, detection clues, and remediation guidance.
tags:
  - ASP.NET Core
  - DOM XSS
  - Client-Side Security
  - JavaScript
---

## 🛑 Vulnerability Name – DOM-Based XSS

### 📘 Description
**DOM-Based Cross-Site Scripting (XSS)** occurs when untrusted data from the DOM (e.g., query strings, fragments) is dynamically inserted into the page without proper sanitization. While primarily a front-end issue, ASP.NET Core apps often serve the JavaScript responsible for it.

---

### 🎯 Attack Scenario
1. A Razor view injects unencoded user data into JavaScript:
   ```html
   <script>
       var user = '@Request.Query["name"]';
       document.getElementById("welcome").innerHTML = "Hi " + user;
   </script>
````

2. Attacker sends:

   ```
   /?name=<img src=x onerror=alert(1)>
   ```
3. Script executes attacker payload in victim’s browser.

---

### ⚙️ Applicability

**Applicable when:**

* Razor or Blazor templates embed unencoded user data in JavaScript or HTML.
* Client-side JS manipulates DOM using `innerHTML`, `document.write()`, or jQuery `.html()`.

**Not applicable when:**

* Output encoding (`@Html.Encode`, `@`, or Tag Helpers) is applied.
* Content Security Policy (CSP) restricts inline scripts.

---

### 🔍 Detection Clues

**Vulnerable Code Example**

<summary>Vulnerable Razor Example</summary>

```html
<script>
    var user = '@Request.Query["name"]';
    document.getElementById("greet").innerHTML = "Hi " + user;
</script>
```

**Safe Code Example**

<summary>Safe Razor Example</summary>

```html
<script>
    var user = '@Html.Raw(JavaScriptEncoder.Default.Encode(Request.Query["name"]))';
    document.getElementById("greet").textContent = "Hi " + user;
</script>
```

**Common Indicators**

* Use of `.innerHTML`, `.html()`, or `document.write()` with untrusted data.
* Direct insertion of request values into scripts.

---

### 🛡️ Security Recommendations

* Use `textContent` instead of `innerHTML`.
* Encode all dynamic data with `JavaScriptEncoder`.
* Apply a strong CSP to prevent inline script execution.

---

### 🧾 Extra Notes

* **CWE-79**: Improper Neutralization of Input During Web Page Generation (‘Cross-site Scripting’)
* **OWASP A03:2021 – Injection**

````

---

### 🧩 **Command Injection**

```markdown
---
id: command-injection-aspnetcore
title: Command Injection in ASP.NET Core
description: Vulnerability triage playbook entry for Command Injection in ASP.NET Core applications, including attack scenarios, detection clues, and remediation guidance.
tags:
  - ASP.NET Core
  - Command Injection
  - OS Security
  - Application Security
---

## 🛑 Vulnerability Name – Command Injection

### 📘 Description
**Command Injection** occurs when untrusted input is used to construct OS-level commands executed via APIs like `Process.Start()`. Attackers can execute arbitrary commands on the server, leading to **remote code execution (RCE)**.

---

### 🎯 Attack Scenario
1. Controller takes a filename from user input:
   ```csharp
   var process = new ProcessStartInfo("cmd.exe", $"/C dir {filename}");
   Process.Start(process);
````

2. Attacker passes:

   ```
   filename=& del C:\inetpub\wwwroot\web.config
   ```
3. The application executes the injected command.

---

### ⚙️ Applicability

**Applicable when:**

* `System.Diagnostics.Process.Start` or similar APIs are used with user input.
* Shell commands or CLI tools are dynamically invoked from controllers or services.

**Not applicable when:**

* Inputs are strictly validated or parameterized.
* Use of safe APIs like `System.IO` or platform-specific libraries instead of shell commands.

---

### 🔍 Detection Clues

**Vulnerable Code Example**

<summary>Vulnerable Command Execution Example</summary>

```csharp
public IActionResult RunCommand(string filename)
{
    var process = new ProcessStartInfo("cmd.exe", $"/C dir {filename}");
    Process.Start(process);
    return Ok();
}
```

**Safe Code Example**

<summary>Safe Command Execution Example</summary>

```csharp
public IActionResult RunCommand(string filename)
{
    if (!Regex.IsMatch(filename, @"^[\w\-.]+$"))
        return BadRequest("Invalid filename");

    var process = new ProcessStartInfo("cmd.exe", "/C dir")
    {
        ArgumentList = { filename }
    };
    Process.Start(process);
    return Ok();
}
```

**Common Indicators**

* Use of `Process.Start()`, `cmd.exe`, `bash`, or PowerShell with interpolated strings.
* Dynamic command building.

---

### 🛡️ Security Recommendations

* Avoid invoking shells; use safe .NET APIs instead.
* Validate and sanitize all user inputs.
* If command execution is required, use `ArgumentList` to separate parameters.
* Enforce least privilege for app runtime users.

---

### 🧾 Extra Notes

* **CWE-78**: Improper Neutralization of Special Elements used in an OS Command (‘OS Command Injection’)
* **OWASP A03:2021 – Injection**

```

---

Would you like me to combine all four into a **single Docusaurus multi-page section** (e.g., `vulnerability-triage/open-redirect.md`, `path-traversal.md`, etc.) with navigation metadata and consistent frontmatter for your documentation site structure?
```

Absolutely — I expanded each vulnerability entry to include **multiple vulnerable code patterns** and **multiple best-practice alternatives** so you can compare at-a-glance. Each vulnerability still follows your requested structure and includes Docusaurus front matter. Code samples are placed inside collapsible `<summary>...</summary>` sections (no `<details>` tag).

> Note: I kept each section compact but added several additional examples per vulnerability (vulnerable patterns and safe replacements). If you want even more examples for any single vulnerability (e.g., file upload edge cases for Path Traversal-like issues, or extra cryptographic key-management patterns), tell me which one and I’ll extend it.

---

# Log Forging

````markdown
---
id: log-forging-aspnetcore
title: Log Forging in ASP.NET Core
description: Vulnerability triage playbook entry for Log Forging in ASP.NET Core applications, including attack scenarios, detection clues, and remediation guidance.
tags: [security, vulnerability, log-forging, aspnetcore]
---

## Vulnerability Name – Log Forging

### Description
Log forging occurs when user-supplied data is written into application logs without proper normalization/escaping. Attackers inject control characters (CR/LF) or structured payloads to forge log entries, hide traces, or confuse responders.

### Attack Scenario
1. App logs user input (username, error messages, headers) via string interpolation.
2. Attacker sends payload containing `\r\n` or JSON that appears as a valid log event.
3. Incident responders miss or mis-interpret attacker activity.

### Applicability
**Applicable when**
- Logging user input with string concatenation/interpolation.
- Logging raw headers, cookies, form data, or exception messages.
- Using plain text log sinks (files, Syslog) without structured logging.

**Not applicable when**
- Using structured logging with templates or properties (Serilog, Microsoft logging with tokens).
- Inputs normalized (strip CR/LF) or escaped before logging.

### Detection Clues
- `LogInformation($"...{userInput}...")`, concatenation, or `ToString()` on untrusted objects.
- Raw writes to log files with `StreamWriter` and `WriteLine(userInput)`.

### Vulnerable & Best-Practice Code Examples

<summary>Vulnerable: Simple concatenation / interpolation</summary>

```csharp
// Vulnerable: direct interpolation - CRLF injection possible
_logger.LogInformation($"Login attempt by user: {username}");

// Vulnerable: concatenation
_logger.LogWarning("Request header: " + Request.Headers["X-Forwarded-For"]);
````

<summary>Vulnerable: Logging entire request/exception objects unfiltered</summary>

```csharp
// Vulnerable: dumping exception with unfiltered message & request body
_logger.LogError("Processing error: " + ex.Message + " Body: " + requestBody);
```

<summary>Vulnerable: Writing to file with raw user data</summary>

```csharp
// Vulnerable: direct write to file
using(var sw = new StreamWriter("app.log", true)) {
    sw.WriteLine($"{DateTime.UtcNow} - {userInput}");
}
```

<summary>Safe: Structured logging + property tokens</summary>

```csharp
// Best practice: structured logging separates message template and property
_logger.LogInformation("Login attempt by user {Username}", username);

// Best practice: log header as property
_logger.LogWarning("Request header X-Forwarded-For {@XForwardedFor}", Request.Headers["X-Forwarded-For"]);
```

<summary>Safe: Normalization + centralized sanitizer</summary>

```csharp
// Central sanitizer example
string NormalizeForLog(string input) =>
    input?.Replace("\r", "\\r").Replace("\n", "\\n") ?? string.Empty;

// Use sanitizer when adding to message or property
_logger.LogInformation("User input: {Input}", NormalizeForLog(userInput));
```

<summary>Safe: Avoid logging sensitive data / use redaction</summary>

```csharp
// Best practice: redact sensitive fields
_logger.LogInformation("Payment attempt card ending {Last4}", MaskCardNumber(cardNumber));

// Helper
string MaskCardNumber(string n) => n?.Length >= 4 ? $"****{n.Substring(n.Length-4)}" : "****";
```

### Security Recommendations

* Use structured logging (message templates + property binding).
* Normalize inputs (replace CR/LF) before writing to logs.
* Redact or avoid logging secrets.
* Use centralized logging helpers/middleware to sanitize incoming values.
* Enforce consistent log formats and use typed properties to prevent injection.

### Extra Notes

* CWE-117 — Improper Output Neutralization for Logs.
* OWASP: Logging and monitoring guidance.

````

---

# Use of Broken / Risky Cryptography

```markdown
---
id: broken-cryptography-aspnetcore
title: Use of Broken or Risky Cryptography in ASP.NET Core
description: Vulnerability triage playbook entry for broken or risky cryptography in ASP.NET Core applications.
tags: [security, vulnerability, cryptography, aspnetcore]
---

## Vulnerability Name – Use of Broken or Risky Cryptography

### Description
Using deprecated or weak cryptographic primitives (MD5, SHA1, DES, ECB mode, predictable IVs, custom schemes) can result in compromised confidentiality, integrity, and authentication.

### Attack Scenario
1. App stores password or token hashes using MD5 or SHA1 with no salt.
2. Attacker obtains hash database and cracks it quickly (rainbow tables, GPU cracking).
3. Compromise of user accounts and downstream systems.

### Applicability
**Applicable when**
- MD5/SHA1 used for password hashing or file integrity.
- Custom cryptography or homegrown key derivation.
- AES used in ECB mode or static IVs.

**Not applicable when**
- Using PBKDF2 / Argon2 / bcrypt for passwords.
- Using AES-GCM or authenticated encryption with proper key/IV management.
- Using ASP.NET Core Data Protection or vetted libraries.

### Detection Clues
- Usage of `MD5.Create()`, `SHA1.Create()`, `DES`, `TripleDES`, or `RijndaelManaged` in code.
- Raw `CryptoStream` usage with insecure parameters.

### Vulnerable & Best-Practice Code Examples

<summary>Vulnerable: MD5 for password hashing</summary>

```csharp
// Vulnerable: MD5, no salt
using(var md5 = MD5.Create()) {
    var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
    var hash = Convert.ToBase64String(bytes);
}
````

<summary>Vulnerable: SHA1 for file hashing and decision-making</summary>

```csharp
// Vulnerable: SHA1 collisions possible
using(var sha1 = SHA1.Create()) {
    var h = sha1.ComputeHash(fileBytes);
}
```

<summary>Vulnerable: AES in ECB mode / static IV</summary>

```csharp
// Vulnerable: ECB mode (stateless, pattern leak)
using(var aes = Aes.Create()) {
    aes.Mode = CipherMode.ECB;
    // ...
}
```

<summary>Safe: PBKDF2 (ASP.NET Core KeyDerivation) for passwords</summary>

```csharp
// Best practice: PBKDF2 with salt
byte[] salt = RandomNumberGenerator.GetBytes(128/8);
var hashed = KeyDerivation.Pbkdf2(password, salt, KeyDerivationPrf.HMACSHA256, 100_000, 32);
```

<summary>Safe: bcrypt/Argon2 via libraries</summary>

```csharp
// Example using BCrypt.Net-Next (nuget) or libsodium wrappers
var hash = BCrypt.Net.BCrypt.HashPassword(password);
if(BCrypt.Net.BCrypt.Verify(password, hash)) { ... }
```

<summary>Safe: AES-GCM with random IV and authenticated encryption</summary>

```csharp
// Best practice: AES-GCM (authenticated), random nonce
using(var aes = new AesGcm(key)) {
    byte[] nonce = RandomNumberGenerator.GetBytes(12);
    byte[] ciphertext = new byte[plaintext.Length];
    byte[] tag = new byte[16];
    aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData: null);
}
```

<summary>Safe: Use ASP.NET Core Data Protection for keys</summary>

```csharp
// Best practice: use built-in Data Protection for ephemeral/persistent key handling
services.AddDataProtection()
        .PersistKeysToFileSystem(new DirectoryInfo(@"\\key-share\keys"))
        .ProtectKeysWithDpapi();
```

### Security Recommendations

* Migrate away from MD5/SHA1/DES/RC4/ECB.
* Use PBKDF2/Argon2/bcrypt for passwords.
* Use authenticated encryption (AES-GCM) for confidentiality + integrity.
* Use vetted libraries and ASP.NET Core's Data Protection API for key management.
* Rotate keys and enforce TLS 1.2+.

### Extra Notes

* CWE-327: Use of a Broken or Risky Cryptographic Algorithm.
* OWASP A02:2021 – Cryptographic Failures.

````

---

# Code Injection

```markdown
---
id: code-injection-aspnetcore
title: Code Injection in ASP.NET Core
description: Vulnerability triage playbook entry for Code Injection in ASP.NET Core applications.
tags: [security, vulnerability, code-injection, aspnetcore]
---

## Vulnerability Name – Code Injection

### Description
Code injection occurs when untrusted input is executed as code (C# eval, Roslyn scripting, reflection with user input, dynamic expression evaluation). This can yield RCE or data exfiltration.

### Attack Scenario
1. App executes `CSharpScript.EvaluateAsync` or uses `Type.InvokeMember` with user data.
2. Attacker supplies code to read files, call OS, or change state.
3. Full compromise of application environment.

### Applicability
**Applicable when**
- Roslyn scripting, runtime compilation or `Eval`-style execution used.
- Dynamic plugin loading without strong validation.
- Expression trees or `Dynamic LINQ` evaluate user input.

**Not applicable when**
- No runtime compilation or evaluation occurs.
- Expression inputs restricted/whitelisted and sandboxed.

### Detection Clues
- APIs: `CSharpScript`, `Microsoft.CodeAnalysis`, `Type.InvokeMember`, `MethodInfo.Invoke`, `Activator.CreateInstance` with user-provided type names.
- Use of `Roslyn` packages or runtime Razor compilation.

### Vulnerable & Best-Practice Code Examples

<summary>Vulnerable: Roslyn evaluate user input directly</summary>

```csharp
// Vulnerable: evaluate arbitrary C# from query string
var result = await CSharpScript.EvaluateAsync(Request.Query["expr"]);
````

<summary>Vulnerable: Reflection invocation with user-controlled type/method</summary>

```csharp
// Vulnerable: user controls typeName and methodName
var t = Type.GetType(Request.Form["typeName"]);
var mi = t?.GetMethod(Request.Form["methodName"]);
mi?.Invoke(null, null);
```

<summary>Vulnerable: Dynamic SQL-ish code generation via concatenation for LINQ/expressions</summary>

```csharp
// Vulnerable: building expression strings for dynamic queries
var filter = "x => x.Name == \"" + Request.Query["name"] + "\"";
var compiled = DynamicExpressionParser.ParseLambda(...) // executes attacker-supplied expression
```

<summary>Safe: Remove dynamic evaluation or use a safe DSL / whitelist</summary>

```csharp
// Best practice: whitelist operations (math-only parser example)
if(!Regex.IsMatch(expr, @"^[0-9+\-*/()\s]+$"))
    return BadRequest("Invalid expression");
var value = EvaluateMath(expr);
```

<summary>Safe: Sandbox and limited API exposure (example using script host with restricted API)</summary>

```csharp
// Safer approach: pre-compile a known script set and only allow parameter passing
// or run scripts in an isolated process with strict permissions and limited APIs.
```

<summary>Safe: Use explicit mapping instead of reflection</summary>

```csharp
// Best practice: avoid reflection; map allowed operations
var map = new Dictionary<string, Func<IActionResult>> {
    ["GetStats"] = () => GetStats(),
    ["RefreshCache"] = () => RefreshCache()
};
if(map.TryGetValue(actionName, out var fn)) return fn();
return BadRequest();
```

### Security Recommendations

* Avoid runtime code execution; prefer precompiled code paths.
* If unavoidable, use heavy sandboxing (separate process, limited user, restricted APIs).
* Whitelist allowed operations and inputs.
* Disable runtime compilation (e.g., Razor runtime compilation) in production where feasible.

### Extra Notes

* CWE-94: Code Injection.
* OWASP A03:2021 – Injection.

````

---

# Template Auto-Escape Disabled (e.g., Jinja autoescape = false)

```markdown
---
id: template-autoescape-disabled-aspnetcore
title: Template Auto-Escape Disabled in ASP.NET Core
description: Vulnerability triage playbook entry for template auto-escape disabled patterns (e.g., Html.Raw / autoescape false) leading to XSS in ASP.NET Core.
tags: [security, vulnerability, xss, template, aspnetcore]
---

## Vulnerability Name – Template Auto-Escape Disabled (XSS risk)

### Description
When template engines render untrusted content without escaping (Razor `Html.Raw`, disabling autoescape), attacker-provided markup/script can execute in users' browsers (XSS).

### Attack Scenario
1. Controller or view renders `Html.Raw(Request.Query["name"])`.
2. Attacker crafts a URL with `<script>` payload.
3. Payload runs in victim browsers, stealing cookies or running actions.

### Applicability
**Applicable when**
- `Html.Raw`, `IHtmlContent` from untrusted sources, or templating autoescape disabled.
- Server-side templates embed user content into inline JS or HTML attributes.

**Not applicable when**
- Use default Razor encoding, Tag Helpers, `@Model.Property` without `Html.Raw`.
- Output sanitized via a robust HTML sanitizer.

### Detection Clues
- Presence of `Html.Raw`, `@Html.Raw(...)`, or use of `IHtmlString`.
- Views constructing HTML from request values.

### Vulnerable & Best-Practice Code Examples

<summary>Vulnerable: Html.Raw with untrusted input</summary>

```csharp
// Vulnerable in Razor view
@Html.Raw(Request.Query["comment"])
````

<summary>Vulnerable: Unencoded interpolation inside script</summary>

```html
<script>
    var name = '@Request.Query["name"]'; // vulnerable if not encoded
    document.getElementById('greet').innerHTML = name;
</script>
```

<summary>Vulnerable: Rendering user-supplied HTML from DB without sanitization</summary>

```csharp
// Vulnerable controller returns DB-stored HTML
return View((object)db.Posts.Find(id).HtmlContent);
```

<summary>Safe: Default Razor encoding / textContent</summary>

```html
// Razor auto-encodes by default
<span>@Model.DisplayName</span>

// In JS use JSON encoding for safe insertion
<script>
    var name = @Json.Serialize(Model.DisplayName); 
    document.getElementById('greet').textContent = name;
</script>
```

<summary>Safe: Sanitize on input or output using an HTML sanitizer</summary>

```csharp
// Example with Ganss.XSS HtmlSanitizer (nuget)
// sanitize before storing or rendering
var sanitizer = new HtmlSanitizer();
var clean = sanitizer.Sanitize(userSubmittedHtml);
```

<summary>Safe: CSP + no-inline-scripts</summary>

```csharp
// Add CSP header to disallow inline scripts and mitigate XSS impact
app.Use(async (ctx, next) => {
    ctx.Response.Headers.Add("Content-Security-Policy", "default-src 'self'; script-src 'self'");
    await next();
});
```

### Security Recommendations

* Never use `Html.Raw` on untrusted data.
* Use Razor's built-in encoding and `textContent` / property binding on client side.
* Sanitize user HTML with a vetted library if user HTML is allowed.
* Enforce CSP to reduce blast radius.

### Extra Notes

* CWE-79: Cross-Site Scripting (XSS).
* OWASP A03:2021 – Injection.

````

---

# Permissive Cross-Domain Policy (CORS)

```markdown
---
id: permissive-cross-domain-policy-aspnetcore
title: Permissive Cross-Domain Policy in ASP.NET Core
description: Vulnerability triage playbook entry for overly permissive Cross-Origin Resource Sharing (CORS) policies in ASP.NET Core.
tags: [security, vulnerability, cors, aspnetcore]
---

## Vulnerability Name – Permissive Cross-Domain Policy

### Description
Overly permissive CORS (e.g., `AllowAnyOrigin`, `*`) allows any website to make cross-origin requests and — if combined with `AllowCredentials()` incorrectly — may leak authenticated sessions to attacker sites.

### Attack Scenario
1. API `AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod()` is enabled.
2. Malicious site issues AJAX calls to the API on behalf of a victim.
3. If cookies/credentials are allowed, the API may accept the request and perform actions.

### Applicability
**Applicable when**
- `AllowAnyOrigin()` used in combination with credentials or sensitive APIs.
- Legacy XML cross-domain policies (`crossdomain.xml`) contain `<allow-access-from domain="*"/>`.

**Not applicable when**
- CORS restricted to whitelist of trusted domains.
- `AllowCredentials()` used only with explicit origins and same-site cookies.

### Detection Clues
- `builder.Services.AddCors(... policy => policy.AllowAnyOrigin() ...)`
- `Access-Control-Allow-Origin: *` on responses.

### Vulnerable & Best-Practice Code Examples

<summary>Vulnerable: Allow all origins</summary>

```csharp
// Vulnerable
services.AddCors(o => o.AddPolicy("AllowAll", builder =>
    builder.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()));
app.UseCors("AllowAll");
````

<summary>Vulnerable: Allow any origin + credentials (misconfiguration)</summary>

```csharp
// Vulnerable: this will throw at runtime in .NET Core if AllowAnyOrigin with AllowCredentials,
// but some apps mistakenly return Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true 
// via custom middleware — that's dangerous.
```

<summary>Safe: Restrict origins to trusted domains</summary>

```csharp
// Best practice: whitelist known origins
services.AddCors(o => o.AddPolicy("TrustedOrigins", builder =>
    builder.WithOrigins("https://app.example.com", "https://admin.example.com")
           .AllowAnyMethod()
           .AllowAnyHeader()
           .AllowCredentials()));
app.UseCors("TrustedOrigins");
```

<summary>Safe: Use SameSite cookies + avoid credentials where possible</summary>

```csharp
// Cookie best practice
services.ConfigureApplicationCookie(opts => {
    opts.Cookie.SameSite = SameSiteMode.Strict;
    opts.Cookie.SecurePolicy = CookieSecurePolicy.Always;
});
```

<summary>Safe: Dynamic origin validation</summary>

```csharp
// Example: dynamic origin check against the allowed list
var allowed = new HashSet<string> { "https://app.example.com" };
services.AddCors(o => o.AddPolicy("Dynamic", builder => builder
    .SetIsOriginAllowed(origin => allowed.Contains(origin))
    .AllowAnyHeader().AllowAnyMethod()
));
```

### Security Recommendations

* Avoid `AllowAnyOrigin()`. Use whitelists.
* Do not enable credentials for wildcard origins.
* Use SameSite cookies and secure cookie flags.
* Review existing `crossdomain.xml` and `clientaccesspolicy.xml` for wildcards.

### Extra Notes

* CWE-942: Permissive Cross-domain Policy with Untrusted Domains.
* OWASP A05:2021 – Security Misconfiguration.

````

---

# LDAP Injection

```markdown
---
id: ldap-injection-aspnetcore
title: LDAP Injection in ASP.NET Core
description: Vulnerability triage playbook entry for LDAP Injection in ASP.NET Core applications.
tags: [security, vulnerability, ldap-injection, aspnetcore]
---

## Vulnerability Name – LDAP Injection

### Description
LDAP Injection occurs where LDAP queries are assembled using unvalidated user input. Attackers can tamper with search filters to bypass authentication or enumerate directory data.

### Attack Scenario
1. App builds filter via string interpolation: `"(uid=" + username + ")"`.
2. Attacker provides `*)(|(objectClass=*))` and query returns all entries or bypasses auth.

### Applicability
**Applicable when**
- Using `System.DirectoryServices.DirectorySearcher` with string-built filters.
- Authenticating by constructing LDAP filter from user input.

**Not applicable when**
- Using parameterized LDAP APIs or escaping user input.
- Using high-level Identity providers that handle query construction.

### Detection Clues
- String concatenation into `DirectorySearcher.Filter`.
- Presence of `*`, `(`, `)` characters in logged inputs correlating with suspicious queries.

### Vulnerable & Best-Practice Code Examples

<summary>Vulnerable: direct filter interpolation</summary>

```csharp
// Vulnerable: direct concatenation
string filter = $"(uid={username})";
var ds = new DirectorySearcher(entry) { Filter = filter };
var result = ds.FindOne();
````

<summary>Vulnerable: building complex filters from multiple fields without escaping</summary>

```csharp
// Vulnerable: concatenating multiple fields
string filter = $"(&(uid={username})(mail={email}))";
```

<summary>Safe: Escape user input for LDAP filters</summary>

```csharp
// Safe: escape filter input
string EscapedLdap(string value) {
    return value
        .Replace("\\", "\\5c")
        .Replace("*", "\\2a")
        .Replace("(", "\\28")
        .Replace(")", "\\29")
        .Replace("\0", "\\00");
}
var filter = $"(uid={EscapedLdap(username)})";
```

<summary>Safe: Use DirectoryServices.AccountManagement or parameterized mechanisms</summary>

```csharp
// Safer: use PrincipalContext for authentication (reduces manual filter usage)
using (var pc = new PrincipalContext(ContextType.Domain, "DOMAIN")) {
    bool valid = pc.ValidateCredentials(username, password);
}
```

<summary>Safe: Validate input against allowed patterns before escaping</summary>

```csharp
// Validate simple username patterns first
if(!Regex.IsMatch(username, @"^[a-zA-Z0-9_\-\.@]+$"))
    return BadRequest("Invalid username");
```

### Security Recommendations

* Escape LDAP filter meta-characters.
* Prefer `PrincipalContext` and managed APIs over raw filter strings.
* Apply input validation and least privilege for LDAP service account.

### Extra Notes

* CWE-90: Improper Neutralization of Special Elements used in an LDAP Query.
* OWASP A03:2021 – Injection.

```

---

If you want:
- these as **separate `.md` files** organized into a Docusaurus folder (I can produce each file content separately named), or
- additional **unit-test snippets** to detect vulnerable patterns, or
- **searchable detection signatures** (SAST rules) for these patterns (Roslyn analyzers or regexes),

tell me which and I’ll generate them next.
```
