Below is a consistent, ready-to-use **vulnerability triage playbook** for **Spring Boot** applications covering the six vulnerabilities you listed.
Each entry follows the same structure you requested and includes **multiple vulnerable examples** and **multiple secure patterns** in collapsible code blocks (using `<summary>...</summary>`). Use these as triage references, SAST rule guidance, or remediation checklists.

---

# Open Redirect

## Vulnerability Name – Open Redirect

### Description

An **Open Redirect** arises when an application redirects users to a URL that is derived from untrusted input (query params, headers) without validation. In Spring Boot this typically happens when controllers call `redirect:` or `HttpServletResponse.sendRedirect()` using user-controlled values. Attackers can use this to phish users or bypass security controls.

### Attack Scenario

1. A user visits `https://app.example.com/login?returnUrl=https://evil.com`.
2. After authentication, the app redirects to `returnUrl` without validation.
3. Victim is sent to attacker site which can steal credentials or tokens (phishing) or perform CSRF-style follow-ups.

### Applicability

**Applicable when**

* `returnUrl` or similar parameters are directly passed to `return "redirect:" + url;` or `response.sendRedirect(url)`.
* Redirects are built using `UriComponentsBuilder` with user input without validation.
* Controller-level logic in REST MVC, Thymeleaf controllers, or filters implement redirect behavior.

**Not applicable when**

* Redirect targets are internal and validated using a local/whitelist check.
* `UrlUtils.isAbsoluteUrl()` is used to detect external URLs and reject them accordingly.
* A mapping of safe route names/IDs is used instead of raw URLs.

### Detection Clues

* Use of `redirect:` prefix with concatenated strings.
* Calls to `HttpServletResponse.sendRedirect(request.getParameter("..."))`.
* `UriComponentsBuilder.fromUriString(userInput)` or `new URI(userInput)` used with user input.

<summary>Vulnerable: Basic redirect from request param</summary>

```java
@GetMapping("/login")
public String login(@RequestParam(required=false) String returnUrl) {
    // Vulnerable: unvalidated redirect
    return "redirect:" + returnUrl;
}
```

<summary>Vulnerable: Redirect in filter using header</summary>

```java
@Override
public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) {
    HttpServletResponse resp = (HttpServletResponse) res;
    HttpServletRequest request = (HttpServletRequest) req;
    String dest = request.getHeader("X-Redirect-To");
    if (dest != null) {
        // Vulnerable
        resp.sendRedirect(dest);
        return;
    }
    chain.doFilter(req, res);
}
```

<summary>Safe: Use `isLocalUrl` / whitelist</summary>

```java
@GetMapping("/login")
public String login(@RequestParam(required=false) String returnUrl, HttpServletRequest req) {
    if (StringUtils.hasText(returnUrl) && isSafeRedirect(returnUrl, req)) {
        return "redirect:" + returnUrl;
    }
    return "redirect:/";
}

private boolean isSafeRedirect(String url, HttpServletRequest req) {
    // allow only relative/local paths or check a whitelist of domains
    if (url.startsWith("/") && !url.startsWith("//")) return true;
    // optional: check allowed host list for absolute URLs
    return false;
}
```

<summary>Safe: Map named destinations (preferred)</summary>

```java
@GetMapping("/login")
public String login(@RequestParam(required=false) String dest) {
    var map = Map.of("home","/","dashboard","/dashboard");
    return "redirect:" + map.getOrDefault(dest,"/");
}
```

### Security Recommendations

* Prefer named destinations (IDs) instead of raw URLs.
* If absolute URLs must be allowed, maintain a strict allowlist of domains.
* Reject URLs with schemes other than `http/https` and reject protocol-relative (`//`) URLs.
* Use `UriComponentsBuilder` + `java.net.URI` parsing and confirm host/port match an allowlist for absolute redirects.
* Log and monitor unusual redirect values.

### Extra Notes

* CWE-601 — URL Redirection to Untrusted Site (Open Redirect).
* OWASP Top 10: Open redirects are often used to facilitate phishing/social engineering.

---

# Path Traversal

## Vulnerability Name – Path Traversal (Directory Traversal)

### Description

**Path Traversal** occurs when user input is used to build filesystem paths without proper normalization or restriction, allowing access to files outside intended directories (e.g., `../etc/passwd`). In Spring Boot this commonly appears in file download, file upload, and static file-serving code.

### Attack Scenario

1. An endpoint accepts `file` parameter and reads `uploads/` + `file`.
2. Attacker requests `file=../../application.properties` or `file=%2e%2e%2f%2e%2e%2f...`.
3. The app returns arbitrary local files (secrets, configs).

### Applicability

**Applicable when**

* Controllers use `new File(baseDir, userInput)` or `Paths.get(baseDir, userInput)` without normalization.
* File-serving code returns `Resource` or streams files directly.
* `ServletContext.getResourceAsStream()` or `ClassPathResource` used incorrectly with user input.

**Not applicable when**

* Paths are canonicalized and checked to be inside a base directory.
* Files are stored/retrieved by ID mapping to safe locations rather than raw filenames.
* Using storage services (S3, DB) that isolate resources per user and do not expose filesystem paths.

### Detection Clues

* `new File(base, filename)`, `Paths.get(base, filename)`, `Files.readAllBytes(path)` with user input.
* Use of `..`, `%2e%2e`, or directory separators in user-supplied fields in logs/requests.

<summary>Vulnerable: Simple download using filename param</summary>

```java
@GetMapping("/download")
public ResponseEntity<Resource> download(@RequestParam String filename) throws IOException {
    Path base = Paths.get("uploads");
    Path file = base.resolve(filename); // vulnerable
    Resource resource = new UrlResource(file.toUri());
    return ResponseEntity.ok().body(resource);
}
```

<summary>Vulnerable: Saving upload to path constructed from filename</summary>

```java
@PostMapping("/upload")
public String upload(MultipartFile file) throws IOException {
    Path base = Paths.get("uploads");
    Files.copy(file.getInputStream(), base.resolve(file.getOriginalFilename()));
    return "ok";
}
```

<summary>Safe: Canonicalize and verify base dir containment</summary>

```java
@GetMapping("/download")
public ResponseEntity<Resource> download(@RequestParam String filename) throws IOException {
    Path base = Paths.get("uploads").toAbsolutePath().normalize();
    Path resolved = base.resolve(filename).normalize();
    if (!resolved.startsWith(base)) {
        return ResponseEntity.badRequest().build();
    }
    Resource resource = new UrlResource(resolved.toUri());
    return ResponseEntity.ok().body(resource);
}
```

<summary>Safe: Map IDs to stored paths and forbid direct filenames</summary>

```java
@GetMapping("/download/{id}")
public ResponseEntity<Resource> downloadById(@PathVariable String id) {
    // lookup metadata store: file path is trusted and not constructed from user input
    StoredFile f = fileService.findById(id);
    Resource resource = fileService.loadAsResource(f);
    return ResponseEntity.ok().body(resource);
}
```

### Security Recommendations

* Never use raw filenames supplied by users to access the filesystem.
* Use `Path.normalize()`/`toRealPath()` and ensure the resolved path is a child of the intended base directory.
* Prefer opaque IDs pointing to server-managed locations.
* Restrict file types and enforce size limits; validate file names for allowed characters if used.
* Scan uploads and apply antivirus/anti-malware if appropriate.

### Extra Notes

* CWE-22 — Improper Limitation of a Pathname to a Restricted Directory.
* Consider filesystem permission hardening and container isolation in deployment.

---

# XSS (Reflected / Stored)

## Vulnerability Name – Cross-Site Scripting (XSS)

### Description

**XSS** occurs when untrusted input is included in HTML pages without proper escaping/encoding, enabling execution of attacker-controlled scripts in victims’ browsers. In Spring Boot, server-side templates (Thymeleaf, JSP) and JSON endpoints that render HTML can be sources of XSS.

### Attack Scenario

1. **Reflected XSS:** A search endpoint reflects `q` parameter into HTML response without encoding. Attacker sends a malicious `q` link and convinces a victim to click it.
2. **Stored XSS:** A blog comment is stored in DB and later rendered via Thymeleaf using `th:utext` or `th:utext="${comment.content}"` (unescaped). Visitors see the injected script.

### Applicability

**Applicable when**

* Views use unescaped template functions (`th:utext`, `@HtmlRaw`-like features) or `Model` properties are inserted into inline JavaScript without JSON encoding.
* Returning HTML fragments populated with user data (email previews, comment systems).
* Using old JSP/Scriptlets or manual string concatenation to build HTML.

**Not applicable when**

* Output encoding is applied (`th:text`, proper escaping).
* Content sanitized server-side (e.g., `OWASP Java HTML Sanitizer`) before storing or rendering.
* Using CSP and other mitigations as defense-in-depth.

### Detection Clues

* Template use of unescaped insertion (`th:utext`, `${rawHtml}`).
* Use of `String.format` or concatenation to produce HTML responses with user input.
* Logged requests with `<script>` fragments that later appear in responses.

<summary>Vulnerable: Reflected XSS in controller building an HTML response</summary>

```java
@GetMapping("/search")
@ResponseBody
public String search(@RequestParam String q) {
    // Vulnerable: directly embedding user input into HTML
    return "<html><body>Results for: " + q + "</body></html>";
}
```

<summary>Vulnerable: Stored XSS via Thymeleaf unescaped output</summary>

```html
<!-- Vulnerable: th:utext renders without escaping -->
<div th:utext="${comment.content}"></div>
```

<summary>Safe: Use template engine escaping / encode JS with JSON serialization</summary>

```html
<!-- Safe: use th:text (escaped) -->
<div th:text="${comment.content}"></div>
```

```java
// Safe: JSON-serialize data for inline JS
<script th:inline="javascript">
    /*<![CDATA[*/
    var name = /*[[${T(org.springframework.web.util.HtmlUtils).htmlEscape(user.name)}]]*/ "fallback";
    // or better: var data = [[${@mapper.writeValueAsString(model)}]];
    /*]]>*/
</script>
```

<summary>Safe: Sanitize on input or before render</summary>

```java
// Example: sanitize comment before saving
String clean = htmlSanitizer.sanitize(commentDto.getContent());
comment.setContent(clean);
commentRepository.save(comment);
```

### Security Recommendations

* Use framework escaping: Thymeleaf `th:text`, not `th:utext`.
* Encode values for the correct context: HTML encode for HTML, JS encode for inline JS, attribute encode for attributes.
* If rich HTML is required, sanitize using a vetted library (OWASP Java HTML Sanitizer) and restrict allowed tags/attributes.
* Add CSP headers to reduce impact of XSS.
* Validate and normalize user inputs; use HTTPOnly cookies for session tokens.

### Extra Notes

* CWE-79 — Improper Neutralization of Input During Web Page Generation (XSS).
* OWASP Top 10: XSS is an injection risk that remains common.

---

# DOM-Based XSS

## Vulnerability Name – DOM-Based Cross-Site Scripting (DOM XSS)

### Description

**DOM-Based XSS** is a client-side vulnerability where untrusted data from the DOM (URL fragments, query params, `location.hash`, `document.referrer`) is used by client-side JavaScript to modify the DOM insecurely (e.g., `innerHTML`), leading to XSS. Spring Boot may inadvertently serve JavaScript that performs unsafe DOM operations.

### Attack Scenario

1. Spring Boot serves a page with client-side script that reads `location.hash` and writes to page via `innerHTML`.
2. Attacker crafts a URL `https://app.example.com/page#<img src=x onerror=...>` and convinces victim to open it.
3. Script executes payload in victim’s browser.

### Applicability

**Applicable when**

* Server templates or static JS shipped by the app use `innerHTML`, `document.write`, or `.insertAdjacentHTML()` with untrusted DOM data.
* Single-page apps served by Spring Boot include vulnerable client-side code.
* Client code relies on `location.search` or `location.hash` without sanitization.

**Not applicable when**

* Client code uses safe DOM APIs (`textContent`, `setAttribute`) and sanitizes inputs.
* The app uses secure frameworks that auto-escape or a CSP that forbids inline script execution.

### Detection Clues

* JS code using `innerHTML = location.hash.slice(...)` or `document.write(location.search)` etc.
* Lines in static JS or templates invoking `.innerHTML`, `.outerHTML`, `document.write`, `.insertAdjacentHTML` with values derived from `location`.

<summary>Vulnerable: Serving JS that uses location.hash unsafely</summary>

```html
<!-- Served by Spring Boot static resources or templates -->
<script>
  // Vulnerable: directly using hash in DOM
  document.getElementById('msg').innerHTML = location.hash.substring(1);
</script>
```

<summary>Vulnerable: Using query param in inline JS without serialization</summary>

```html
<script>
  var name = new URLSearchParams(location.search).get('name');
  document.getElementById('greet').innerHTML = "Hello " + name; // vulnerable
</script>
```

<summary>Safe: Use textContent or safe templating and sanitize</summary>

```html
<script>
  var name = new URLSearchParams(location.search).get('name') || '';
  document.getElementById('greet').textContent = "Hello " + name; // safe
</script>
```

<summary>Safe: Sanitize/encode before injection</summary>

```html
<script src="/static/sanitizer.js"></script>
<script>
  var name = new URLSearchParams(location.search).get('name') || '';
  document.getElementById('greet').innerHTML = sanitizeForHtml(name);
</script>
```

### Security Recommendations

* Use DOM APIs that treat content as text (`textContent`, `value`) instead of HTML.
* Sanitize or JSON-encode data passed from server to client.
* Consider CSP to prevent inline script execution and reduce impact.
* Review static JS files and templates for unsafe DOM sinks.
* Educate front-end developers about context-sensitive encoding.

### Extra Notes

* DOM XSS is a client-side issue but often originates from how server delivers JS or data; coordinate front-end + back-end fixes.
* OWASP DOM XSS Prevention Cheat Sheet is a good reference.

---

# Improper Certificate Validation

## Vulnerability Name – Improper Certificate Validation (SSL/TLS Validation Bypass)

### Description

Improper certificate validation arises when a client (or server) accepts TLS certificates without verifying hostname, chain, or revocation—commonly due to custom `TrustManager`, disabling hostname verification, or accepting all certificates. In Spring Boot, this affects RestTemplate/WebClient, embedded Tomcat/Jetty configuration, or outbound HTTPS calls and can enable MITM attacks.

### Attack Scenario

1. Application makes HTTPS calls to `https://api.example.com` using a `RestTemplate` configured with a permissive `TrustStrategy` or with `setHostnameVerifier((a,b)->true)`.
2. Attacker performs MITM with a self-signed cert; the app accepts it and transmits secrets or credentials.
3. Sensitive data or tokens are intercepted.

### Applicability

**Applicable when**

* `RestTemplate` or `WebClient` is configured to trust all certs (for dev/test) and this configuration leaks to production.
* Custom `X509TrustManager` / `TrustStrategy` is implemented to disable validation.
* Hostname verification disabled via `SSLContext` or `setHostnameVerifier`.

**Not applicable when**

* Using default JVM truststore and standard hostname verification.
* Pinning certificates or using mutual TLS correctly where required.

### Detection Clues

* Code that creates `SSLContext` with `TrustStrategy` that returns true.
* Calls to `HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE)` or `javax.net.ssl.HostnameVerifier` that always return true.
* Test-only flags like `trustAllCertificates=true` in configs present in production.

<summary>Vulnerable: RestTemplate trusting all certs</summary>

```java
// Vulnerable: trusts all certs (no validation)
SSLContext sslContext = SSLContexts.custom()
    .loadTrustMaterial(new TrustStrategy() {
        public boolean isTrusted(X509Certificate[] chain, String authType) { return true; }
    }).build();

CloseableHttpClient client = HttpClients.custom()
    .setSSLContext(sslContext)
    .setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE)
    .build();

HttpComponentsClientHttpRequestFactory requestFactory =
    new HttpComponentsClientHttpRequestFactory(client);
RestTemplate rt = new RestTemplate(requestFactory);
```

<summary>Safe: Use default truststore or explicit truststore and hostname verification</summary>

```java
// Safe: default SSL context (JVM truststore) + no disabled hostname verifier
RestTemplate rt = new RestTemplate(); // uses default secure settings

// or: load an explicit truststore for cert pinning
KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
try (InputStream is = new FileInputStream("truststore.jks")) {
    trustStore.load(is, "password".toCharArray());
}
SSLContext sslContext = SSLContexts.custom().loadTrustMaterial(trustStore, null).build();
```

<summary>Safe: Certificate pinning / trust manager that enforces chain + hostname</summary>

```java
// Use standard trust manager with pinned certs, and do not bypass hostname verification
HttpClientBuilder.create()
    .setSSLContext(sslContext) // built with known truststore
    .build();
```

### Security Recommendations

* Never disable certificate validation in production. Use such changes only in isolated test environments.
* Use JVM truststore or an explicitly managed truststore for production which contains trusted CA or pinned certs.
* Prefer mutual TLS for high-sensitivity services.
* Monitor and prevent insecure `TrustManager`/`HostnameVerifier` patterns via code review or SAST.
* Rotate truststores and ensure proper certificate lifecycle management.

### Extra Notes

* CWE-295 — Improper Certificate Validation.
* OWASP Transport Layer Protection recommendations: validate certificates and use strong TLS versions.

---

# Command Injection

## Vulnerability Name – OS Command Injection

### Description

**Command Injection** occurs when an application builds operating-system commands using unsanitized user input and executes them (e.g., via `Runtime.exec()`, `ProcessBuilder`). In Spring Boot, controllers or services that invoke shell commands using user parameters can be exploited to execute arbitrary OS commands.

### Attack Scenario

1. A controller runs `Runtime.getRuntime().exec("ping " + host)` where `host` is user-controlled.
2. Attacker sends `host=;rm -rf /` or uses shell metacharacters (on windows other payloads) to execute arbitrary commands.
3. The application executes injected commands leading to data loss or RCE.

### Applicability

**Applicable when**

* `Runtime.exec`, `ProcessBuilder` constructed with concatenated strings containing user input.
* Use of `sh -c` or `cmd /c` wrappers that pass through arguments to shell.
* File upload processors, image processors, or admin endpoints invoke OS utilities with user parameters.

**Not applicable when**

* Passing user input as separate `String[]` args to `ProcessBuilder` (avoids shell interpolation) and validating input.
* Using pure Java APIs for tasks (e.g., java.net APIs, ImageIO) instead of shelling out.

### Detection Clues

* Use of `Runtime.getRuntime().exec(...)`, `ProcessBuilder`, or commands built with `String.format`/concatenation.
* Presence of `sh -c`, `bash -c`, `cmd.exe /c` invocation patterns.

<summary>Vulnerable: Building shell command via concatenation</summary>

```java
@GetMapping("/ping")
public String ping(@RequestParam String host) throws IOException {
    // Vulnerable: direct concatenation -> shell injection possible
    Process p = Runtime.getRuntime().exec("ping -c 4 " + host);
    // read output...
    return "ok";
}
```

<summary>Vulnerable: Using bash -c with user input</summary>

```java
String cmd = "bash -c \"ls " + dir + "\"";
Runtime.getRuntime().exec(cmd);
```

<summary>Safe: Use argument array and validate input</summary>

```java
@GetMapping("/ping")
public String ping(@RequestParam String host) throws IOException, InterruptedException {
    if (!host.matches("[a-zA-Z0-9.\\-]+")) {
        throw new IllegalArgumentException("Invalid host");
    }
    ProcessBuilder pb = new ProcessBuilder("ping", "-c", "4", host); // args separated
    Process p = pb.start();
    // read output...
    return "ok";
}
```

<summary>Safe: Avoid shelling out — use Java APIs</summary>

```java
// For networking checks, use Java API instead of ping command
InetAddress addr = InetAddress.getByName(host);
boolean reachable = addr.isReachable(5000);
```

### Security Recommendations

* Avoid invoking shell commands when possible — use platform APIs.
* If shell commands are required, avoid shell wrappers and pass user inputs as discrete arguments (`ProcessBuilder` with list).
* Strictly validate and whitelist allowed input patterns (no metacharacters).
* Run processes with least privilege, in isolated containers, and with resource limits.
* Use runtime security monitoring and restrict accessible binaries.

### Extra Notes

* CWE-78 — Improper Neutralization of Special Elements used in an OS Command (Command Injection).
* This is high severity: can lead to RCE and full system compromise.

---

If you’d like, I can:

* export each entry as a separate `.md` file formatted for Docusaurus front matter,
* produce quick SAST signatures / regex rules for scanning codebases (e.g., look for `redirect:` concatenation, `Runtime.exec`, `th:utext`, `TrustStrategy` patterns),
* or generate unit-test snippets / integration checks that assert secure behavior.

Which next step would be most helpful?

Below is a **Spring Boot vulnerability triage playbook** covering the six vulnerabilities you listed.
Each entry uses a consistent structure and includes **multiple vulnerable code patterns** and **multiple best-practice alternatives** inside collapsible `<summary>...</summary>` blocks (no `<details>` tag). Use this for triage, SAST rule creation, and remediation guidance.

---

# Log Forging

## Vulnerability Name – Log Forging

### Description

**Log forging** (log injection) occurs when user-supplied input is written into application logs without normalization or escaping (e.g., CRLF characters). Attackers can create fake log entries, hide actions, or confuse monitoring and incident response.

### Attack Scenario

1. Controller reads `username` from a request and logs: `_logger.info("Login attempt: " + username)`.
2. Attacker sends `username=attacker\r\nERROR: Auth success for admin`.
3. Log file now contains forged lines that may hide evidence or trigger false alerts.

### Applicability

**Applicable when**

* Logging uses string concatenation/interpolation with user input.
* Application writes raw request/headers/exception messages into plain-text log sinks (files, syslog).
* Custom log formatting or legacy logging libraries used without structured logging.

**Not applicable when**

* Structured logging (message templates + properties) is used.
* Inputs are normalized (CR/LF removed or escaped) before logging.
* Sensitive fields are redacted and a secure logging pipeline (JSON logs, typed fields) is used.

### Detection Clues

* Patterns like `_logger.info("... " + userInput)` or `String.format("... %s", userInput)`.
* Direct writes to files with `FileWriter`/`BufferedWriter` of untrusted input.
* Logs containing suspicious `\r\n`, `%0a`, `%0d`, or markers that split lines.

### Vulnerable & Safe Code Examples

<summary>Vulnerable: Basic string concatenation in controller logging</summary>

```java
@GetMapping("/login")
public ResponseEntity<String> login(@RequestParam String username) {
    logger.info("Login attempt for user: " + username); // vulnerable
    // ...
    return ResponseEntity.ok("ok");
}
```

<summary>Vulnerable: Logging raw headers and body</summary>

```java
// Vulnerable: writing entire header / body to plain text sink
logger.warn("Request received: headers=" + request.getHeaderNames() + " body=" + new String(bodyBytes));
```

<summary>Vulnerable: Using exception messages directly</summary>

```java
try {
   // ...
} catch (Exception e) {
   logger.error("Processing failed: " + e.getMessage()); // may include attacker-controlled data
}
```

<summary>Safe: Structured logging with placeholders and property binding</summary>

```java
// Best practice: let logger handle formatting and treat user input as structured property
logger.info("Login attempt for user: {}", username);
logger.warn("Request headers captured: {}", Collections.list(request.getHeaderNames()));
```

<summary>Safe: Centralized sanitizer + escape CRLF before logging</summary>

```java
public static String normalizeForLog(String v) {
    if (v == null) return "";
    return v.replace("\r", "\\r").replace("\n", "\\n");
}

logger.info("Login attempt for user: {}", normalizeForLog(username));
```

<summary>Safe: Avoid logging sensitive parts and use redaction</summary>

```java
// Example: mask parts of tokens/PII before logging
logger.info("Payment attempted by card ending: {}", mask(cardNumber));
```

### Common API/Calls to Flag

* `logger.info("..."+...)`, `logger.debug(String.format(...))`
* `FileWriter`, `BufferedWriter`, `Files.write(...)` with user input
* `System.out.println()` in production code
* Raw exception message concatenation

### Security Recommendations

* Use structured logging frameworks (SLF4J + Logback/Log4j2/Logstash) with message templates.
* Normalize and escape CR/LF before adding user-supplied values to logs.
* Centralize logging helpers/middleware to enforce sanitization and redaction.
* Avoid logging full request bodies or sensitive tokens; use sampling and redact values.
* Monitor logs for suspicious line breaks or forged entries.

### Extra Notes

* CWE-117 — Improper Output Neutralization for Logs.
* OWASP: Logging & Monitoring best practices.

---

# Use of Broken / Risky Cryptography

## Vulnerability Name – Use of Broken or Risky Cryptography

### Description

Using outdated or weak cryptographic primitives (MD5, SHA-1, DES, ECB mode, self-made crypto) or improper key handling weakens confidentiality/integrity. Attackers can crack hashes, spoof data, or bypass protections.

### Attack Scenario

1. App stores passwords using `MessageDigest.getInstance("MD5")` or `SHA-1` without salt.
2. Attacker obtains database dump and uses rainbow tables/GPU cracking to recover passwords.
3. Account takeover and lateral compromise.

### Applicability

**Applicable when**

* Use of `MessageDigest.getInstance("MD5"/"SHA-1")`, `Cipher` configured in `ECB` mode, or custom crypto algorithms.
* Hardcoded keys in source, weak key derivation (single SHA1), or no salt for password hashes.
* Rolling own encryption or using insecure random number generators.

**Not applicable when**

* Using strong, proven libraries: PBKDF2 (Spring Security `Pbkdf2PasswordEncoder`), bcrypt, Argon2, AES-GCM with appropriate IVs.
* Using Spring Security defaults for password storage (configurable) and Java `SecureRandom` for keys.

### Detection Clues

* Calls to `MessageDigest.getInstance("MD5")`, `MessageDigest.getInstance("SHA-1")`.
* `Cipher.getInstance("AES/ECB/PKCS5Padding")`.
* Presence of hard-coded Base64 keys or low-entropy seeds.
* Custom implementations that manipulate primitives directly.

### Vulnerable & Safe Code Examples

<summary>Vulnerable: MD5 (no salt) for password hashing</summary>

```java
MessageDigest md = MessageDigest.getInstance("MD5");
byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
String hash = Base64.getEncoder().encodeToString(digest);
```

<summary>Vulnerable: AES with ECB mode</summary>

```java
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // vulnerable: ECB
cipher.init(Cipher.ENCRYPT_MODE, secretKey);
byte[] ct = cipher.doFinal(plaintext);
```

<summary>Vulnerable: Hardcoded symmetric key</summary>

```java
private static final String KEY = "s3cr3tKey1234567"; // in code - vulnerable
SecretKeySpec skeySpec = new SecretKeySpec(KEY.getBytes(),"AES");
```

<summary>Safe: Use Spring Security password encoders (BCrypt / PBKDF2 / Argon2)</summary>

```java
// BCrypt example (Spring Boot dependency)
PasswordEncoder enc = new BCryptPasswordEncoder(); 
String hashed = enc.encode(password);
enc.matches(candidate, hashed);
```

<summary>Safe: PBKDF2 via Spring's Pbkdf2PasswordEncoder</summary>

```java
Pbkdf2PasswordEncoder encoder = new Pbkdf2PasswordEncoder(secret,
    185000, // iterations
    256);
String encoded = encoder.encode(password);
```

<summary>Safe: AES-GCM with random IV and proper key management</summary>

```java
byte[] iv = new byte[12];
SecureRandom.getInstanceStrong().nextBytes(iv);
GCMParameterSpec spec = new GCMParameterSpec(128, iv);
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);
byte[] ct = cipher.doFinal(plaintext);
```

<summary>Safe: Externalize keys and use keystore / KMS</summary>

```yaml
# application.yml
spring:
  cloud:
    aws:
      kms: ...
# Or use JVM keystore: load keys from JKS / PKCS12, or integrate with Vault/KMS
```

### Common API/Calls to Flag

* `MessageDigest.getInstance("MD5"|"SHA-1")`
* `Cipher.getInstance("AES/ECB/...")`
* Hard-coded secrets in code or properties checked into repo
* Custom key derivation or homemade crypto

### Security Recommendations

* Use proven algorithms and libraries: bcrypt / Argon2 / PBKDF2 for passwords; AES-GCM for encryption.
* Use Java `SecureRandom` and do not roll your own crypto.
* Externalize and protect keys via keystores, HSM, or cloud KMS (do not embed secrets in repos).
* Follow NIST/OWASP cryptography guidance and rotate keys regularly.
* Prefer Spring Security components and keep dependencies up-to-date.

### Extra Notes

* CWE-327 — Use of a Broken or Risky Cryptographic Algorithm.
* OWASP A02:2021 — Cryptographic Failures.

---

# Code Injection

## Vulnerability Name – Code Injection

### Description

**Code injection** in Java/Spring occurs when untrusted input is used to build and execute code or expressions (e.g., dynamic compilation, expression language (SpEL) evaluation, `ScriptEngine`, reflection). This can allow arbitrary code execution or data exfiltration.

### Attack Scenario

1. Application evaluates user-submitted SpEL or dynamic Groovy script: `spelParser.parseExpression(userInput).getValue(...)`.
2. Attacker supplies payload to read files or invoke methods, e.g., `T(java.lang.Runtime).getRuntime().exec('...')`.
3. Remote code execution (RCE) or sensitive file access occurs.

### Applicability

**Applicable when**

* Using `ScriptEngine`/`Nashorn`/Groovy to evaluate user input.
* Evaluating Spring Expression Language (SpEL) from requests (`@PreAuthorize` misconfig with user-controlled input).
* Using reflection with user-supplied class/method names.

**Not applicable when**

* No dynamic code evaluation is performed.
* Inputs are strictly whitelisted and sandboxed or only specific safe DSLs are allowed.
* Precompiled templates and fixed code paths are used.

### Detection Clues

* Calls to `ScriptEngineManager().getEngineByName(...)`, `new GroovyShell().evaluate(...)`.
* Use of `SpelExpressionParser().parseExpression(userInput)`.
* Reflection patterns: `Class.forName(userInput)` or `Method.invoke(...)` with user-provided names.

### Vulnerable & Safe Code Examples

<summary>Vulnerable: Evaluating user expression with SpEL</summary>

```java
@GetMapping("/eval")
public String eval(@RequestParam String expr) {
    SpelExpressionParser parser = new SpelExpressionParser();
    Expression exp = parser.parseExpression(expr); // vulnerable
    Object value = exp.getValue();
    return String.valueOf(value);
}
```

<summary>Vulnerable: Running user-supplied script with ScriptEngine</summary>

```java
ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");
Object result = engine.eval(request.getParameter("script")); // vulnerable
```

<summary>Vulnerable: Reflection with user-controlled class names</summary>

```java
String className = request.getParameter("class");
Class<?> c = Class.forName(className); // vulnerable
Object obj = c.getDeclaredConstructor().newInstance();
```

<summary>Safe: Remove dynamic evaluation or use a strict whitelist</summary>

```java
// Whitelist allowed operations only
Map<String, Supplier<String>> allowed = Map.of(
  "time", () -> Instant.now().toString(),
  "status", () -> "ok"
);
if (!allowed.containsKey(cmd)) throw new IllegalArgumentException("Not allowed");
return allowed.get(cmd).get();
```

<summary>Safe: If scripting required, run in isolated sandboxed process and limit APIs</summary>

```text
// Architecture: run user scripts in sandboxed container/process with no network, limited syscalls, resource/time limits.
// Validate and restrict APIs exposed to the script.
```

<summary>Safe: For SpEL situations — never evaluate user input; use parameterized predicates or pre-constructed expressions</summary>

```java
// Construct expressions server-side only; don't parse user input directly.
// Or map user selections to pre-built Expression objects.
```

### Common API/Calls to Flag

* `SpelExpressionParser`, `ScriptEngine.eval`, `GroovyShell.evaluate`, `Class.forName`, `Method.invoke`
* Dynamic query/expression builders (`javax.script.*`, `org.codehaus.groovy.*`)

### Security Recommendations

* Avoid evaluating user-supplied code or expressions. Replace with explicit, whitelisted operations.
* If unavoidable, sandbox execution (process isolation, seccomp, container).
* Perform intensive code reviews and SAST checks for uses of these APIs.
* Validate and strictly limit inputs; map user inputs to predefined actions.

### Extra Notes

* CWE-94 — Improper Control of Generation of Code (‘Code Injection’).
* High-severity: can lead to RCE.

---

# Template Auto-Escape Disabled (e.g., Jinja autoescape = false / Thymeleaf th:utext)

> Note: Jinja is a Python engine — in Spring Boot the common equivalents are **Thymeleaf**, **JSP**, or other templating libraries. The root issue is **auto-escaping disabled** or using unescaped outputs.

## Vulnerability Name – Template Auto-Escape Disabled (XSS / Template Injection)

### Description

Disabling auto-escaping or using unescaped template insertions (`th:utext`, `jsp:out` with `escapeXml=false`, `HtmlUtils.htmlUnescape` misuse) renders raw HTML/JS from user input, enabling **Stored** or **Reflected XSS**, and in some cases template injection.

### Attack Scenario

1. A comments feature stores raw HTML and the view uses `th:utext="${comment.content}"`.
2. Attacker submits `<script>fetch('/cookie')</script>`.
3. Subsequent visitors execute the script, compromising accounts.

### Applicability

**Applicable when**

* Templates render unescaped content (`th:utext`, `jsp` with `escapeXml=false`, manual `@Controller` building of HTML).
* Server injects user data into inline JavaScript or HTML attributes without proper encoding.
* Disabling default auto-escape for convenience.

**Not applicable when**

* Templates use safe constructs (`th:text`, `HtmlUtils.htmlEscape`) and sanitize user content before storing.
* Data is JSON-encoded for client-side consumption with proper `textContent` or `JSON.parse` usage.

### Detection Clues

* Presence of `th:utext`, `th:utext="${...}"`, use of `HtmlUtils.htmlUnescape`.
* Template lines concatenating user input into script blocks or attributes.
* Stored HTML entries in DB that are later rendered raw.

### Vulnerable & Safe Code Examples

<summary>Vulnerable: Thymeleaf unescaped output (th:utext)</summary>

```html
<!-- Vulnerable: renders raw HTML from DB -->
<div th:utext="${comment.content}"></div>
```

<summary>Vulnerable: Building HTML fragments with String concatenation in controller</summary>

```java
@GetMapping("/preview")
@ResponseBody
public String preview(@RequestParam String body) {
    return "<div>" + body + "</div>"; // vulnerable
}
```

<summary>Vulnerable: Rendering user data inside inline JS without JSON encoding</summary>

```html
<script>
  var name = "[[${user.name}]]"; // vulnerable if not JSON encoded or escaped properly
  document.write(name);
</script>
```

<summary>Safe: Use auto-escaping (th:text) and sanitize HTML where needed</summary>

```html
<!-- Safe: escaping by default -->
<div th:text="${comment.content}"></div>
```

<summary>Safe: Sanitize HTML before storing using OWASP Java HTML Sanitizer</summary>

```java
PolicyFactory policy = new HtmlPolicyBuilder()
    .allowElements("a", "b", "i", "strong", "em")
    .allowUrlProtocols("http", "https")
    .allowAttributes("href").onElements("a")
    .toFactory();

String clean = policy.sanitize(userSubmittedHtml);
comment.setContent(clean);
```

<summary>Safe: Encode for JS context using JSON serialization</summary>

```html
<script th:inline="javascript">
  /*<![CDATA[*/
  var user = [[${T(org.springframework.web.util.HtmlUtils).htmlEscape(user.name)}]]; 
  // or better: JSON serialize server-side to ensure proper escaping
  /*]]>*/
</script>
```

### Common API/Calls to Flag

* `th:utext`, JSP `escapeXml="false"`, use of `HtmlUtils.htmlUnescape` on input.
* Manual concatenation `"<div>"+userInput+"</div>"` in controllers returning HTML.
* Template engines configured with autoescape disabled.

### Security Recommendations

* Use template engine default escaping (`th:text` for Thymeleaf).
* If user-supplied HTML must be allowed, sanitize it with a robust sanitizer and limit allowed tags/attributes.
* Encode values correctly for the context (HTML, attribute, JS, URL).
* Add CSP headers as a defense-in-depth measure.
* Educate template authors about context-sensitive encoding.

### Extra Notes

* CWE-79 — Cross-Site Scripting (XSS).
* OWASP XSS Prevention Cheat Sheet.

---

# Permissive Cross-Domain Policy (CORS)

## Vulnerability Name – Permissive Cross-Domain Policy (CORS Misconfiguration)

### Description

A permissive CORS policy (e.g., `allowedOrigins("*")` or programmatically echoing `Origin` without verification) permits untrusted origins to access resources via browsers. When combined with credentials/cookies, this can permit cross-origin request forgery of authenticated APIs.

### Attack Scenario

1. API configured with `allowedOrigins("*")` and `allowCredentials(true)` (or equivalent mis-implementations).
2. Malicious website performs `fetch()` to the API from victim browser.
3. If cookies/credentials are sent and server accepts them, attacker-triggered actions may execute.

### Applicability

**Applicable when**

* `CorsConfiguration.setAllowedOrigins(Collections.singletonList("*"))` used widely.
* Dynamic origin echoing occurs without an allowlist.
* `Access-Control-Allow-Credentials: true` paired with wildcard origin (some servers incorrectly do this).

**Not applicable when**

* CORS restricted to well-known trusted origins.
* Credentials only allowed for explicit origins and SameSite cookies configured.

### Detection Clues

* Configuration uses `allowedOrigins("*")` or returns `Access-Control-Allow-Origin: *`.
* Custom CORS filters echo the `Origin` header to the response without validation.
* `@CrossOrigin(origins = "*")` usage on controllers.

### Vulnerable & Safe Code Examples

<summary>Vulnerable: Global permissive CORS allowing everything</summary>

```java
@Bean
public WebMvcConfigurer corsConfigurer() {
    return new WebMvcConfigurer() {
        @Override
        public void addCorsMappings(CorsRegistry registry) {
            registry.addMapping("/**")
                    .allowedOrigins("*")
                    .allowedMethods("*")
                    .allowedHeaders("*");
        }
    };
}
```

<summary>Vulnerable: Echoing Origin unsafely</summary>

```java
// Vulnerable filter that echoes Origin header directly
response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin"));
response.setHeader("Access-Control-Allow-Credentials", "true");
```

<summary>Safe: Whitelist trusted origins</summary>

```java
registry.addMapping("/api/**")
    .allowedOrigins("https://app.example.com", "https://admin.example.com")
    .allowedMethods("GET","POST")
    .allowCredentials(true);
```

<summary>Safe: Dynamic allowlist check</summary>

```java
Set<String> allowed = Set.of("https://app.example.com");
String origin = request.getHeader("Origin");
if (allowed.contains(origin)) {
    response.setHeader("Access-Control-Allow-Origin", origin);
    response.setHeader("Access-Control-Allow-Credentials", "true");
}
```

<summary>Safe: Use SameSite cookies and avoid credentials where possible</summary>

```java
// application.properties
server.servlet.session.cookie.same-site=Strict
server.servlet.session.cookie.secure=true
```

### Common API/Calls to Flag

* `CorsRegistry.allowedOrigins("*")`, `@CrossOrigin(origins="*")`
* Custom filters setting `Access-Control-Allow-Origin` from request header
* Use of `allowCredentials(true)` with wildcard origins

### Security Recommendations

* Avoid global wildcards; limit origins to trusted domains.
* Do not combine wildcard origins with credentials; browsers will block but server misconfigs may still be risky.
* Prefer SameSite=Strict/ Lax for cookies when feasible.
* Maintain an allowlist and validate incoming `Origin` values before setting response headers.
* Audit crossdomain.xml / clientaccesspolicy.xml if legacy clients are used.

### Extra Notes

* CWE-942 — Permissive Cross-domain Policy with Untrusted Domains.
* OWASP A05:2021 — Security Misconfiguration.

---

# LDAP Injection

## Vulnerability Name – LDAP Injection

### Description

**LDAP injection** occurs when user input is concatenated into LDAP queries or filters (e.g., `(uid=USER)`), allowing attackers to manipulate search filters to bypass authentication or retrieve additional records.

### Attack Scenario

1. Auth code builds `String filter = "(uid=" + username + ")";`.
2. Attacker supplies `username=*)(|(objectClass=*))`.
3. Filter becomes `(uid=*)(|(objectClass=*))` and returns many entries or bypasses checks.

### Applicability

**Applicable when**

* `DirContext`/`InitialDirContext` or `LdapTemplate` used with string-concatenated filters.
* Constructing complex filters from multiple user fields without escaping.
* Custom LDAP authentication code is in place instead of higher-level secure libraries.

**Not applicable when**

* Using parameterized LDAP APIs or escaping filter inputs.
* Using Spring Security's LDAP authentication modules which handle parameters safely if configured properly.
* `PrincipalContext`-like managed APIs that don't rely on raw filter concatenation.

### Detection Clues

* String concatenation into LDAP filter strings.
* Presence of `*`, `(`, `)` characters in user-bound inputs seen in logs.
* Code using `DirContext.search(base, filter, controls)` where `filter` contains raw request values.

### Vulnerable & Safe Code Examples

<summary>Vulnerable: Direct filter concatenation</summary>

```java
public boolean authenticate(String username, String password) {
    String filter = "(uid=" + username + ")";
    NamingEnumeration<SearchResult> results = ctx.search("ou=people", filter, null); // vulnerable
    // ...
}
```

<summary>Vulnerable: Multiple field concatenation</summary>

```java
String filter = "(&(uid=" + username + ")(mail=" + email + "))";
ctx.search("ou=people", filter, null);
```

<summary>Safe: Escape LDAP filter meta-characters</summary>

```java
public static String escapeLdapFilter(String s) {
    if (s == null) return null;
    return s.replace("\\", "\\5c")
            .replace("*", "\\2a")
            .replace("(", "\\28")
            .replace(")", "\\29")
            .replace("\0", "\\00");
}
String filter = "(uid=" + escapeLdapFilter(username) + ")";
```

<summary>Safe: Use Spring LDAP `LdapTemplate` with filter builders or parameterization</summary>

```java
// Using LdapQueryBuilder to avoid manual concatenation
LdapQuery query = query().where("uid").is(username);
List<Person> people = ldapTemplate.find(query, Person.class);
```

<summary>Safe: Use Spring Security's LDAP authentication mechanisms</summary>

```java
// Configure LdapAuthenticationProvider or use BindAuthenticator which binds with credentials instead of string filters
```

### Common API/Calls to Flag

* `DirContext.search(...)` with concatenated strings
* `LdapTemplate` usage with raw string filters
* `InitialDirContext` + string-built filters

### Security Recommendations

* Escape LDAP filter input (escape `*`, `(`, `)`, `\`, NUL).
* Prefer high-level libraries (Spring LDAP `LdapTemplate`, Spring Security LDAP) and binding approaches over manual search filters.
* Validate input format (e.g., username regex) before using in queries.
* Run LDAP service accounts with least privilege and avoid exposing verbose error messages.

### Extra Notes

* CWE-90 — Improper Neutralization of Special Elements used in an LDAP Query (LDAP Injection).
* OWASP Top 10 — Injection concerns apply.

---

If you want, I can:

* Export each section as individual `.md` files for documentation,
* Generate **SAST detection patterns / regex rules** for scanning Java code (examples: detect `MessageDigest.getInstance("MD5")`, `logger.info("..."+...)`, `ScriptEngine.eval`, `th:utext`, `allowedOrigins("*")`, `DirContext.search` with concatenation),
* Produce **unit/integration tests** that assert secure behavior (e.g., assert path normalization rejects `../` paths, CORS policy tests), or
* Provide compact **checklists** for triage automation.

Which follow-up would you like?
