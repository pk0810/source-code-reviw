Below is a **Django-focused vulnerability triage playbook** covering the five vulnerabilities you requested.
Each entry follows a consistent structure and includes **multiple vulnerable code patterns** and **multiple best-practice alternatives** placed inside compact collapsible blocks using `<summary>Title</summary>` (no `<details>` tag). Use this for triage, SAST rules, or remediation guidance.

> Note: your prompt mentioned Spring Boot in some places; this playbook is tailored to **Django** applications (views, templates, middleware, storage, and common libraries like `requests`).

---

# Open Redirect

## Vulnerability Name – Open Redirect

### Description

An **Open Redirect** happens when the application redirects a user to a URL taken from an untrusted source (query param, header, POST body) without validating whether it’s a safe, same-site/local URL. In Django, common sinks are `redirect()`, `HttpResponseRedirect`, or manual `Location` header writes. Attackers use open redirects to phish users, steal tokens, or bypass trust checks.

### Attack Scenario

1. User clicks `https://example.com/login?next=https://evil.com`.
2. After authentication, application executes `return redirect(next)` (no validation).
3. Victim is redirected to `https://evil.com` and may be phished or tricked into entering credentials.

### Applicability

**Applicable when**

* Views/controllers call `redirect()` or `HttpResponseRedirect()` with `request.GET['next']`/`next` parameter or unvalidated `Referer`/`Origin`.
* Middleware or template code sets `Location` header from user input.
* 3rd-party auth endpoints or OAuth flows accept user-supplied `next`/`redirect_uri` without validation.

**Not applicable when**

* Redirect targets are resolved by `reverse()` or to named internal views (IDs) rather than raw URLs.
* `django.utils.http.url_has_allowed_host_and_scheme()` (or equivalent) is used to validate the URL.
* A strict allowlist of domains/paths is enforced.

### Detection Clues

* `redirect(next)` / `HttpResponseRedirect(next)` with `next` from request.
* `.get('next')`, `.GET['next']`, or reading headers and passing to redirect.
* Raw `Location` header setting using request values.

<summary>Vulnerable: simple redirect using `next` param</summary>

```python
# vulnerable view
def login_view(request):
    next_url = request.GET.get('next')
    # authenticate...
    return redirect(next_url)  # unsafe if next_url is untrusted
```

<summary>Vulnerable: redirect from header (custom middleware)</summary>

```python
# vulnerable middleware
def process_response(request, response):
    dest = request.META.get('HTTP_X_REDIRECT_TO')
    if dest:
        response['Location'] = dest
        response.status_code = 302
    return response
```

<summary>Vulnerable: building absolute redirect string</summary>

```python
# vulnerable: concatenation + no validation
def goto(request):
    url = request.GET.get('url')
    return HttpResponseRedirect("https://" + url)
```

<summary>Safe: use `url_has_allowed_host_and_scheme` and default fallback</summary>

```python
from django.utils.http import url_has_allowed_host_and_scheme
from django.conf import settings

def login_view(request):
    next_url = request.GET.get('next')
    if not next_url or not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        next_url = '/'
    return redirect(next_url)
```

<summary>Safe: map named destinations (avoid raw URLs)</summary>

```python
# map small set of safe destinations
ALLOWED_REDIRECTS = {'home': '/', 'dashboard': '/dashboard/'}

def login_view(request):
    dest = request.GET.get('dest')
    return redirect(ALLOWED_REDIRECTS.get(dest, '/'))
```

<summary>Safe: validate absolute URLs against an allowlist of domains</summary>

```python
from urllib.parse import urlparse

ALLOWED_HOSTS_WHITELIST = {'example.com', 'trusted.example.org'}

def is_allowed(url):
    p = urlparse(url)
    return p.scheme in ('http','https') and p.hostname in ALLOWED_HOSTS_WHITELIST

# use is_allowed() to gate redirects
```

### Security Recommendations

* Prefer redirecting to named internal routes (`reverse()`), not raw URLs.
* If you accept `next`/`redirect_uri`, validate with `url_has_allowed_host_and_scheme()` or an allowlist.
* Normalize/parse URLs (use `urllib.parse`) and disallow `javascript:`, `data:` or protocol relative URLs (`//`).
* Log unusual redirect destinations and alert on patterns pointing to external domains.
* For OAuth flows, require client registration and strict `redirect_uri` matching.

### Extra Notes

* CWE-601 — URL Redirection to Untrusted Site (Open Redirect).
* OWASP: open redirect leads to phishing and token-leak scenarios.

---

# Path Traversal (Directory Traversal)

## Vulnerability Name – Path Traversal

### Description

**Path Traversal** occurs when user-controlled input is used to access files on the server file system without proper canonicalization or directory whitelisting. In Django apps this frequently appears in download endpoints, direct `open()` calls, or `FileResponse`/`sendfile` usage.

### Attack Scenario

1. Endpoint reads `file=/uploads/..%2F..%2Fsettings.py` and passes that to `open()`.
2. Application resolves the path and returns sensitive files like `settings.py`, private keys, or `.env`.

### Applicability

**Applicable when**

* Controllers call `open()`, `Path(...)`, `os.path.join(BASE_DIR, user_filename)` without normalization/validation.
* `django.views.static.serve` or custom `FileResponse` exposes paths based on request input.
* Using `default_storage.path()` with user-controlled names and then opening them.

**Not applicable when**

* Files are addressed by opaque IDs mapped to safe storage (DB metadata).
* You canonicalize paths with `os.path.realpath`/`Path.resolve()` and check containment.
* Using object storage (S3) with per-object access control rather than direct filesystem exposure.

### Detection Clues

* `open(os.path.join(base_dir, filename))`, `pathlib.Path(base)/filename` where `filename` originates from request.
* `FileResponse(open(user_path, 'rb'))`, `sendfile` with user input.
* User input contains `../`, `%2e%2e`, or repeated separators in logs.

<summary>Vulnerable: naive file download</summary>

```python
from django.http import FileResponse

def download(request):
    name = request.GET.get('file')
    f = open(os.path.join(settings.MEDIA_ROOT, name), 'rb')  # vulnerable
    return FileResponse(f)
```

<summary>Vulnerable: saving uploaded file to user-specified path</summary>

```python
def upload(request):
    file = request.FILES['file']
    dest = os.path.join(settings.MEDIA_ROOT, request.POST.get('dest', file.name))
    with open(dest, 'wb') as out:
        for chunk in file.chunks():
            out.write(chunk)
```

<summary>Vulnerable: static.serve exposing arbitrary paths</summary>

```python
# using django.views.static.serve directly with unvalidated path
return static.serve(request, path)
```

<summary>Safe: canonicalize and verify containment</summary>

```python
from pathlib import Path

def download(request):
    name = request.GET.get('file')
    base = Path(settings.MEDIA_ROOT).resolve()
    target = (base / name).resolve()
    if not str(target).startswith(str(base) + os.sep) and target != base:
        return HttpResponseBadRequest("Invalid path")
    return FileResponse(open(target, 'rb'))
```

<summary>Safe: map IDs to filesystem or use storage backends</summary>

```python
# store metadata: id -> stored path. Only use id from request.
def download_by_id(request, file_id):
    info = FileModel.objects.get(pk=file_id)
    return FileResponse(info.file.open('rb'))
```

<summary>Safe: use Django storage APIs that hide file paths (S3, default_storage)</summary>

```python
from django.core.files.storage import default_storage

def download(request, key):
    f = default_storage.open(key, 'rb')  # storage handles access control
    return FileResponse(f)
```

### Security Recommendations

* Never trust filenames from users. Use opaque identifiers or sanitize strictly.
* Canonicalize (`Path.resolve()`/`os.path.realpath`) and verify the resolved path is inside the intended base directory.
* Limit file types and enforce size limits; scan uploaded files if needed.
* Run app with restricted filesystem permissions and store secrets outside web-accessible directories.

### Extra Notes

* CWE-22 — Improper Limitation of a Pathname to a Restricted Directory.
* Consider containerizing or isolating file processing jobs.

---

# Cross-Site Scripting (XSS — Reflected & Stored)

## Vulnerability Name – Cross-Site Scripting (XSS)

### Description

**XSS** occurs when untrusted user input is included in HTML output without appropriate escaping for the context (HTML body, attributes, JavaScript). Django templates auto-escape by default, but vulnerabilities arise with `safe`, `mark_safe`, `format_html` misuse, or building HTML strings in views.

### Attack Scenario

* **Reflected:** A search endpoint echoes `q` into an HTML response: `return HttpResponse("<b>Results for: %s</b>" % q)`. Attacker crafts link with `q=<script>...`.
* **Stored:** A comment system saves raw HTML in DB and later renders it using `{{ comment.content|safe }}`. Visitors execute the payload.

### Applicability

**Applicable when**

* Templates use `|safe` filter, `mark_safe()` or `format_html()` with untrusted data.
* Views construct HTML via string formatting or `HttpResponse()` with embedded inputs.
* Passing user data into inline JS blocks without JSON-encoding.

**Not applicable when**

* Default Django auto-escaping is used and you avoid `safe`/`mark_safe`.
* Inputs are sanitized by a robust HTML sanitizer when rich HTML must be allowed.

### Detection Clues

* Presence of `|safe`, `mark_safe`, `format_html()` around user input.
* Views returning HTML constructed with `"%s" % user_input` or f-strings.
* Template code that injects user input into `<script>` tags or attributes without encoding.

<summary>Vulnerable: reflected XSS via direct HTML response</summary>

```python
def search(request):
    q = request.GET.get('q', '')
    return HttpResponse("<h1>Search results for %s</h1>" % q)  # vulnerable
```

<summary>Vulnerable: stored XSS rendering `safe` content</summary>

```html
<!-- template.html -->
<div class="comment">
  {{ comment.content|safe }}  <!-- vulnerable if comment.content contains attacker script -->
</div>
```

<summary>Vulnerable: injecting into inline JS unsafely</summary>

```html
<script>
  var user = "{{ user_input }}";  // vulnerable if user_input contains quotes/newlines
  document.write(user);
</script>
```

<summary>Safe: rely on auto-escaping and avoid `safe`</summary>

```html
<!-- Django auto-escapes -->
<div>{{ comment.content }}</div>
```

<summary>Safe: JSON-encode data for inline JS</summary>

```html
<script>
  var user = {{ user|json_script:"user-data" }};
  // or use |escapejs on strings:
  var name = "{{ user.name|escapejs }}";
</script>
```

<summary>Safe: sanitize HTML on input or before render</summary>

```python
from bleach import clean

def save_comment(request):
    raw = request.POST['content']
    cleaned = clean(raw, tags=['b','i','a'], attributes={'a':['href']})
    Comment.objects.create(content=cleaned)
```

### Security Recommendations

* Avoid `|safe` and `mark_safe` unless you absolutely trust and sanitize the content.
* Use `escapejs` or `json_script` for embedding server values into JavaScript.
* If rich HTML is required, sanitize using battle-tested libraries (Bleach, html-sanitizer) with strict allowlists.
* Deploy a Content Security Policy (CSP) to reduce impact (disallow inline scripts, enforce trusted script sources).
* Add HTTPOnly & Secure cookie flags to reduce token theft impact.

### Extra Notes

* CWE-79 — Improper Neutralization of Input During Web Page Generation (XSS).
* OWASP XSS Prevention Cheat Sheet.

---

# DOM-Based XSS

## Vulnerability Name – DOM-Based Cross-Site Scripting (DOM XSS)

### Description

**DOM XSS** is a client-side vulnerability where JavaScript in the page writes untrusted DOM data (e.g., `location.hash`, `location.search`, `document.referrer`) into the DOM using `innerHTML`, `document.write`, or similar APIs. Django apps contribute by serving JS or injecting unsafely encoded values.

### Attack Scenario

1. Django serves a page containing `document.getElementById('out').innerHTML = location.hash.substring(1);`.
2. Attacker provides a URL like `https://example.com/page#<img src=x onerror=...>`.
3. Victim loads the URL; client script executes the injected markup.

### Applicability

**Applicable when**

* Static JS or templates include code that writes untrusted sources (hash/query/referrer) into DOM with `innerHTML`, `insertAdjacentHTML`, `outerHTML`, or `document.write`.
* Single-page apps or inline JS use `location` values without sanitization.

**Not applicable when**

* Client code uses `textContent`, `.value`, or safe DOM APIs.
* Data is sanitized or encoded on the client before being inserted.

### Detection Clues

* JavaScript code containing `.innerHTML =`, `document.write()`, `.outerHTML`, `.insertAdjacentHTML` with variables derived from `location` or `document.referrer`.
* Template JS blocks that concatenate server-provided strings into HTML without JSON encoding.

<summary>Vulnerable: using `location.hash` directly</summary>

```html
<!-- served by Django -->
<script>
  document.getElementById('msg').innerHTML = location.hash.substring(1); // vulnerable
</script>
```

<summary>Vulnerable: using search param directly in DOM</summary>

```html
<script>
  var name = new URLSearchParams(location.search).get('name');
  document.getElementById('greet').innerHTML = "Hello " + name; // vulnerable
</script>
```

<summary>Safe: use `textContent` or sanitize before injecting</summary>

```html
<script>
  var name = new URLSearchParams(location.search).get('name') || '';
  document.getElementById('greet').textContent = "Hello " + name; // safe
</script>
```

<summary>Safe: client-side sanitizer or encoding</summary>

```html
<script src="/static/js/sanitize.js"></script>
<script>
  var hash = location.hash.substring(1) || '';
  document.getElementById('msg').innerHTML = sanitizeForHtml(hash);
</script>
```

### Security Recommendations

* Use context-appropriate DOM APIs: `textContent`, `setAttribute`, not `innerHTML`.
* Sanitize or encode data that must be used as HTML.
* Avoid inline scripts when possible; enforce CSP to disallow inline `eval`/`unsafe-inline`.
* Review static JS files, third-party libraries, and templates for DOM sinks.

### Extra Notes

* DOM XSS is a client-side issue; root cause may be server-supplied JS or data. Coordinate fixes between frontend and Django backend teams.

---

# Improper Certificate Validation (TLS/SSL)

## Vulnerability Name – Improper Certificate Validation

### Description

Improper certificate validation occurs when HTTP clients (or servers) accept TLS/SSL certificates without verifying the certificate chain, hostname, or revocation. In Django apps, this often appears when calling external APIs using `requests` with `verify=False` or when custom SSL contexts bypass verification. This leaves apps vulnerable to MITM attacks.

### Attack Scenario

1. Backend code calls an API using `requests.get('https://api.example.com', verify=False)`.
2. An attacker positions a MITM (on internal network or DNS) with a self-signed cert.
3. The app accepts the connection and exchanges sensitive data with the attacker.

### Applicability

**Applicable when**

* Using `requests`/`urllib3`/`http.client` with verification disabled (`verify=False`) or disabling warnings.
* Creating `ssl.SSLContext` with `check_hostname=False` or `CERT_NONE`.
* Accepting all client certs in server config for TLS (rare in Django but possible in custom servers).

**Not applicable when**

* Default system truststore is used and hostnames are checked.
* You pin certificates or use a managed trust store (e.g., OS truststore, certifi).
* Mutual TLS is configured correctly and certificate verification is enforced.

### Detection Clues

* `requests.get(..., verify=False)`, `session.verify = False`.
* `ssl.create_default_context()` followed by `context.check_hostname = False` or `context.verify_mode = ssl.CERT_NONE`.
* `urllib3.disable_warnings(InsecureRequestWarning)` present.

<summary>Vulnerable: requests with verification disabled</summary>

```python
import requests

resp = requests.get('https://api.example.com/data', verify=False)  # vulnerable
```

<summary>Vulnerable: custom SSLContext disabling hostname/cert checks</summary>

```python
import ssl, urllib.request

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
resp = urllib.request.urlopen('https://example.com', context=ctx)
```

<summary>Safe: use default verification or provide CA bundle</summary>

```python
import requests

# safe: use default (True) or pass path to trusted CA bundle / certifi.where()
resp = requests.get('https://api.example.com/data')  # verify=True by default
# or
resp = requests.get('https://api.example.com/data', verify='/path/to/ca-bundle.pem')
```

<summary>Safe: certificate pinning with requests' TransportAdapter (example)</summary>

```python
# Example using requests and mtls/pinning libraries or custom adapter
# Better: use platform trust stores and rotate pinned certs carefully.
```

### Security Recommendations

* Never set `verify=False` in production. Use the default verification provided by `requests`.
* Use `certifi` (bundled CA) or system trust store and explicitly supply a CA bundle when needed.
* For high-sensitivity integrations, consider certificate pinning or mutual TLS.
* Detect `verify=False` usage via SAST and block PR merges if present.
* Monitor for suppressed `InsecureRequestWarning` as it often masks insecure code.

### Extra Notes

* CWE-295 — Improper Certificate Validation.
* OWASP Transport Layer Protection recommendations: verify certificates and use modern TLS versions.

---

## Common detection keywords / APIs to flag across Django codebase

* Redirects: `redirect()`, `HttpResponseRedirect`, direct `Location` header writes, `next` param usage.
* Path/FS: `open()`, `os.path.join()`, `pathlib.Path(...)`, `FileResponse(...)`, `django.views.static.serve`, `default_storage.path()`.
* XSS: template filters `|safe`, `mark_safe()`, `format_html()` with untrusted content, string-building HTML in views.
* DOM XSS: client-side `.innerHTML`, `.outerHTML`, `document.write`, `.insertAdjacentHTML` in served JS.
* TLS: `requests.get(..., verify=False)`, `ssl.SSLContext(...).verify_mode = CERT_NONE`, `urllib3.disable_warnings`.
* Cryptography / sensitive ops (if needed): direct use of `hashlib.md5`, `hashlib.sha1` (weak crypto), or `PyCrypto` custom schemes.

---

## Final Recommendations (triage/practical)

* Add SAST rules for the keywords listed above; block merges that introduce obvious insecure patterns (e.g., `verify=False`, `|safe` around user input).
* Prioritize fixes by exploitability and environment (public-facing login redirects, file downloads, comment systems).
* Add runtime detections: alert on redirects to external domains, logging of suspicious `../` patterns, and TLS verification disabled warnings.
* Educate developers: prefer framework-safe APIs (Django templates auto-escape, storage APIs, `url_has_allowed_host_and_scheme`, `default_storage`) and use vetted libraries for sanitization (`bleach`), TLS (`certifi`), and cryptography.

---

If you want, I can:

* export each vulnerability as a separate `.md` file ready for documentation,
* produce SAST regex signatures / sample SonarQube or Semgrep rules for these patterns,
* generate unit/integration tests (Django test cases) that assert secure behavior (e.g., redirect validation, path traversal blocking, `verify` not set to False),
* or produce a compact triage checklist CSV to integrate with your issue tracker.

Which follow-up would you like?

Below is a **Django vulnerability triage playbook** covering the seven vulnerabilities you listed.
Each entry follows the structure you requested and contains **multiple vulnerable code patterns** and **multiple best-practice alternatives** inside compact collapsible blocks using `<summary>...</summary>` (no `<details>` tag). I’ve tailored descriptions, attack scenarios, and code examples specifically for **Django** apps (views, templates, middleware, storage, third-party libs).

> Note: your output format mentioned “Spring Boot” in places — I treated that as a copy/paste artifact and produced **Django-focused** guidance throughout. If you want a Spring Boot version instead, tell me and I’ll reformat.

---

# Command Injection

## Vulnerability Name – OS Command Injection

### Description

Command injection occurs when a Django application constructs and executes OS-level commands using untrusted input (e.g., `subprocess`, `os.system`) without proper validation/escaping. Attackers can inject shell metacharacters or additional commands to execute arbitrary commands on the host — leading to RCE, data destruction, or lateral movement.

### Attack Scenario

1. A view accepts `host` and runs `subprocess.Popen("ping -c 4 " + host, shell=True)`.
2. Attacker supplies `host="; rm -rf /tmp/data ; #"` or `host="8.8.8.8; cat /etc/passwd"`.
3. The OS executes the injected commands with the Django process privileges.

### Applicability

**Applicable when**

* Views, management commands, Celery tasks, or utility functions call `os.system`, `subprocess.run`/`Popen` with `shell=True` and interpolated user input.
* Code uses `sh -c`/`bash -c` wrappers or builds one big command string.
* File processing pipelines call external binaries (ImageMagick, ffmpeg) with user-controlled arguments.

**Not applicable when**

* User input is passed as an argument list (no shell) and validated/whitelisted.
* Native Python libraries are used instead of shelling out (e.g., `Pillow` for images, Python DNS libs).
* Execution occurs in a properly sandboxed environment with strict privileges and resource limits (still risky, but mitigated).

### Detection Clues

**Vulnerable code patterns / keywords to flag**

* `os.system(...)`, `subprocess.Popen(..., shell=True)`, `subprocess.run("..."+user_input, shell=True)`
* `sh -c`, `bash -c`, `cmd /c`
* String concatenation or f-strings used to build commands with `request.GET`, `request.POST`, or `request.FILES` values

<summary>Vulnerable: naive `subprocess` with shell interpolation</summary>

```python
# vulnerable view
from subprocess import Popen
def ping_view(request):
    host = request.GET.get('host')
    # Vulnerable: shell=True and direct concatenation
    p = Popen(f"ping -c 4 {host}", shell=True, stdout=subprocess.PIPE)
    out = p.stdout.read()
    return HttpResponse(out, content_type="text/plain")
```

<summary>Vulnerable: `os.system` with user input</summary>

```python
def list_dir(request):
    path = request.GET.get('path', '/tmp')
    os.system("ls -la " + path)   # vulnerable
    return HttpResponse("done")
```

<summary>Vulnerable: using `sh -c` wrapper for convenience</summary>

```python
cmd = f"sh -c 'convert {upload_path} -resize {size} {out_path}'"
subprocess.run(cmd, shell=True)  # vulnerable
```

<summary>Safe: use argument lists and avoid `shell=True`</summary>

```python
# safe: pass args as list (no shell interpretation)
from subprocess import run
def ping_view(request):
    host = request.GET.get('host')
    if not re.match(r'^[\w\.\-]+$', host):
        return HttpResponseBadRequest("invalid host")
    res = run(["ping", "-c", "4", host], capture_output=True, text=True)
    return HttpResponse(res.stdout, content_type="text/plain")
```

<summary>Safe: avoid shell entirely — use platform APIs</summary>

```python
# For reachability checks, use python libs
import socket
def is_reachable(host):
    try:
        socket.gethostbyname(host)
        return True
    except socket.error:
        return False
```

<summary>Safe: whitelist allowed commands/options when invoking tools</summary>

```python
ALLOWED_TOOLS = {"convert", "identify"}
ALLOWED_FLAGS = {"-resize", "-quality"}

def run_tool(tool, args):
    if tool not in ALLOWED_TOOLS:
        raise ValueError("not allowed")
    # sanitize/validate args individually
    subprocess.run([tool] + args, check=True)
```

### Security Recommendations

* Do not use `shell=True`. Pass parameters as lists to `subprocess` APIs.
* Validate or **whitelist** all user-supplied arguments (regex or enumerated allowed values).
* Use native Python libraries where possible (avoid external binaries).
* Run commands under least-privileged users, in containers, and with resource/time limits.
* Audit code for `shell=True`, `os.system`, `popen` with string inputs (SAST rule).

### Extra Notes

* CWE-78 — OS Command Injection.
* High severity; prioritize public endpoints that accept user input to control commands.

---

# Log Forging (Log Injection)

## Vulnerability Name – Log Forging (Log Injection)

### Description

Log forging happens when attacker-controlled input is written into logs without normalization/escaping. Control characters (CR/LF) or structured payloads can create fake entries, hide traces, or manipulate log-based alerting.

### Attack Scenario

1. A view logs `logger.info(f"Login failed for {username}")`.
2. Attacker sets `username="attacker\r\nERROR: Logged in as admin"`.
3. Logs now contain forged lines that may mask the real attack or trigger false alerts.

### Applicability

**Applicable when**

* Logging uses string concatenation/interpolation (`f"..." + var`, `%s` with concatenation) with raw request data.
* Logs are stored as plain text files or processed by parsers that rely on line formats.
* Exception messages, headers, or request bodies are dumped directly to logs.

**Not applicable when**

* Structured logging (e.g., structlog, `logger.info("msg %s", var)`, json logs) is used with property binding.
* Inputs are sanitized (CR/LF escaped) or redaction applied before logging.
* Central logging pipelines parse typed fields (not raw strings).

### Detection Clues

**Patterns to flag**

* `logger.info("..."+user_input)`, `logger.debug(f"...{user_input}")`
* `open('logfile','a')` writing request data
* Raw exception messages or `traceback.format_exc()` without filtering

<summary>Vulnerable: direct f-string logging</summary>

```python
def login(request):
    username = request.POST.get('username', '')
    logger.info(f"Login attempt for user: {username}")  # vulnerable
```

<summary>Vulnerable: logging request headers / bodies raw</summary>

```python
logger.warning("Headers: " + str(request.META))
logger.warning("Body: " + request.body.decode('utf-8', errors='ignore'))
```

<summary>Safe: structured logging with placeholders</summary>

```python
# with standard logging: let logging format handle values
logger.info("Login attempt for user: %s", username)
# or use JSON/structured logger libraries to store `username` as a field
```

<summary>Safe: central sanitizer + escape CR/LF</summary>

```python
def sanitize_log(s):
    if s is None:
        return ""
    return s.replace("\r", "\\r").replace("\n", "\\n")

logger.info("Login attempt for user: %s", sanitize_log(username))
```

<summary>Safe: avoid logging sensitive content and centralize logging</summary>

```python
# redact sensitive fields in middleware or logging filters
def mask_token(tok):
    if not tok: return ""
    return tok[-4:].rjust(len(tok), '*')
```

### Security Recommendations

* Prefer logging frameworks and structured logs (JSON) — pass user input as parameters, not concatenated strings.
* Normalize/escape CRLF before logging.
* Redact PII and secrets. Do not log full request bodies unless necessary; if logged, sanitize.
* Add monitoring to detect suspicious entries (e.g., log lines containing `\r\n` sequences).

### Extra Notes

* CWE-117 — Improper Output Neutralization for Logs.
* Triage: medium-high priority if logs are used for incident response.

---

# Use of Broken or Risky Cryptography

## Vulnerability Name – Use of Broken or Risky Cryptographic Algorithms

### Description

Using weak or deprecated cryptographic primitives (MD5, SHA1, DES, ECB mode), improper key storage, or home-brewed algorithms undermines confidentiality and integrity. Attackers can brute-force or find collisions to impersonate users or tamper data.

### Attack Scenario

1. Passwords hashed with MD5 and stored.
2. Attacker obtains DB dump and uses rainbow tables/GPU cracking to recover passwords.
3. Credential stuffing or lateral compromises occur.

### Applicability

**Applicable when**

* Code uses `hashlib.md5()`, `hashlib.sha1()` for password storage or critical hashing.
* Symmetric encryption uses AES ECB mode (`Cipher(AES.MODE_ECB)` in PyCrypto-like libs).
* Keys are hardcoded in source or stored in repo, or `random` module used instead of `secrets`.

**Not applicable when**

* Using `django.contrib.auth` with PBKDF2 / Argon2 / bcrypt via `django-argon2` or `django[bcrypt]`.
* Keys stored securely (KMS, Vault) and cryptographic libraries used correctly.

### Detection Clues

**APIs/patterns to flag**

* `hashlib.md5`, `hashlib.sha1`, `Crypto.Cipher.AES.new(..., AES.MODE_ECB)`
* Hardcoded Base64 keys or passwords in code
* Use of `random` for cryptographic tokens (instead of `secrets`)

<summary>Vulnerable: MD5 for password hashing</summary>

```python
import hashlib
def hash_pass(pw):
    return hashlib.md5(pw.encode()).hexdigest()   # vulnerable
```

<summary>Vulnerable: AES-ECB with static IV/key</summary>

```python
from Crypto.Cipher import AES
cipher = AES.new(b'secretkey1234567', AES.MODE_ECB)  # vulnerable: ECB and hard-coded key
ct = cipher.encrypt(pad(plaintext))
```

<summary>Vulnerable: predictable token generation</summary>

```python
import random
token = str(random.randint(1000000,9999999))  # predictable - vulnerable
```

<summary>Safe: use Django's password hashing (PBKDF2/Argon2/Bcrypt)</summary>

```python
# default django.contrib.auth uses PBKDF2; you can enable Argon2
# settings.py
PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',
    'django.contrib.auth.hashers.PBKDF2PasswordHasher',
]
# Use User.set_password() to hash safely
user.set_password(raw_password)
```

<summary>Safe: use secrets and Fernet (cryptography) or KMS</summary>

```python
from cryptography.fernet import Fernet
key = Fernet.generate_key()  # persist securely in vault/keystore
f = Fernet(key)
token = f.encrypt(b"mydata")
```

<summary>Safe: use `secrets` for tokens and avoid hardcoded keys</summary>

```python
import secrets
token = secrets.token_urlsafe(32)
```

### Security Recommendations

* Use Django's built-in password hashing; prefer Argon2 or PBKDF2 with high iterations.
* Do not implement custom crypto; rely on vetted libraries (cryptography.io).
* Use `secrets` for token generation, not `random`.
* Externalize keys to a secrets manager (Vault, AWS KMS, GCP KMS) — do not embed in code.
* Run periodic dependency checks for cryptography libraries and update.

### Extra Notes

* CWE-327 — Use of a Broken or Risky Cryptographic Algorithm.
* OWASP A02:2021 — Cryptographic Failures.

---

# Code Injection

## Vulnerability Name – Code Injection (Eval / Template / Expression)

### Description

Code injection happens when user-supplied input is evaluated/executed as code (Python `eval`, `exec`, template engines evaluating expressions, unsafe use of `ast.literal_eval` with untrusted inputs, or enabling dangerous template features). It can yield RCE or data exfiltration.

### Attack Scenario

1. A view does `result = eval(request.GET['expr'])` to support calculations.
2. Attacker supplies `__import__('os').system('cat /etc/passwd')`.
3. The server executes the injected code under Django process privileges.

### Applicability

**Applicable when**

* Using `eval()`, `exec()`, `compile()` with user input.
* Exposing template engines with auto-evaluation of expressions or enabling unsafe filters.
* Dynamically importing modules or using reflection based on user input.

**Not applicable when**

* Only safe DSLs are allowed (whitelisted expressions) or pre-built operations are used.
* Using `ast.literal_eval` for simple literal parsing (note: `literal_eval` is safer but still must be used correctly).
* No runtime code execution or dynamic imports.

### Detection Clues

**Patterns to flag**

* `eval(`, `exec(`, `compile(`, `__import__(` used with request data
* Template config that sets `autoescape=False` (see Jinja item)
* `getattr(module, request.GET['func'])()` style dynamic calls

<summary>Vulnerable: eval of user expression</summary>

```python
def calc(request):
    expr = request.GET.get('expr', '')
    result = eval(expr)   # extremely vulnerable
    return HttpResponse(str(result))
```

<summary>Vulnerable: `exec` of uploaded script</summary>

```python
def run_script(request):
    code = request.POST.get('script')
    exec(code)   # vulnerable
    return HttpResponse("ok")
```

<summary>Vulnerable: dynamic import/invoke by name</summary>

```python
module = __import__(request.GET['module'])
func = getattr(module, request.GET['func'])
return HttpResponse(func())
```

<summary>Safe: replace with whitelisted operations / expression evaluators</summary>

```python
# Example: limited math parser
import ast, operator as op

ALLOWED_OPERATORS = {ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.Div: op.truediv}
def safe_eval(expr):
    node = ast.parse(expr, mode='eval')
    # recursively evaluate only allowed nodes (numbers, binary ops)
    # deny names, imports, calls
```

<summary>Safe: map user actions to server functions (explicit dispatch)</summary>

```python
ALLOWED_ACTIONS = {
    'status': lambda: get_status(),
    'refresh': lambda: refresh_cache(),
}
action = request.GET.get('action')
if action not in ALLOWED_ACTIONS:
    return HttpResponseBadRequest()
return HttpResponse(ALLOWED_ACTIONS[action]())
```

<summary>Safe: sandbox execution (if absolutely required)</summary>

```text
# If executing untrusted code is needed: run it in a locked-down container/process,
# with no network, limited filesystem, timeouts and resource limits. But avoid if possible.
```

### Security Recommendations

* Never `eval`/`exec` user input. Replace with explicit mapping or safe parsers (AST-based math parsers).
* For template engines, avoid enabling arbitrary expression evaluation or loading untrusted templates.
* If dynamic execution is unavoidable, isolate in hardened sandboxes/containers and restrict APIs.
* SAST: flag any use of `eval`, `exec`, `__import__` with request-derived data.

### Extra Notes

* CWE-94 — Improper Control of Generation of Code.
* High risk — often leads directly to RCE.

---

# Jinja Auto-escape Disabled (Template Auto-Escape Disabled)

## Vulnerability Name – Template Auto-Escape Disabled / Unsafe Template Rendering (XSS)

### Description

Disabling auto-escaping in templates (Jinja’s `autoescape=False`, or using `|safe` / `mark_safe` in Django templates) causes raw HTML/JS to be rendered from untrusted input, enabling Stored/Reflected XSS and template injection.

> In Django the direct analog is using `mark_safe`, `|safe` filter, or configuring template engines to disable autoescape. Projects using **Jinja2** as an alternate engine must ensure `autoescape=True` for HTML.

### Attack Scenario

1. A comment system stores raw HTML; templates render `{{ comment.content|safe }}`.
2. Attacker posts `<script>fetch('/session')</script>`.
3. Visitors execute the script and leak cookies/session tokens.

### Applicability

**Applicable when**

* Templates use `|safe`, `mark_safe`, or Jinja env configured with `autoescape=False`.
* Views build HTML strings with f-strings or `format_html` used incorrectly.
* Untrusted content is displayed as HTML without sanitization.

**Not applicable when**

* Default template auto-escaping is in place (`DjangoTemplates` auto-escapes by default).
* Content is sanitized using a robust sanitizer (Bleach) prior to marking safe.
* Templates are configured with Jinja `autoescape=True` for HTML contexts.

### Detection Clues

**Patterns to flag**

* `|safe`, `mark_safe()`, `jinja_env.autoescape = False`
* `format_html()` used with untrusted input inserted directly (careful: `format_html` is safe if used correctly)
* Template config in `TEMPLATES` that sets `autoescape` off

<summary>Vulnerable: using `|safe` in Django templates</summary>

```html
<div class="comment">
  {{ comment.content|safe }}  <!-- dangerous if content not sanitized -->
</div>
```

<summary>Vulnerable: Jinja2 configured with autoescape disabled</summary>

```python
from jinja2 import Environment, FileSystemLoader
env = Environment(loader=FileSystemLoader('templates'), autoescape=False) # vulnerable
```

<summary>Vulnerable: building HTML in view with f-strings</summary>

```python
def preview(request):
    body = request.POST.get('body')
    return HttpResponse(f"<div>{body}</div>")  # vulnerable
```

<summary>Safe: use Django auto-escaping or sanitize before marking safe</summary>

```html
<!-- default Django auto-escaping -->
<div>{{ comment.content }}</div>
```

```python
# sanitize with bleach before marking safe (if you must allow limited HTML)
from bleach import clean
allowed = ['a','b','i','strong']
safe_html = clean(raw_html, tags=allowed, attributes={'a':['href']})
# now safe to render
```

<summary>Safe: ensure Jinja2 autoescape enabled for HTML templates</summary>

```python
from jinja2 import Environment, select_autoescape, FileSystemLoader
env = Environment(loader=FileSystemLoader('templates'), autoescape=select_autoescape(['html', 'xml']))
```

### Security Recommendations

* Never disable auto-escaping globally. Use context-aware encoding/escaping.
* If you must display limited HTML from users, sanitize with Bleach/OWASP sanitizer and store sanitized output.
* Avoid `|safe` and `mark_safe` except for trusted content.
* Use CSP to reduce impact if XSS occurs.

### Extra Notes

* CWE-79 — Cross-Site Scripting.
* High-priority for any user-editable HTML features (comments, rich-text).

---

# Permissive Cross-Domain Policy (CORS Misconfiguration)

## Vulnerability Name – Permissive Cross-Domain Policy (CORS / crossdomain.xml Misconfig)

### Description

A permissive CORS policy (e.g., `Access-Control-Allow-Origin: *`) combined with credentials or echoing Origin values without validation permits untrusted sites to interact with your API via victims’ browsers. In Django, misconfigured `django-cors-headers` or custom headers can create this risk.

### Attack Scenario

1. API uses `CORS_ALLOW_ALL = True` in production.
2. A malicious page makes XMLHttpRequest to the API using a user’s authenticated browser.
3. If credentials allowed, the API may accept the request and perform actions on behalf of the user.

### Applicability

**Applicable when**

* `django-cors-headers` is configured with `CORS_ALLOW_ALL=True` or `CORS_ORIGIN_ALLOW_ALL = True`.
* Custom middleware sets `Access-Control-Allow-Origin` to the incoming `Origin` without allowlist checks.
* `crossdomain.xml` (Flash-era) or `clientaccesspolicy.xml` configured with wildcards.

**Not applicable when**

* CORS restricted to explicit trusted origins or `Allow-Credentials` not set for wildcard origins.
* SameSite cookies and proper authentication schemes are enforced.

### Detection Clues

**Patterns / settings to flag**

* `CORS_ORIGIN_ALLOW_ALL = True`, `CORS_ALLOW_ALL_ORIGINS = True`
* Middleware that echoes `Origin` header into response unconditionally
* `Access-Control-Allow-Credentials: true` paired with wildcard origins

<summary>Vulnerable: django-cors-headers Allow All</summary>

```python
# settings.py
CORS_ORIGIN_ALLOW_ALL = True  # vulnerable in production
CORS_ALLOW_CREDENTIALS = True
```

<summary>Vulnerable: echoing Origin in middleware</summary>

```python
def middleware(get_response):
    def inner(request):
        resp = get_response(request)
        origin = request.headers.get('Origin')
        if origin:
            resp['Access-Control-Allow-Origin'] = origin  # dangerous if not validated
            resp['Access-Control-Allow-Credentials'] = 'true'
        return resp
    return inner
```

<summary>Safe: explicit allowlist</summary>

```python
# settings.py
CORS_ALLOWED_ORIGINS = [
    "https://app.example.com",
    "https://admin.example.com",
]
CORS_ALLOW_CREDENTIALS = True
```

<summary>Safe: dynamic allowlist validation</summary>

```python
ALLOWED = {"https://app.example.com"}
def middleware(get_response):
    def inner(request):
        resp = get_response(request)
        origin = request.headers.get('Origin')
        if origin in ALLOWED:
            resp['Access-Control-Allow-Origin'] = origin
            resp['Access-Control-Allow-Credentials'] = 'true'
        return resp
    return inner
```

### Security Recommendations

* Do not use wildcard (`*`) origins in production. Use `CORS_ALLOWED_ORIGINS`.
* Avoid allowing credentials for wildcard origins.
* Use SameSite cookie attributes (`Lax`/`Strict`) and Secure/HTTPOnly flags.
* Regularly review `crossdomain.xml` / legacy policy files.
* Log unusual cross-origin requests and implement monitoring.

### Extra Notes

* CWE-942 — Permissive Cross-domain Policy with Untrusted Domains.
* OWASP A05:2021 — Security Misconfiguration.

---

# LDAP Injection

## Vulnerability Name – LDAP Injection

### Description

LDAP injection occurs when user input is concatenated into LDAP filters (e.g., `(uid={user})`) without escaping. Attackers can manipulate LDAP filters to bypass authentication or extract directory data.

### Attack Scenario

1. Auth code builds `filter = "(uid=" + username + ")"` and searches LDAP.
2. Attacker supplies `username="*)(|(objectClass=*))"`.
3. The filter becomes `(|(uid=*)(|(objectClass=*)))` returning many entries or bypassing checks.

### Applicability

**Applicable when**

* Code uses `ldap3`, `python-ldap`, or `django-auth-ldap` with manually built string filters containing user input.
* Using `ldap3.Connection.search()` with user-constructed `search_filter`.
* Authentication code binds with searches rather than direct bind (careful: binding with credentials is better when possible).

**Not applicable when**

* Using parameterized or library-provided methods that escape inputs.
* Using direct bind (`conn.bind(user_dn, password)`) rather than searching/filtering dependent on user input.
* Inputs are validated/escaped before being used in filters.

### Detection Clues

**Patterns to flag**

* `search_filter = "(uid=%s)" % username` or f-string `f"(uid={username})"`
* Use of `ldap3`/`python-ldap` `search()` with user data in filter
* Logs showing `*`, `(`, `)` characters in username inputs

<summary>Vulnerable: naive LDAP filter concatenation</summary>

```python
from ldap3 import Connection, Server
def authenticate(username, password):
    server = Server('ldap://ldap.example')
    conn = Connection(server)
    filter = f"(uid={username})"   # vulnerable
    conn.search('ou=users,dc=example,dc=com', filter)
    # ...
```

<summary>Vulnerable: building composite filters</summary>

```python
filter = f"(&(uid={username})(mail={email}))"
conn.search(base, filter)
```

<summary>Safe: escape LDAP filter characters</summary>

```python
def escape_ldap(s):
    return s.replace('\\','\\5c').replace('*','\\2a').replace('(','\\28').replace(')','\\29').replace('\x00','\\00')

filter = f"(uid={escape_ldap(username)})"
```

<summary>Safe: use `ldap3` filter builders / parameterization or bind by DN</summary>

```python
# prefer direct bind with DN if possible:
user_dn = f"uid={escape_ldap(username)},ou=users,dc=example,dc=com"
conn.bind(user=user_dn, password=password)
# or use safe search helpers that avoid concat
```

### Security Recommendations

* Escape LDAP meta-characters before interpolation.
* Prefer direct bind (if directory supports it) instead of search-based auth where possible.
* Use `ldap3` helpers and avoid manual filter string construction.
* Validate username format via regex before using in filters.
* Run LDAP connections with least privilege and audit queries.

### Extra Notes

* CWE-90 — LDAP Injection.
* Relevant for apps integrating with AD/LDAP for auth/lookup.

---

## Final Checklist & Detection Keywords

* **Command injection:** `os.system`, `subprocess.run(..., shell=True)`, `Popen(..., shell=True)`.
* **Log forging:** string-concatenated logging, `logger.info(f"...{user}")`, raw file writes.
* **Weak crypto:** `hashlib.md5`, `hashlib.sha1`, `Crypto.Cipher.*` with `MODE_ECB`, hard-coded keys, `random`.
* **Code injection:** `eval`, `exec`, `compile`, `__import__`, dynamic `getattr`.
* **Template autoescape disabled:** Jinja `autoescape=False`, Django `|safe`, `mark_safe`.
* **Permissive CORS:** `CORS_ORIGIN_ALLOW_ALL = True`, echoing `Origin` header.
* **LDAP injection:** f-strings or `%` interpolation into LDAP filter strings.

---

If you want, I can:

* Output each vulnerability as separate `.md` files ready for documentation,
* Generate Semgrep / Bandit / custom SAST rules for the key patterns above,
* Create unit/integration tests (Django test cases) that assert safe behavior (e.g., `url_has_allowed_host_and_scheme` usage, `verify` not disabled, `subprocess` without shell),
* Or produce a CSV checklist of findings for triage ingestion.

Which follow-up would you like?
