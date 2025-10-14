Below is a consistent, **Express (Node.js)**-focused vulnerability triage playbook covering the six vulnerabilities you requested.
Each entry follows the same structure you asked for and includes **multiple vulnerable code patterns** and **multiple secure alternatives** inside collapsible `<summary>...</summary>` blocks (no `<details>` tag). Use this for triage, SAST rules, or remediation guidance.

> NOTE: your requested *output format* mentioned Spring Boot in places — I treated that as a template artifact and produced **Express-specific** guidance throughout (Express routes, middleware, `child_process`, crypto, CORS, ldapjs, etc.).

---

# Command Injection

## Vulnerability Name – OS Command Injection

### Description

Constructing and executing OS shell commands with unsanitized user input (e.g., via `child_process.exec`, `execSync` or `spawn` with `shell: true`) allows an attacker to inject shell metacharacters to run arbitrary commands on the host. In Express apps this commonly appears in admin utilities, file/image processors, or integration endpoints that shell out to system binaries.

### Attack Scenario

1. Express route accepts a query/body parameter (e.g., `host`, `file`, `size`).
2. Server constructs a shell command string using that parameter and executes it with `exec()` or `spawn(..., { shell: true })`.
3. Attacker supplies payload like `; rm -rf /tmp/data` or `$(cat /etc/passwd)` and executes arbitrary OS commands with the app’s privileges.

### Applicability

**Applicable when**

* Using `child_process.exec`, `execSync`, `spawn` with `shell: true`, or `system()` wrappers with string-interpolated user input.
* Wrapping complex tooling (`ffmpeg`, `convert`, `docker`, `bash -c`) and exposing arguments directly to clients.
* Running system commands in request-handling paths (controllers, middleware).

**Not applicable when**

* User input passed as an array of arguments to `spawn`/`execFile` (no shell expansion) and validated/whitelisted.
* Using native JS libraries instead of shelling out (e.g., `sharp` for imaging, Node DNS libraries).
* Execution happens in hardened, isolated sandbox with strict resource limits (still risky).

### Detection Clues

* Use of `require('child_process').exec`, `execSync`, `spawn(..., { shell: true })`, `spawnSync`.
* Concatenation or template strings used to build commands containing `req.query`, `req.body`, `req.params`.
* Presence of `bash -c`, `sh -c`, `cmd /c` wrappers.

<summary>Vulnerable: `exec()` with user input (string concatenation)</summary>

```js
const { exec } = require('child_process');

app.get('/ping', (req, res) => {
  const host = req.query.host; // attacker-controlled
  exec(`ping -c 4 ${host}`, (err, stdout, stderr) => { // vulnerable
    if (err) return res.status(500).send(stderr);
    res.send(stdout);
  });
});
```

<summary>Vulnerable: `execSync()` with template literal</summary>

```js
const { execSync } = require('child_process');

app.post('/convert', (req, res) => {
  const size = req.body.size;
  // vulnerable: interpolating user input into command string
  const out = execSync(`convert input.png -resize ${size} output.png`);
  res.sendFile('/path/to/output.png');
});
```

<summary>Vulnerable: `spawn` with `shell: true` and joined args</summary>

```js
const { spawn } = require('child_process');

app.post('/run', (req, res) => {
  const args = req.body.args.join(' ');
  const p = spawn(`mytool ${args}`, { shell: true }); // vulnerable
  p.stdout.pipe(res);
});
```

<summary>Safe: use `spawn` or `execFile` with argv array (no shell expansion)</summary>

```js
const { spawn } = require('child_process');

app.get('/ping', (req, res) => {
  const host = req.query.host;
  if (!/^[A-Za-z0-9.-]+$/.test(host)) return res.status(400).send('invalid host');
  // safe: arguments passed as array, no shell interpolation
  const p = spawn('ping', ['-c', '4', host]);
  p.stdout.pipe(res);
});
```

<summary>Safe: validated/whitelisted actions only</summary>

```js
const ACTIONS = {
  'compress': (file) => ['gzip', '-9', file],
  'analyze': (file) => ['analyzer', '--input', file],
};

app.post('/act', (req, res) => {
  const action = req.body.action;
  const file = req.body.file;
  if (!ACTIONS[action]) return res.status(400).send('unknown action');
  if (!/^[\w\-.]+$/.test(file)) return res.status(400).send('invalid file');
  const args = ACTIONS[action](file);
  const p = spawn(args[0], args.slice(1));
  p.stdout.pipe(res);
});
```

<summary>Safe: avoid shell tools — use native libraries</summary>

```js
// Example: use `sharp` instead of `convert` shell binary
const sharp = require('sharp');
app.post('/thumb', (req, res) => {
  // ... receive buffer
  sharp(req.file.buffer).resize(200, 200).toBuffer()
    .then(out => res.type('image/png').send(out))
    .catch(()=>res.status(500));
});
```

### Security Recommendations

* Avoid `exec`, `execSync` and any use of `shell: true`. Prefer `spawn`/`execFile` with argument arrays.
* Strictly validate and whitelist inputs (regex or enumeration).
* Prefer native Node libraries (sharp, fluent-ffmpeg with safe paramization, dns, net) to shell binaries.
* Run any necessary processes with least privilege, in containers, with resource/time limits.
* Add SAST rules to flag `exec`, `execSync`, `spawn(..., { shell: true })`, use code reviews to inspect command construction.

### Extra Notes

* CWE-78 — OS Command Injection.
* High severity — can lead to remote code execution (RCE) and full system compromise.

---

# Log Forging (Log Injection)

## Vulnerability Name – Log Forging (Log Injection)

### Description

When untrusted input is logged without normalization/escaping, attackers can inject newline and control characters (CRLF) to forge log entries, hide or obfuscate malicious activity, or pollute log parsers and SIEMs.

### Attack Scenario

1. Express app logs `logger.info('Login failed: ' + username)`.
2. Attacker sends `username = "attacker\r\nERROR: admin logged in"`.
3. Log file gains forged `ERROR` line, confusing incident responders or hiding real events.

### Applicability

**Applicable when**

* Using string concatenation or template strings to construct log messages with request data.
* Logging raw request bodies, headers, or exception messages without sanitization.
* Using plain-text log files parsed by log-processing tools that rely on line delimiters.

**Not applicable when**

* Using structured logging where fields are separate (e.g., pino, bunyan) and user input stored in properties, not concatenated message text.
* Sanitizing CRLF (`\r`, `\n`) and other control characters before logging.
* Log pipeline uses typed JSON logs rather than free-form text.

### Detection Clues

* `console.log("..."+req.body.user)` or `logger.info(`...${req.body.user}`)`.
* Raw writes to files `fs.appendFile` with user content.
* Log entries containing `\r\n` sequences from user fields.

<summary>Vulnerable: concatenated console/logging</summary>

```js
app.post('/login', (req, res) => {
  const user = req.body.username;
  console.log('Login attempt: ' + user); // vulnerable
  res.send('ok');
});
```

<summary>Vulnerable: logging headers/body directly</summary>

```js
app.use((req, res, next) => {
  console.warn('Headers: ' + JSON.stringify(req.headers)); // may include attacker input
  next();
});
```

<summary>Vulnerable: writing raw request to file log</summary>

```js
const fs = require('fs');
app.post('/submit', (req, res) => {
  fs.appendFileSync('requests.log', req.body.payload + '\n'); // vulnerable
  res.send('stored');
});
```

<summary>Safe: structured logging + parameterized messages</summary>

```js
const pino = require('pino');
const logger = pino();

app.post('/login', (req, res) => {
  logger.info({ username: sanitizeForLog(req.body.username) }, 'Login attempt'); // structured
  res.send('ok');
});
```

<summary>Safe: sanitize control chars centrally</summary>

```js
function sanitizeForLog(s) {
  return String(s).replace(/\r/g, '\\r').replace(/\n/g, '\\n');
}
console.log('Login attempt: %s', sanitizeForLog(user));
```

<summary>Safe: redact/separate sensitive fields</summary>

```js
logger.info({ userId: user.id, ip: req.ip }, 'Login attempt');
```

### Security Recommendations

* Use structured logging libraries (pino, bunyan, winston with JSON outputs) and pass user input as properties rather than concatenated message text.
* Centralize sanitization: escape CRLF and control characters in a single function used by logging middleware.
* Avoid logging full request bodies or redact sensitive values before logging.
* Monitor logs for suspicious entries with escaped CRLF sequences or duplicated timestamps.

### Extra Notes

* CWE-117 — Improper Output Neutralization for Logs.
* Medium priority but important for forensic integrity.

---

# Use of Broken or Risky Cryptography

## Vulnerability Name – Use of Broken or Risky Cryptographic Algorithms

### Description

Using deprecated/weak cryptography (MD5, SHA-1, DES, AES-ECB), custom encryption algorithms, insecure randomness (`Math.random()`), or hard-coded keys weakens security. Attackers can brute-force, create collisions, or otherwise defeat protections for passwords, tokens, or data at rest.

### Attack Scenario

1. App uses `crypto.createHash('md5')` for password hashing.
2. Attacker obtains hashes and uses rainbow tables or GPU cracking to recover plaintext passwords.
3. Compromised accounts and lateral movement follow.

### Applicability

**Applicable when**

* Use of `crypto.createHash('md5'|'sha1')` for passwords or integrity checks.
* Encryption using AES in ECB mode from older libraries or custom implementations.
* Random tokens generated with `Math.random()` or predictable seeds; keys hard-coded in repo.

**Not applicable when**

* Using modern, well-tested libraries and primitives: `bcrypt`, `argon2`, `scrypt` (via native modules), `crypto.randomBytes` for tokens, AES-GCM for encryption.
* Keys held in secure stores (KMS, Vault) and not in source.

### Detection Clues

* `crypto.createHash('md5')` or `'sha1'`.
* `createCipheriv(..., 'aes-128-ecb', ...)`, or libraries configured to use ECB.
* `Math.random()` for tokens, or literal secret strings in code.

<summary>Vulnerable: MD5 password hashing</summary>

```js
const crypto = require('crypto');

function hashPassword(pw) {
  return crypto.createHash('md5').update(pw).digest('hex'); // vulnerable
}
```

<summary>Vulnerable: AES-ECB with static key</summary>

```js
const crypto = require('crypto');
const key = Buffer.from('0123456789abcdef'); // hard-coded key (vulnerable)

function encrypt(data) {
  const cipher = crypto.createCipheriv('aes-128-ecb', key, null); // ECB mode vulnerable
  return Buffer.concat([cipher.update(data), cipher.final()]).toString('base64');
}
```

<summary>Vulnerable: tokens with Math.random()</summary>

```js
function makeToken() {
  return Math.random().toString(36).slice(2); // predictable - vulnerable
}
```

<summary>Safe: bcrypt / argon2 for password storage</summary>

```js
const bcrypt = require('bcrypt');
async function createUser(pw) {
  const hash = await bcrypt.hash(pw, 12); // salt and cost
  // store hash
}
```

<summary>Safe: use `crypto.randomBytes` and AES-GCM for encryption</summary>

```js
const crypto = require('crypto');

function makeToken() {
  return crypto.randomBytes(32).toString('base64url'); // cryptographically secure
}

function encrypt(plaintext, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]).toString('base64');
}
```

<summary>Safe: secrets in env/KMS, not in repo</summary>

```env
# .env (loaded via process.env in prod from a secure vault)
SECRET_KEY_STORE=aws-kms-uri-or-vault-ref
```

### Security Recommendations

* Use `bcrypt` or `argon2` for password storage (via `argon2` or `bcrypt` npm packages). Do not use fast hashes (MD5/SHA1).
* Use `crypto.randomBytes()` for tokens and IVs; use AES-GCM for authenticated encryption.
* Externalize keys to vaults/KMS; rotate keys regularly.
* Avoid rolling your own crypto; use vetted libraries and follow current recommendations (NIST/OWASP).
* SAST/Secrets scanning to detect hard-coded keys.

### Extra Notes

* CWE-327 — Use of a Broken or Risky Cryptographic Algorithm.
* OWASP A02:2021 — Cryptographic Failures.

---

# Code Injection (Eval / Template Injection / Unsafe Deserialization)

## Vulnerability Name – Code Injection

### Description

Executing or evaluating attacker-controlled code (via `eval`, `Function()`, template engines with unsafe compile options, or insecure deserialization) allows arbitrary server-side code execution. In Express this can appear through `eval()` of user expressions, insecure template usage, or `vm` contexts misused.

### Attack Scenario

1. App exposes an endpoint to compute expressions and calls `eval(req.query.expr)`.
2. Attacker supplies `__proto__`-based or `process`-based payloads to read files or spawn processes.
3. Server executes arbitrary JS with Node privileges — full compromise.

### Applicability

**Applicable when**

* Use of `eval`, `new Function(...)`, `vm.runInThisContext` with untrusted input.
* Using template engines that allow code execution (older versions or misconfigured compile settings).
* Unsafe deserialization of objects from untrusted sources (e.g., `deserialize()` from untrusted JSON with prototypes, or `circular-json` misuse).

**Not applicable when**

* No runtime evaluation of strings occurs; mapping of user inputs to known functions used instead.
* Deserialization done with safe parsers and no prototype pollution risk.
* `vm` used with strict context isolation and resource/timeouts (still risky).

### Detection Clues

* Use of `eval`, `new Function`, `vm.runInThisContext`, `vm.Script` in code paths that reference `req.*`.
* Template engine configs calling `.compile()` on user content, or `ejs.render(userInput)`.
* Libraries that perform unsafe eval-like behavior (some templating, rule engines).

<summary>Vulnerable: eval of user expression</summary>

```js
app.get('/calc', (req, res) => {
  const expr = req.query.expr; // attacker-controlled
  const result = eval(expr); // extremely vulnerable
  res.send(String(result));
});
```

<summary>Vulnerable: new Function on user input</summary>

```js
app.post('/script', (req, res) => {
  const fn = new Function('req', req.body.code); // vulnerable
  fn(req);
  res.send('ok');
});
```

<summary>Vulnerable: rendering user-supplied template string</summary>

```js
const ejs = require('ejs');

app.post('/preview', (req, res) => {
  const template = req.body.template; // attacker-controlled
  const html = ejs.render(template, { user: req.user }); // vulnerable if template untrusted
  res.send(html);
});
```

<summary>Safe: avoid eval — use whitelisted operations or parsers</summary>

```js
// Example: safe math parser instead of eval
const { evaluate } = require('mathjs'); // configure allowed functions
app.get('/calc', (req, res) => {
  const expr = req.query.expr;
  // validate allowed characters and tokens
  res.send(String(evaluate(expr))); // mathjs config for safety recommended
});
```

<summary>Safe: map inputs to predefined functions (no dynamic code)</summary>

```js
const ACTIONS = {
  'status': () => getStatus(),
  'flushCache': () => flushCache(),
};
app.post('/act', (req, res) => {
  const a = req.body.action;
  if (!ACTIONS[a]) return res.status(400).send('no');
  res.send(ACTIONS[a]());
});
```

<summary>Safe: sandbox execution with strict limits (if unavoidable)</summary>

```js
// Use external isolated process or heavy sandbox like isolated-vm with strict time/memory
// Prefer containerized worker with no network and minimal privileges.
```

### Security Recommendations

* Prohibit `eval`, `new Function`, or running arbitrary templates from users. SAST rules should flag them.
* Where DSL evaluation is required, implement a strict, vetted parser (math-only or whitelisted ops).
* Avoid untrusted template compilation; only compile trusted templates or use sandboxed template engines.
* For deserialization, avoid libraries that allow prototype pollution; use JSON.parse and validate input shapes.
* If sandboxing is required, run in separate process/container with strict resource/time limits.

### Extra Notes

* CWE-94 — Improper Control of Generation of Code.
* High impact — often leads directly to RCE.

---

# Permissive Cross-Domain Policy (CORS Misconfiguration)

## Vulnerability Name – Permissive Cross-Domain Policy (CORS Misconfiguration)

### Description

Using a permissive CORS policy (`Access-Control-Allow-Origin: *` or echoing Origin without validation), particularly combined with credentials, can let attacker-controlled websites make requests to the API from victim browsers and perform actions with the user’s session.

### Attack Scenario

1. Express API uses `cors()` with `origin: true` or `'*'` and `credentials: true`.
2. A malicious page sends `fetch()` to the API; the browser includes cookies and the server responds permitting the request.
3. Attacker's site can cause actions in the context of the logged-in user.

### Applicability

**Applicable when**

* Using `cors()` with `origin: true` and `credentials: true` in production without allowlist.
* Custom middleware mirrors `req.headers.origin` into `Access-Control-Allow-Origin` without checking against allowed list.
* Legacy `crossdomain.xml` or wildcard in `Access-Control-Allow-Origin` used.

**Not applicable when**

* CORS restricted to explicit domains, or `Access-Control-Allow-Credentials` not set.
* SameSite cookie settings and token-based auth (Authorization header) protect endpoints.

### Detection Clues

* `app.use(cors({ origin: true, credentials: true }))` or `app.use(cors())` unfiltered.
* Middleware setting `res.setHeader('Access-Control-Allow-Origin', req.headers.origin)` without verifying origin.
* `Access-Control-Allow-Origin: *` present in production responses.

<summary>Vulnerable: global allow-all CORS</summary>

```js
const cors = require('cors');
app.use(cors()); // defaults to allow all origins - risky if credentials expected
```

<summary>Vulnerable: echoing Origin header unvalidated</summary>

```js
app.use((req, res, next) => {
  const origin = req.get('Origin');
  if (origin) {
    res.set('Access-Control-Allow-Origin', origin); // dangerous if not whitelisted
    res.set('Access-Control-Allow-Credentials', 'true');
  }
  next();
});
```

<summary>Safe: explicit allowlist for origins</summary>

```js
const allowed = new Set(['https://app.example.com','https://admin.example.com']);
app.use((req, res, next) => {
  const origin = req.get('Origin');
  if (allowed.has(origin)) {
    res.set('Access-Control-Allow-Origin', origin);
    res.set('Access-Control-Allow-Credentials', 'true');
  }
  next();
});
```

<summary>Safe: configure `cors` with origin function for validation</summary>

```js
const cors = require('cors');
const allowedOrigins = ['https://app.example.com'];
app.use(cors({
  origin: function(origin, callback){
    if (!origin) return callback(null, true); // allow server-to-server or same-origin
    if (allowedOrigins.indexOf(origin) !== -1) return callback(null, true);
    callback(new Error('Not allowed by CORS'));
  },
  credentials: true
}));
```

<summary>Safe: use SameSite cookies / token auth and avoid credentials</summary>

```js
// set cookies with SameSite and Secure flags
res.cookie('sid', sid, { httpOnly:true, secure:true, sameSite:'Strict' });
```

### Security Recommendations

* Do not permit wildcard origins in production. Use a strict allowlist or origin validation function.
* If credentials are required, origin must be explicit (cannot be `*`).
* Prefer token-based auth in APIs consumed by third parties; set SameSite on cookies appropriately.
* Monitor CORS headers in production and block uses of `Access-Control-Allow-Origin: *` where credentials are used.

### Extra Notes

* CWE-942 — Permissive Cross-domain Policy with Untrusted Domains.
* OWASP: CORS misconfigurations can enable cross-site data leakage.

---

# LDAP Injection

## Vulnerability Name – LDAP Injection

### Description

Constructing LDAP queries/filters by concatenating untrusted user input allows an attacker to inject LDAP filter meta-characters (like `*`, `(`, `)`, `\`) to manipulate queries — bypassing authentication or extracting directory information.

### Attack Scenario

1. App builds LDAP filter `(|(uid=${username})(mail=${username}))` and performs search bind.
2. Attacker sends `username=*)(|(objectClass=*))`.
3. Filter becomes broad and returns many entries or allows bypass.

### Applicability

**Applicable when**

* Using `ldapjs`, `activedirectory2`, or `node-ldapauth` with manually assembled filter strings that include request data.
* Performing search-based authentication rather than bind-by-DN.
* Concatenating multiple user fields into complex filters.

**Not applicable when**

* Using parameterized/builder APIs or escaping library helpers.
* Using direct bind with user DN and password where appropriate instead of searching.
* Validating username formats and escaping LDAP special characters before construction.

### Detection Clues

* Filter strings generated by template literals or `+` concatenation containing `req.body`/`req.query`.
* LDAP responses that match unexpected numbers of entries after certain inputs.
* Logs or alerts showing `*`, `(`, `)` in username values.

<summary>Vulnerable: naive filter concatenation with ldapjs</summary>

```js
const ldap = require('ldapjs');

function authenticate(username, password, cb) {
  const client = ldap.createClient({ url: 'ldap://ldap.example' });
  const filter = `(uid=${username})`; // vulnerable
  client.search('ou=users,dc=example,dc=com', { filter }, (err, res) => {
    // ...
  });
}
```

<summary>Vulnerable: building compound filters via interpolation</summary>

```js
const filter = `(&(|(uid=${username})(mail=${username}))(objectClass=person))`;
client.search('dc=example', { filter }, ...);
```

<summary>Safe: escape LDAP filter metacharacters</summary>

```js
function escapeLdap(s = '') {
  return s.replace(/\\/g, '\\5c')
          .replace(/\*/g, '\\2a')
          .replace(/\(/g, '\\28')
          .replace(/\)/g, '\\29')
          .replace(/\0/g, '\\00');
}
const filter = `(uid=${escapeLdap(username)})`;
```

<summary>Safe: use bind-by-dn for auth or ldapjs filters built safely</summary>

```js
// Construct DN from escaped components and bind directly
const userDN = `uid=${escapeLdap(username)},ou=users,dc=example,dc=com`;
client.bind(userDN, password, (err) => {
  // success validates credentials without a search filter
});
```

<summary>Safe: validate username pattern before use</summary>

```js
if (!/^[a-zA-Z0-9._-]+$/.test(username)) return cb(new Error('Invalid username'));
```

### Security Recommendations

* Escape LDAP meta-characters in user input before inserting into filters.
* Prefer bind-by-DN authentication when possible (less prone to injection).
* Validate input formats (regex) as an additional protection layer.
* Use least-privileged LDAP service accounts and audit LDAP queries.

### Extra Notes

* CWE-90 — LDAP Injection.
* LDAP injection can enable auth bypass or data leakage — treat as high risk for directory-integrated systems.

---

## Final: Quick Triage Checklist & Detection Keywords

* **Command injection**: `child_process.exec`, `execSync`, `spawn(..., { shell: true })`, template strings with `req.*`.
* **Log forging**: `console.log("..."+req.body)`, template strings in logs, raw `fs.appendFile`.
* **Broken crypto**: `crypto.createHash('md5'|'sha1')`, `createCipheriv(..., 'aes-128-ecb', ...)`, `Math.random()` for tokens, hard-coded keys.
* **Code injection**: `eval`, `new Function`, `vm.runInThisContext`, `ejs.render(userInput)` + untrusted templates.
* **Permissive CORS**: `app.use(cors())` without config, `res.set('Access-Control-Allow-Origin', req.get('Origin'))`.
* **LDAP injection**: string interpolation in LDAP filters, e.g., `` `(uid=${username})` ``.

---

If you want I can:

* Export each entry as separate `.md` files for documentation,
* Generate **Semgrep** / ESLint rules to detect the insecure patterns above,
* Produce unit/integration test snippets (Mocha/Jest + supertest) that assert safe behavior,
* Create short remediation pull-request templates you can drop into issues.

Which follow-up would you like?

Below is a **vulnerability triage playbook** for **Express (Node.js)** applications covering the five vulnerabilities you listed.
Each entry follows the same structure you requested and includes **multiple vulnerable patterns** and **multiple secure patterns** inside compact collapsible code blocks using `<summary>Title</summary>` (no `<details>` tag). Use this for triage, SAST rules, or remediation guidance.

---

# Open Redirect

## Vulnerability Name – Open Redirect

### Description

An **Open Redirect** occurs when an Express app redirects a user to a URL derived from untrusted input (query param, header, request body) without validating that destination. Attackers can use this to phish users, steal tokens, or facilitate social-engineering attacks.

### Why it's a risk in Express

`res.redirect()` and `res.location()` are common in Express apps. If they accept unvalidated values from `req.query`, `req.body`, or headers, a malicious URL can cause users to leave your trusted domain and land on an attacker-controlled site.

### Attack Scenario (step-by-step)

1. Victim clicks `https://app.example.com/login?next=https://evil.com`.
2. App after authentication does `res.redirect(req.query.next)` (no validation).
3. Victim is sent to `https://evil.com` which phishes credentials or steals tokens.

### Applicability

**Applicable when**

* Routes call `res.redirect()`/`res.location()` with user input (`req.query.next`, `req.body.target`, `req.get('Referer')`).
* OAuth or SSO flows allow arbitrary `redirect_uri` values.
* Middleware or proxy logic sets `Location` header using request data.

**Not applicable when**

* Redirect targets are resolved by server-side route names or IDs (internal mapping).
* You validate URLs with an allowlist, or use `url.parse` and check host/path.
* Destination is restricted to relative/local paths only.

### Detection Clues

* `res.redirect(userInput)` or `res.location(userInput)` where `userInput` comes from `req.*`
* Patterns like `return res.redirect(req.query.next || '/')`
* Presence of `next`, `returnUrl`, `redirect_uri`, or `dest` parameters used in redirects

<summary>Vulnerable: direct redirect from `next`</summary>

```js
// vulnerable
app.get('/login', (req, res) => {
  // after successful login
  const next = req.query.next;
  return res.redirect(next); // unsafe if next is external
});
```

<summary>Vulnerable: middleware echoing Location header</summary>

```js
// vulnerable
app.use((req, res, next) => {
  const dest = req.get('X-Redirect-To');
  if (dest) {
    res.set('Location', dest); // attacker-controlled header -> redirect
    res.status(302).end();
    return;
  }
  next();
});
```

<summary>Safe: allowlist of hosts / only local paths</summary>

```js
const { URL } = require('url');
const ALLOWED_HOSTS = new Set(['app.example.com', 'trusted.example.org']);

function isAllowedRedirect(url, host) {
  try {
    const u = new URL(url, `https://${host}`); // treat relative as local
    if (u.origin === `null`) return false;     // malformed
    // allow only same-host or allowlist
    return u.hostname === host || ALLOWED_HOSTS.has(u.hostname);
  } catch (e) {
    return false;
  }
}

app.post('/login', (req, res) => {
  const next = req.body.next;
  if (isAllowedRedirect(next, req.hostname)) return res.redirect(next);
  return res.redirect('/');
});
```

<summary>Safe: map named destinations (preferred)</summary>

```js
const DEST_MAP = { home: '/', dashboard: '/dashboard' };

app.post('/login', (req, res) => {
  const key = req.body.dest;
  return res.redirect(DEST_MAP[key] || '/');
});
```

### Security Recommendations

* Prefer named destinations (IDs) or server-side mapping instead of raw URLs.
* If absolute URLs are allowed, validate scheme (`http`/`https`) and host against an allowlist.
* Disallow protocol-relative (`//`) and `javascript:`/`data:` schemes.
* Log redirect requests to track unusual destinations.
* For OAuth clients, require pre-registered redirect URIs and exact matching.

### Extra Notes

* CWE-601 — URL Redirection to Untrusted Site (Open Redirect).
* OWASP: redirects often used in phishing flows — treat as high priority for public pages.

---

# Path Traversal

## Vulnerability Name – Path Traversal (Directory Traversal)

### Description

**Path Traversal** happens when user-controlled input is used to build filesystem paths without canonicalization, allowing attackers to escape the intended directory (e.g., `../../etc/passwd`) and read or write arbitrary files.

### Why it's a risk in Express

Express apps commonly serve or accept files (uploads, downloads). Using `path.join()` or `fs.readFile()` with unvalidated filename parameters can expose sensitive files or code.

### Attack Scenario

1. Endpoint accepts `GET /download?file=report.pdf`.
2. Attacker requests `file=../../.env` (or encoded `%2e%2e/`), and server concatenates `path.join(STORAGE, file)`.
3. Server returns `.env` (secrets leaked).

### Applicability

**Applicable when**

* Code uses `fs.*`, `createReadStream`, `sendFile`, or `express.static` with user-provided paths.
* Upload handlers write to paths derived from user input.
* Apps expose debug or admin endpoints that accept filenames.

**Not applicable when**

* Using opaque IDs mapped to stored paths in database.
* Canonicalization (`path.resolve`) and containment checks are used.
* Storage is object-based (S3/GCS) with per-object keys not directly mapping to filesystem names.

### Detection Clues

* `fs.readFile(path.join(..., req.query.file))`
* `res.sendFile(path)` where path built from `req.*`
* `express.static` served from directories accessible with user-specified subpaths

<summary>Vulnerable: direct `path.join` with user input</summary>

```js
const path = require('path');
app.get('/download', (req, res) => {
  const base = path.join(__dirname, 'uploads');
  const file = req.query.file; // attacker-controlled
  const p = path.join(base, file); // vulnerable
  res.sendFile(p);
});
```

<summary>Vulnerable: saving upload to user-provided subpath</summary>

```js
app.post('/upload', (req, res) => {
  const saveTo = path.join(__dirname, 'uploads', req.body.dest || req.file.originalname);
  fs.writeFileSync(saveTo, req.file.buffer); // vulnerable if dest contains ../
  res.send('ok');
});
```

<summary>Safe: canonicalize and enforce base containment</summary>

```js
const path = require('path');
app.get('/download', (req, res) => {
  const base = path.resolve(__dirname, 'uploads');
  const target = path.resolve(base, req.query.file || '');
  if (!target.startsWith(base + path.sep)) {
    return res.status(400).send('Invalid file path');
  }
  res.sendFile(target);
});
```

<summary>Safe: map ID -> stored path (no raw filenames)</summary>

```js
// store: { id: 'abc', path: '/srv/uploads/abc.pdf' }
app.get('/download/:id', (req, res) => {
  const meta = db.findFile(req.params.id);
  if (!meta) return res.status(404).end();
  res.sendFile(meta.path);
});
```

### Security Recommendations

* Never trust user-supplied filenames. Use IDs or sanitize strictly.
* Use `path.resolve()` / `path.normalize()` and ensure resolved path is within a base directory.
* Limit file types and enforce size limits; scan for malware if needed.
* Run the app with least privileges; keep sensitive files outside the app runtime user’s access.

### Extra Notes

* CWE-22 — Improper Limitation of a Pathname to a Restricted Directory.
* High risk when endpoints expose file download/upload functionality.

---

# Cross-Site Scripting (XSS — Reflected & Stored)

## Vulnerability Name – Cross-Site Scripting (XSS)

### Description

**XSS** occurs when untrusted data is included in HTML output without context-appropriate encoding (HTML body, attributes, JS). In Express apps that render templates (EJS, Handlebars, Pug) or send HTML, misuse of unescaped rendering or `res.send()` with interpolated strings causes XSS.

### Why it's a risk in Express

Many Express apps render server-side templates or return HTML fragments. Template engines differ in default escaping behavior — developers sometimes deliberately bypass escaping (e.g., `{{{ }}}` in Handlebars) and introduce XSS.

### Attack Scenario

* **Reflected**: `GET /search?q=<script>…</script>` => server constructs HTML with `q` and responds; script executes in victim browser.
* **Stored**: comment posted with `<img onerror=...>` saved to DB, later rendered raw to other users.

### Applicability

**Applicable when**

* Templates or responses inject user inputs via unescaped inserts (`res.send('<div>' + q + '</div>')`).
* Using template features that explicitly disable escaping (Handlebars triple-stash `{{{body}}}`, EJS `<%- body %>`, etc.).
* Client-side code writes server-provided values into DOM with `innerHTML` (see DOM XSS section).

**Not applicable when**

* Templates use auto-escaping by default and you do not use unescaped output.
* You sanitize user-provided HTML with a library (DOMPurify server-side, sanitize-html).
* You properly encode for the context (HTML, attr, JS) before insertion.

### Detection Clues

* `res.send('<div>' + req.query.input + '</div>')`
* Template usage: `{{{...}}}`, `<%- ... %>`, or Handlebars/EJS unescaped outputs
* Any `dangerouslySetInnerHTML`-like pattern in SSR outputs

<summary>Vulnerable: concatenating user input into HTML response</summary>

```js
app.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.send(`<h1>Search results for ${q}</h1>`); // vulnerable
});
```

<summary>Vulnerable: Handlebars triple-stash or EJS unescaped</summary>

```js
// Handlebars template: vulnerable if comment.body contains script
<div class="comment">
  {{{comment.body}}}   <!-- unescaped -->
</div>
```

```ejs
<!-- EJS -->
<div><%- comment.body %></div> <!-- unescaped -->
```

<summary>Safe: use template engine escaping & encode for context</summary>

```js
// EJS default escapes: <%= value %> is safe
res.render('search', { q: q }); // template uses <%= q %>
```

<summary>Safe: sanitize rich HTML with a vetted library</summary>

```js
const sanitizeHtml = require('sanitize-html');

app.post('/comment', (req, res) => {
  const clean = sanitizeHtml(req.body.comment, {
    allowedTags: ['b','i','a'],
    allowedAttributes: { a: ['href'] }
  });
  db.save({ comment: clean });
  res.send('saved');
});
```

<summary>Safe: for inline JS, JSON-encode server-side value</summary>

```html
<script>
  // server injects JSON-safe representation
  var user = <%- JSON.stringify(user) %>;
  // use textContent on DOM for any insertion
</script>
```

### Security Recommendations

* Rely on template engine auto-escaping; avoid unescaped outputs (`{{{}}}` / `<%-` / `|safe`).
* Sanitize rich user HTML with a library and apply strict allowlists.
* Encode for the correct context: HTML, attribute, or JS (use JSON serialization for JS).
* Implement CSP (Content-Security-Policy) to mitigate impact of XSS.
* Use HTTPOnly cookies and secure flags to limit token theft.

### Extra Notes

* CWE-79 — Improper Neutralization of Input During Web Page Generation.
* XSS is one of the most common high-impact web vulnerabilities.

---

# DOM-Based XSS

## Vulnerability Name – DOM-Based Cross-Site Scripting (DOM XSS)

### Description

**DOM XSS** is a client-side XSS that occurs when client-side JavaScript uses untrusted DOM sources (e.g., `location.hash`, `location.search`, `document.referrer`) and inserts them into the DOM with unsafe sinks (`innerHTML`, `document.write`, `outerHTML`). Express servers can cause DOM XSS by serving vulnerable static JS or embedding unescaped data into scripts.

### Why it's a risk in Express

Even if server templates escape output, static JS files or server-provided scripts may read URL fragments or query strings and write them into DOM insecurely. This is especially common in single-page apps served by Express or pages that render dynamic JS blocks.

### Attack Scenario

1. Express serves page with client JS: `document.getElementById('out').innerHTML = location.hash.substring(1)`.
2. Attacker crafts `https://app.example.com/page#<img src=x onerror=alert(1)>`.
3. Victim opens the page, JS runs and executes injected markup.

### Applicability

**Applicable when**

* Static or server-generated JS uses `innerHTML`, `outerHTML`, `document.write`, or `insertAdjacentHTML` with `location.*` values or document.referrer.
* Server embeds user-controlled values inside script blocks without JSON-encoding.

**Not applicable when**

* Client code uses safe DOM APIs (`textContent`, `setAttribute`) or sanitizes data before insertion.
* CSP is strict and disallows inline scripts or untrusted sources.

### Detection Clues

* Client code or templates with `.innerHTML = location.hash` or `document.write(location.search)`
* Script blocks that use `new URLSearchParams(location.search).get('...')` then set `innerHTML` or `outerHTML`

<summary>Vulnerable: using `location.hash` directly</summary>

```html
<!-- served by Express -->
<script>
  document.getElementById('msg').innerHTML = location.hash.substring(1); // vulnerable
</script>
```

<summary>Vulnerable: inserting search param into DOM</summary>

```html
<script>
  const name = new URLSearchParams(location.search).get('name');
  document.querySelector('#greet').innerHTML = 'Hello ' + name; // vulnerable
</script>
```

<summary>Safe: use `textContent` or sanitized insertion</summary>

```html
<script>
  const name = new URLSearchParams(location.search).get('name') || '';
  document.getElementById('greet').textContent = 'Hello ' + name; // safe
</script>
```

<summary>Safe: sanitize/encode before using innerHTML</summary>

```html
<script>
  function escapeHtml(s) {
    return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  const raw = location.hash.substring(1);
  document.getElementById('msg').innerHTML = escapeHtml(raw);
</script>
```

### Security Recommendations

* On client side prefer `textContent`, `value`, and other text-only sinks.
* JSON-encode server data when embedding into scripts, and avoid inline script concatenation.
* Apply CSP to prevent inline scripts and restrict script sources.
* Review all static JS served by Express and audit for DOM sinks.

### Extra Notes

* DOM XSS is frequently overlooked because the vulnerable code lives in JS files, not server templates. Treat as separate class of XSS.

---

# Improper Certificate Validation (TLS/SSL)

## Vulnerability Name – Improper Certificate Validation

### Description

Improper certificate validation occurs when an Express app (or Node process) disables TLS/SSL certificate checks for outbound HTTPs calls (e.g., `rejectUnauthorized: false`, `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`) or uses custom `tls` contexts that accept untrusted certs. This enables MITM attacks and credential/token interception.

### Why it's a risk in Express

Express apps often call external services (APIs, webhooks). If TLS validation is disabled in `https`, `axios`, `node-fetch`, or `request` clients, an attacker can intercept and manipulate traffic between your app and upstream services.

### Attack Scenario

1. App makes `axios.get('https://api.example.com', { httpsAgent: new https.Agent({ rejectUnauthorized: false }) })`.
2. Attacker performs MITM with self-signed cert; app accepts it.
3. Attacker observes/tamper tokens or sensitive data passed to the API.

### Applicability

**Applicable when**

* `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'` is set (global bypass).
* HTTP clients configured with `rejectUnauthorized: false` (https.Agent), or axios `httpsAgent` set accordingly.
* Custom TLS contexts disable hostname verification or accept self-signed certs indiscriminately.

**Not applicable when**

* Default Node/OpenSSL trust store used and `rejectUnauthorized` left true.
* You use pinned certs or a managed trust store and validate hostnames.
* Mutual TLS used properly when applicable.

### Detection Clues

* `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`
* `new https.Agent({ rejectUnauthorized: false })`
* axios/fetch/configs that disable verification; usage of `NODE_TLS_REJECT_UNAUTHORIZED` in code or in environment

<summary>Vulnerable: disabling TLS verification globally</summary>

```js
// vulnerable — disables Node's cert verification globally
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
```

<summary>Vulnerable: axios with rejectUnauthorized false</summary>

```js
const https = require('https');
const axios = require('axios');

const agent = new https.Agent({ rejectUnauthorized: false }); // vulnerable
axios.get('https://api.example.com/data', { httpsAgent: agent })
  .then(r => res.json(r.data));
```

<summary>Vulnerable: request with strictSSL false</summary>

```js
// request (deprecated) example
request({ url: 'https://api', strictSSL: false }, (err, resp, body) => { ... }); // vulnerable
```

<summary>Safe: use default verification or provide trusted CA bundle</summary>

```js
// default axios call (secure)
axios.get('https://api.example.com').then(r => res.json(r.data));

// or use a custom CA bundle (cert pinned)
const agent = new https.Agent({ ca: fs.readFileSync('/path/to/ca.pem') });
axios.get('https://api.example.com', { httpsAgent: agent });
```

<summary>Safe: certificate pinning / use system trust / mTLS</summary>

```js
// For high-security: use mTLS or pin the server certificate fingerprint
// Example: check server cert fingerprint after TLS handshake (manual verification)
```

### Security Recommendations

* Never set `NODE_TLS_REJECT_UNAUTHORIZED = '0'` in production.
* Keep `rejectUnauthorized: true` (default). If using custom agents, provide trust store/CAs.
* Use managed secrets and trust stores (OS, Docker, or secret manager) and avoid bundling self-signed CA keys in code unless necessary.
* For high-sensitivity systems consider pinning or mutual TLS, and rotate pinned certs carefully.
* Add SAST rules to detect `NODE_TLS_REJECT_UNAUTHORIZED`, `rejectUnauthorized: false`, or `strictSSL: false`.

### Extra Notes

* CWE-295 — Improper Certificate Validation.
* MitM risk is severe for services that exchange tokens/auth data.

---

## Common Detection Keywords to Flag (Express codebases)

* **Open Redirect:** `res.redirect(req.query.next)`, `res.location(req.*)`, `redirect_uri`, `next`, `returnUrl`.
* **Path Traversal:** `path.join(base, req.query.file)`, `fs.readFile` with `req.*`, `res.sendFile()` with untrusted path.
* **XSS:** `res.send('<div>' + req.query.q + '</div>')`, template unescaped outputs (`{{{ }}}`, `<%- %>`), `dangerouslySetInnerHTML` in SSR.
* **DOM XSS:** client-side `.innerHTML = location.hash`, `document.write(location.search)` in served JS.
* **TLS validation:** `process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`, `new https.Agent({ rejectUnauthorized: false })`, axios/ request options disabling cert checks.
* **General risky patterns:** string concatenation with `req.*`, `eval`, `child_process.exec`, `execSync`, `spawn(..., { shell: true })`.

---

## Quick Prioritization Guidance

* Immediate high severity: Command injection (if exposed publicly), Improper certificate validation (exfiltration risk), Path traversal exposing secrets.
* High severity: Stored XSS on pages with authenticated users, Open redirect on login flows (phishing).
* Medium severity: DOM XSS (context-dependent), open redirect on internal-only flows.
* Use exploitability context: public endpoints, authentication-required flows, presence of sensitive data.

---

If you’d like I can:

* Generate **Semgrep** or **ESLint** rules to detect the vulnerable patterns above,
* Export each entry as separate `.md` files (Docusaurus-ready),
* Produce **Jest + supertest** unit tests that assert correct behavior (e.g., redirect validation, path traversal protection), or
* Create a short remediation PR template to attach to triage tickets.

Which follow-up helps you most?
