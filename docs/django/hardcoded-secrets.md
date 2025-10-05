---
id: django-hardcoded-secrets
title: Hardcoded Secrets & Passwords in Django
description: Vulnerability triage playbook entry on hardcoded secrets and passwords in Django applications — detection, secure alternatives, and remediation guidance.
tags: [security,vulnerability, hardcoded-Secrets, django]
---

# Hardcoded Secrets & Passwords 🔐🧾

## Description

Hardcoding secrets (SECRET_KEY, DB passwords, API keys) in source code or configuration leads to credential leakage via source control, builds, or public repos. Attackers may obtain secrets and impersonate services, decrypt data, or escalate access.

---

## Attack Scenario 🔍

1. Developer stores secrets in `settings.py` or constants in code.
2. Repo is leaked, cloned, or accessed by unauthorized users (public GitHub, CI logs).
3. Attacker uses the secret to sign tokens, access DB, or call third-party APIs.

---

## Applicability ✅ / ❌

**Applicable when:**

* `settings.py` contains `SECRET_KEY = '...'` or `DATABASES` has plaintext credentials.
* API keys or certificates are checked into source control.
* Build pipelines echo secrets into logs.

**Not applicable when:**

* Secrets are stored in environment variables, secret managers (HashiCorp Vault, AWS Secrets Manager) or encrypted config and never in source.
* Access to secrets is restricted by IAM and audited.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — SECRET_KEY in settings</summary>

```python
# Vulnerable: secret in source
SECRET_KEY = 'K3y_f0r_local_dev_please_change_me'
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'appdb',
        'USER': 'app',
        'PASSWORD': 's3cr3t',  # hardcoded password
        'HOST': 'db',
    }
}
```

<summary>Vulnerable Example 2 — API key constant</summary>

```python
# Vulnerable: API key in module
OPENAI_API_KEY = "sk-XXXXXXXXXXXXXXXXXXXXXX"
```

**Patterns to search:**

* `SECRET_KEY =`
* `PASSWORD =` or raw credentials in `settings.py`
* API keys, tokens (strings that look like long random tokens)
* `.env` files checked into repo

---

<summary>Safe Example 1 — environment variables</summary>

```python
# Safe: read secrets from env vars
import os

SECRET_KEY = os.environ['DJANGO_SECRET_KEY']
DATABASES = {
    'default': {
        'ENGINE': os.environ.get('DB_ENGINE', 'django.db.backends.postgresql'),
        'NAME': os.environ['DB_NAME'],
        'USER': os.environ['DB_USER'],
        'PASSWORD': os.environ['DB_PASSWORD'],
        'HOST': os.environ.get('DB_HOST', 'localhost'),
    }
}
```

<summary>Safe Example 2 — use python-decouple or django-environ</summary>

```
# Safe: using django-environ
import environ
env = environ.Env()
environ.Env.read_env()  # loads .env (not checked into VCS)
SECRET_KEY = env('DJANGO_SECRET_KEY')
```

<summary>Safe Example 3 — use secrets manager / vault</summary>

```text
# Safe: architecture
- Store secrets in AWS Secrets Manager / HashiCorp Vault / Azure Key Vault.
- Fetch at runtime via IAM role and cache in memory (never write to disk).
```

---

## Security Recommendations 🔐

* **Never commit secrets** to source control.
* Use **environment variables** or libraries like `django-environ` or `python-decouple` for local development.
* Use a **secrets manager** (Vault, AWS Secrets Manager, etc.) for production.
* **Rotate secrets** regularly and revoke exposed keys.
* **Scan repos** with secret detection tools (git-secrets, truffleHog, detect-secrets) in CI.
* **Do not log** secrets; redact in logs.
* **Use distinct secrets per environment** and enforce least privilege.

---

## Extra Notes 📚

* **CWE:** CWE‑798 — Use of Hard-coded Credentials.
* **OWASP:** Sensitive Data Exposure guidance.
* **Django tip:** Protect `SECRET_KEY` — it’s used for signing sessions, password reset tokens, etc.

---
