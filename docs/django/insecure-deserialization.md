---
id: django-insecure-deserialization
title: Insecure Deserialization in Django
description: Vulnerability triage playbook entry for Insecure Deserialization in Django applications — attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability, insecure-deserialization, django]
---

# Insecure Deserialization ⚠️📦

## Description

Insecure deserialization occurs when untrusted serialized data is deserialized into objects without validation, enabling attackers to craft payloads that result in remote code execution or data manipulation. In /Django, common dangerous APIs include `pickle.loads`, `yaml.load` (unsafe loader), or `marshal` with untrusted data.

---

## Attack Scenario 🔍

1. Endpoint accepts serialized data (uploaded file, form value, cookie, message).
2. Server deserializes with `pickle.loads()` or `yaml.load()` without validation.
3. Attacker supplies a crafted payload that executes arbitrary code during deserialization.

---

## Applicability ✅ / ❌

**Applicable when:**

* Code deserializes untrusted inputs with `pickle`, `marshal`, `yaml.load` (unsafe), or `PyYAML` default loader.
* Session/storage mechanisms use unsafe serializers.
* Deserialization occurs for objects that control execution flow.

**Not applicable when:**

* Only safe formats (JSON) are used and deserialized via `json.loads()` into simple data structures.
* Deserialized data is cryptographically authenticated and only originates from trusted sources.
* Use of safe YAML loader (`safe_load`) and other safe libraries.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — pickle.loads on user data</summary>

```
# Vulnerable: deserializing untrusted blob with pickle
import pickle
from django.http import HttpResponse

def upload_blob(request):
    blob = request.body  # attacker-controlled
    obj = pickle.loads(blob)  # RCE risk
    return HttpResponse("ok")
```

<summary>Vulnerable Example 2 — yaml.load (unsafe)</summary>

```
# Vulnerable: yaml.load with default loader
import yaml

def parse_yaml(yaml_text):
    data = yaml.load(yaml_text)  # may execute arbitrary constructors
    return data
```

<summary>Vulnerable Example 3 — insecure deserialization of cookies</summary>

```
# Vulnerable: custom cookie storing pickled data
def get_user_settings(request):
    val = request.COOKIES.get('settings')
    return pickle.loads(base64.b64decode(val))
```

**APIs/patterns to flag:**

* `pickle.loads`, `pickle.load`
* `yaml.load` (without `safe_load`)
* `marshal.loads`, `eval` on untrusted strings
* Custom deserializers that accept arbitrary classes/types

---

<summary>Safe Example 1 — use JSON and explicit types</summary>

```
# Safe: use JSON for untrusted input
import json

def parse_json(request):
    data = json.loads(request.body)  # returns dict/list only
    return data
```

<summary>Safe Example 2 — PyYAML safe_load</summary>

```
# Safe: use safe_load to avoid executing arbitrary constructors
import yaml

def parse_yaml_safe(yaml_text):
    data = yaml.safe_load(yaml_text)
    return data
```

<summary>Safe Example 3 — signed serialized payloads</summary>

```
# Safe: use django signing for integrity & authenticity
from django.core import signing

def receive_signed(request):
    signed = request.POST['payload']
    try:
        data = signing.loads(signed)  # verifies signature and only returns simple objects
    except signing.BadSignature:
        raise Http404()
    return data
```

---

## Security Recommendations 🔐

* **Avoid `pickle` / `marshal` / `eval` on untrusted data.**
* **Use safe formats** (JSON) and `json.loads()` into basic types.
* **For YAML**, use `yaml.safe_load()` only.
* **Sign and/or encrypt** serialized blobs (e.g., `django.core.signing`) and verify before deserialization.
* **Restrict accepted types** and validate content before use.
* **Inventory dependencies** for known gadget chains.

---

## Extra Notes 📚

* **CWE:** CWE‑502 — Deserialization of Untrusted Data.
* **OWASP:** Insecure Deserialization guidance.
* **Compliance:** RCE via deserialization can lead to major breaches (GDPR, PCI).

---
