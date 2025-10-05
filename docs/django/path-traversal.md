---
id: django-path-traversal
title: Path Traversal in Django
description: Vulnerability triage playbook entry for Path Traversal in Django applications — attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability, path-traversal, django]
---

# Path Traversal 📁🚫

## Description

Path Traversal occurs when user input is used to access filesystem paths without proper normalization or restriction. In Django this commonly impacts file downloads or file uploads where filenames or paths are controllable by users. Impact: reading sensitive files, overwriting files, or code execution.

---

## Attack Scenario 🔍

1. Endpoint accepts filename/path parameter or uses uploaded filename.
2. Code concatenates that value into file access operations (`open`, `sendfile`, `FileResponse`) without normalization.
3. Attacker uses `../` or encoded variants to escape intended directories and access sensitive files.

---

## Applicability ✅ / ❌

**Applicable when:**

* Serving files from disk based on user-provided filename/path.
* Saving uploads using original `filename` without sanitizing.
* Using `os.path.join(BASE_DIR, user_input)` without canonicalization checks.

**Not applicable when:**

* Files are keyed by ID and mapped server-side (no raw filename use).
* Using storage backends (S3 with signed URLs) rather than local filesystem.
* Using Django utilities that enforce base root (e.g., `django.utils._os.safe_join`) correctly.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — naive open with user input</summary>

```
# Vulnerable: directly opening user-provided path
def download(request):
    filename = request.GET.get('file')
    path = os.path.join(settings.MEDIA_ROOT, filename)
    with open(path, 'rb') as f:
        return HttpResponse(f.read(), content_type='application/octet-stream')
```

<summary>Vulnerable Example 2 — saving upload with original filename</summary>

```
# Vulnerable: using uploaded filename directly
def handle_upload(file):
    out_path = os.path.join(settings.UPLOAD_ROOT, file.name)
    with open(out_path, 'wb') as f:
        f.write(file.read())
```

**Patterns to search:**

* `open()` / `os.path.join()` with unvalidated user input
* `FileResponse`, `sendfile` where path is built from request params
* `file.name` being used directly to create paths

---

<summary>Safe Example 1 — use safe_join (recommended)</summary>

```
# Safe: use django's safe_join to prevent escaping base dir
from django.utils._os import safe_join
from django.http import FileResponse

def download_safe(request):
    filename = request.GET.get('file')
    try:
        path = safe_join(settings.MEDIA_ROOT, filename)
    except SuspiciousFileOperation:
        return HttpResponseBadRequest("Invalid filename")
    return FileResponse(open(path, 'rb'))
```

<summary>Safe Example 2 — map IDs to filenames</summary>

```
# Safe: store mapping in DB and use ID to retrieve file path
def get_file(request, file_id):
    rec = UploadedFile.objects.get(pk=file_id)
    path = rec.path_on_server  # sanitized and stored at upload time
    return FileResponse(open(path, 'rb'))
```

<summary>Safe Example 3 — sanitize upload filenames</summary>

```
# Safe: sanitize filename on upload
from django.utils.text import get_valid_filename

def handle_upload_safe(uploaded_file):
    safe_name = get_valid_filename(uploaded_file.name)
    path = os.path.join(settings.UPLOAD_ROOT, safe_name)
    with open(path, 'wb') as f:
        f.write(uploaded_file.read())
```

---

## Security Recommendations 🔐

* **Canonicalize and validate** paths using `safe_join` or `Path.resolve()` and compare to base.
* **Avoid using raw filenames from users**; map by ID.
* **Sanitize uploaded filenames** (`get_valid_filename`) and strip path separators.
* **Run app with limited privileges** so file reads are constrained.
* **Use storage backends (S3) with signed URLs** for public file serving.

---

## Extra Notes 📚

* **CWE:** CWE‑22 — Path Traversal.
* **OWASP:** File handling guidance.
* **Django tip:** `safe_join` raises `SuspiciousFileOperation` for escapes.

---
