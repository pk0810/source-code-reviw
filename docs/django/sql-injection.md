---
id: django-sql-injection
title: SQL Injection in Django
description: Vulnerability triage playbook entry for SQL Injection in Django applications — attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability, sql-injection, django]
---

# SQL Injection 🛡️

## Description

SQL Injection happens when untrusted input is concatenated into SQL statements and executed by the database. In Django apps this can occur when developers bypass the ORM and build SQL with string concatenation, or misuse ORM/raw query APIs. Impact: data leakage, unauthorized modification, authentication bypass, or full DB compromise.

---

## Attack Scenario 🔍

1. An HTTP endpoint accepts user input (query param, form, JSON).
2. Code builds raw SQL using string concatenation or interpolation and passes it to `cursor.execute`, `Model.objects.raw()` or similar.
3. Attacker injects SQL payload (e.g. `' OR 1=1 --`) to change query logic.
4. DB executes injected SQL and returns or modifies data.

---

## Applicability ✅ / ❌

**Applicable when:**

* Using `django.db.connection.cursor().execute()` with string concatenation.
* Using `Model.objects.raw()` with interpolated strings.
* Building SQL fragments dynamically (filters, ORDER BY) from user input without validation.
* Using third‑party libs that accept raw SQL.

**Not applicable when:**

* Using Django ORM query methods with parameters (e.g., `filter(field=value)`).
* Using cursor parameterization (`cursor.execute(sql, params)`).
* Using query building libraries/framework-provided parameter binding.
* Inputs are strictly validated/whitelisted before inclusion in SQL.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — cursor.execute with string concat</summary>

```
# Vulnerable: direct string interpolation leads to SQLi
from django.db import connection

def get_users_by_name(name):
    with connection.cursor() as c:
        sql = "SELECT id, username FROM auth_user WHERE username = '%s'" % name
        c.execute(sql)  # vulnerable
        return c.fetchall()
```

<summary>Vulnerable Example 2 — Model.objects.raw with interpolation</summary>

```
# Vulnerable: raw SQL with user input inserted directly
def search_users(q):
    query = "SELECT * FROM auth_user WHERE username LIKE '%%%s%%'" % q
    return list(User.objects.raw(query))
```

<summary>Vulnerable Example 3 — building ORDER BY from user input unsafely</summary>

```
# Vulnerable: using user input directly in ORDER BY
def list_users(sort):
    qs = User.objects.all()
    qs = qs.extra(order_by=[sort])  # dangerous if sort = "id; DROP TABLE..."
    return qs
```

**Keywords / patterns to search in codebase:**

* `connection.cursor().execute` or `cursor.execute` with string formatting (`%`, `+`, f-strings)
* `Model.objects.raw()` with interpolated variables
* `.extra()` with dynamic SQL fragments
* Any string concatenation used to build SQL

---

<summary>Safe Example 1 — cursor.execute with parameters</summary>

```
# Safe: use DB parameterization
from django.db import connection

def get_users_by_name_safe(name):
    with connection.cursor() as c:
        sql = "SELECT id, username FROM auth_user WHERE username = %s"
        c.execute(sql, [name])  # parameterized
        return c.fetchall()
```

<summary>Safe Example 2 — use ORM filters (recommended)</summary>

```
# Safe: prefer Django ORM which parameterizes queries
def search_users_safe(q):
    return User.objects.filter(username__icontains=q)
```

<summary>Safe Example 3 — whitelist dynamic ORDER BY</summary>

```
# Safe: whitelist allowed sort columns
ALLOWED_SORT = {'username': 'username', 'date_joined': 'date_joined'}

def list_users_safe(sort_key):
    sort = ALLOWED_SORT.get(sort_key, 'username')
    return User.objects.order_by(sort)
```

---

## Security Recommendations 🔐

* **Prefer Django ORM** (filters, annotations) — it parameterizes queries.
* **If using raw SQL**, always use parameterized `cursor.execute(sql, params)` or `RawSQL` with parameters.
* **Whitelist** any dynamic SQL components (ORDER BY, LIMIT).
* **Avoid `.extra()`** and other deprecated direct-SQL helpers.
* Add **DB user with least privileges** for the web app.
* **SAST rules**: flag `execute` / `raw` usages with string formatting.

---

## Extra Notes 📚

* **CWE:** CWE‑89 — SQL Injection.
* **OWASP:** Injection guidance (OWASP Top 10).
* **Compliance:** SQLi can cause data breaches (GDPR, PCI).

---



