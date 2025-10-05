---
id: sql-injection-aspnetcore
title: SQL Injection in ASP.NET Core
description: Vulnerability triage playbook entry for SQL Injection in ASP.NET Core applications, including attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability,sql-injection,aspnetcore]
---
# SQL Injection 🛡️

## Description
SQL Injection occurs when untrusted user input is improperly included in SQL queries, allowing attackers to execute arbitrary SQL commands against the database. In ASP.NET Core applications, this can lead to:

- Unauthorized data access or modification 🔓
- Data exfiltration 📂
- Compromised system integrity ⚠️

---

## Attack Scenario 🔍
1. An attacker identifies an HTTP endpoint accepting user input (query strings, form fields, JSON payloads, headers, etc.).
2. The backend constructs SQL queries using **string concatenation** or **interpolation** without parameterization.
3. The attacker injects malicious SQL, such as `' OR 1=1 --`, bypassing authentication or retrieving sensitive data.
4. The database executes the injected query.
5. Exploitable layers in ASP.NET Core include:
   - Controllers sending raw SQL
   - Services or Repository/DAO using `DbContext.Database.ExecuteSqlRaw` or Dapper `Query`/`Execute`
   - Stored procedures with concatenated parameters

---

## Applicability ✅ / ❌

**Applicable when:**
- Raw SQL queries built with string concatenation or `$"{userInput}"`.
- Entity Framework methods: `DbContext.Database.ExecuteSqlRaw`, `FromSqlRaw`.
- Dapper: `Query` or `Execute` with dynamic SQL.
- Input is unvalidated and directly reaches the database layer.
- Multi-tenant or dynamic filtering scenarios where user input influences SQL.

**Not applicable when:**
- Parameterized queries (`FromSqlInterpolated`, `ExecuteSqlInterpolated`) or LINQ queries are used.
- Input is strictly validated and sanitized.
- Stored procedures use parameters correctly.
- No external input reaches SQL execution.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 – EF Core FromSqlRaw</summary>

```csharp
// Vulnerable: direct string interpolation
public IActionResult GetUser(string username)
{
    var sql = $"SELECT * FROM Users WHERE Username = '{username}'";
    var users = _dbContext.Users.FromSqlRaw(sql).ToList();
    return Ok(users);
}
````

<summary>Vulnerable Example 2 – Dapper Query</summary>

```csharp
// Vulnerable: Dapper with interpolated input
public IEnumerable<User> GetUserDapper(string username)
{
    using var conn = new SqlConnection(_connectionString);
    var sql = $"SELECT * FROM Users WHERE Username = '{username}'";
    return conn.Query<User>(sql);
}
```

**Common detection keywords in ASP.NET Core:**

* `DbContext.Database.ExecuteSqlRaw`
* `DbContext.Users.FromSqlRaw`
* `Dapper.Query` / `Dapper.Execute`
* String concatenation `$"{input}"` or `+` in SQL statements

---

<summary>Safe Example 1 – EF Core FromSqlInterpolated</summary>

```csharp
// Safe: parameterized query using FromSqlInterpolated
public IActionResult GetUserSafe(string username)
{
    var users = _dbContext.Users
        .FromSqlInterpolated($"SELECT * FROM Users WHERE Username = {username}")
        .ToList();
    return Ok(users);
}
```

<summary>Safe Example 2 – EF Core LINQ (Recommended)</summary>

```csharp
// Safe: LINQ query automatically parameterized
public IActionResult GetUserLinq(string username)
{
    var users = _dbContext.Users
        .Where(u => u.Username == username)
        .ToList();
    return Ok(users);
}
```

<summary>Safe Example 3 – Dapper with Parameters</summary>

```csharp
// Safe: Dapper parameterized query
public IEnumerable<User> GetUserDapperSafe(string username)
{
    using var conn = new SqlConnection(_connectionString);
    var sql = "SELECT * FROM Users WHERE Username = @username";
    return conn.Query<User>(sql, new { username });
}
```

---

## Security Recommendations 🔐

* **Always use parameterized queries:**

  * EF Core: `FromSqlInterpolated`, `ExecuteSqlInterpolated`
  * Dapper: `@parameter` syntax with anonymous objects
* **Prefer LINQ queries** over raw SQL.
* **Validate and sanitize input:** restrict lengths, patterns, and allowed characters.
* **Implement least-privilege database access.**
* **ASP.NET Core middleware:**

  * Global exception handling to avoid SQL error leakage
  * Logging suspicious SQL patterns for monitoring
* **Stored procedures** must be parameterized; avoid dynamic SQL.

---

## Extra Notes 📚

* **CWE Reference:** [CWE-89 – SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
* **OWASP Reference:** [OWASP Top 10 – A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)
* **Compliance:** PCI-DSS, GDPR require SQL Injection mitigation to protect sensitive data.

```