---
id: express-sql-injection
title: SQL Injection in Express.js
description: when untrusted input is used to build SQL queries in Node/Express apps.
tags: [security, vulnerability, express]
---

# SQL Injection in Express.js ⚠️

## Description
SQL Injection: when untrusted input is used to build SQL queries in Node/Express apps.

---

## Attack Scenario 🔍
1. Attacker finds an HTTP endpoint that accepts user-controlled input.
2. Server-side code incorporates that input into backend logic (DB, filesystem, XML parser, HTTP client, template).
3. Crafted input triggers the vulnerability (injection, deserialization, traversal, request forging, script execution, etc.).
4. Attacker achieves data theft, unauthorized action, RCE or other impact depending on the issue.

---

## Applicability ✅ / ❌

**Applicable when:**
- Using raw SQL with string concatenation (e.g., `db.query` / `mysql` / `pg` / `sequelize.query` with interpolated user input), building dynamic WHERE/ORDER clauses from user data.

**Not applicable when:**
- Using ORM parameterized queries, query builders with bound parameters, or prepared statements; using `knex` / `sequelize` parameter binding or pg parameterized queries correctly.

---

## Detection Clues 🔎

<summary>Vulnerable examples</summary>

```js
// Vulnerable: string interpolation into raw SQL (mysql, pg, etc.)
app.get('/users', (req, res) => {
  const q = req.query.name;
  const sql = `SELECT * FROM users WHERE name = '${q}'`;
  db.query(sql, (err, rows) => res.json(rows));
});
```

```js
// Vulnerable: Sequelize raw query with interpolation
const q = req.query.q;
sequelize.query(`SELECT * FROM products WHERE title LIKE '%${q}%'`)
  .then(results => res.json(results));
```


<summary>Safe examples</summary>

```js
// Safe: parameterized query with pg
app.get('/users', async (req, res) => {
  const q = req.query.name;
  const { rows } = await pool.query('SELECT * FROM users WHERE name = $1', [q]);
  res.json(rows);
});
```

```js
// Safe: Sequelize replacements or bind parameters
const q = req.query.q;
sequelize.query('SELECT * FROM products WHERE title LIKE :p', {
  replacements: { p: `%${q}%` }, type: sequelize.QueryTypes.SELECT
}).then(results => res.json(results));
```


---

## Security Recommendations 🔐
- Prefer parameterized queries/prepared statements; use ORM query builders (Sequelize, TypeORM) with bound parameters; whitelist dynamic fragments; run DB user with least privilege; add input validation and SAST rules.

---

## Extra Notes 📚
- **CWE:** CWE-89
- **OWASP:** Refer to OWASP guidance for this category.
- **Compliance:** Evaluate impact against GDPR/PCI/etc. where applicable.
