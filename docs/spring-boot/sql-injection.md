---
id: spring-boot-sql-injection
title: SQL Injection
sidebar_label: SQL Injection
tags: [sql-injection, database, spring-boot]
---

## 🛡 SQL Injection — Spring Boot Vulnerability Triaging Playbook Entry

### Vulnerability Name

**SQL Injection**

---

### Description

SQL Injection is a code injection vulnerability that allows an attacker to interfere with the queries that an application makes to its database. In Spring Boot applications, it can lead to unauthorized data access, modification, or even destruction. Attackers can manipulate user input to execute malicious SQL statements.

---

### Attack Scenario

1. An attacker sends crafted input to an HTTP endpoint that accepts parameters.
2. The application uses these parameters to build SQL queries **without proper parameter binding or sanitization**.
3. The malicious input modifies the query’s logic, potentially exposing or manipulating sensitive data.
4. The attacker gains unauthorized access to data, executes administrative actions, or compromises the database.

Example:
A vulnerable endpoint might execute:

```sql
SELECT * FROM users WHERE username = 'input_value';
```

If `input_value` is `"admin' OR '1'='1"`, the attacker could bypass authentication checks.

---

### Applicability

**Applicable when:**

* Direct string concatenation is used for SQL query creation (`JdbcTemplate`, `Statement`, `EntityManager.createQuery` without parameters).
* Unvalidated parameters are accepted via `@RequestParam`, `@PathVariable`, or request bodies.
* Dynamic query generation occurs without safe frameworks.
* Multiple data access layers (DAO, service, repository) are involved without proper parameterization.

**Not applicable when:**

* Using ORM with safe parameter binding (e.g., Spring Data JPA, Hibernate named queries, EntityManager parameters).
* Using prepared statements (`JdbcTemplate.query`, `PreparedStatement`).
* Queries generated entirely by framework methods without raw SQL injection points.

⚠ **Note:** Never assume data is safe even if it comes from "trusted sources" such as a database. Attackers can exploit database entry points (e.g., via other services or imported data). Always validate and parameterize inputs.

---

### Detection Clues

**Vulnerable pattern example:**

<summary>Vulnerable JDBC code example</summary>

```java
@RestController
public class UserController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/user")
    public String getUser(@RequestParam String username) {
        String sql = "SELECT * FROM users WHERE username = '" + username + "'";
        return jdbcTemplate.queryForObject(sql, String.class);
    }
}
```



**Keywords / patterns to flag:**

* String concatenation for query construction.
* Usage of `Statement` or `JdbcTemplate` with raw strings.
* `.createQuery()` without parameter binding.
* Absence of `@Param` binding in JPA queries.

---

### Security Recommendations

**General Best Practices:**

* Use **parameterized queries** or prepared statements.
* Use **Spring Data JPA repository methods** with safe query generation.
* Validate and sanitize all input.
* Use ORM frameworks with proper parameter binding.

**Framework-specific guidance:**

* For JDBC: use `JdbcTemplate.query(...)` with parameters.
* For Spring Data JPA: use method naming conventions or `@Query` with `@Param`.
* For EntityManager: use named parameters and `setParameter()`.

---

### Secure Implementation Patterns

<summary>✔️ Safe JDBC Example</summary>

```java
@RestController
public class UserController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/user")
    public String getUser(@RequestParam String username) {
        String sql = "SELECT * FROM users WHERE username = ?";
        return jdbcTemplate.queryForObject(sql, new Object[]{username}, String.class);
    }
}

```



<summary>✔️ Safe Spring Data JPA Example (Derived Query)</summary>

```java
@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    User findByUsername(String username); // Safe parameter binding
}
```



<summary>✔️ Safe Spring Data JPA Example (Named Query)</summary>

```java
@Entity
@NamedQuery(
    name = "User.findByUsername",
    query = "SELECT u FROM User u WHERE u.username = :username"
)
public class User {
    @Id
    private Long id;
    private String username;
    private String email;
}

@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    @Query(name = "User.findByUsername")
    User findByUsername(@Param("username") String username);
}
```



<summary>✔️ Safe EntityManager Example</summary>

```java
@Service
public class UserService {

    @PersistenceContext
    private EntityManager entityManager;

    public User getUserByUsername(String username) {
        String jpql = "SELECT u FROM User u WHERE u.username = :username";
        return entityManager.createQuery(jpql, User.class)
                            .setParameter("username", username)
                            .getSingleResult();
    }
}
```



---

### Extra Notes

* **CWE:** [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
* **OWASP:** [SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
* **Compliance:** PCI-DSS, HIPAA require secure query practices for handling sensitive data.

---

