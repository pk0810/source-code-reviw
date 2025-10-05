---
id: spring-boot-hardcoded-credentails
title: Hardcoded Credentials
sidebar_label: Hardcoded Credentials
tags: [spring-boot, credentials, security, secrets]
---
# 🔐 Vulnerability Triaging Playbook Entry – Use of Hardcoded Credentials in Spring Boot
---
## **Vulnerability Name**
**Use of Hardcoded Credentials**

---

## **Description**

Hardcoded credentials occur when authentication information (such as usernames, passwords, API keys, tokens, or encryption keys) is embedded directly in the application code or configuration in a way that cannot be easily updated without modifying the source.

Unlike generic *hardcoded secrets*, credentials are specifically **authentication data** used to gain access to services, APIs, or systems. This is a serious risk because:

* It exposes **live authentication data** to attackers who obtain the code.
* Makes **credential rotation difficult or impossible** without redeploying the application.
* Often bypasses secure access controls.
* Leads to long-term exposure if the credentials remain unchanged.

---

## **Attack Scenario**

1. A developer hardcodes an admin username and password in a Spring Boot service class or configuration file.
2. The application is built and deployed to production without a secure configuration.
3. Source code or artifacts leak (via repo, build pipeline, logs, or binaries).
4. Attacker extracts credentials and uses them to access restricted APIs, databases, or admin endpoints.
5. Attacker escalates privileges or exfiltrates sensitive data.

📌 **Developer Misconception:**
A common but dangerous assumption is: *"The credentials are stored in the database so they are trusted"* — however, if an attacker compromises the database or code, those credentials can be extracted and reused. **No credential source should be assumed safe without proper authentication and access control.**

---

## **Applicability**

* **Applicable when:**

  * Authentication credentials are hardcoded in source code (`@Value`, constants, properties).
  * Default credentials are deployed without modification.
  * Credentials are stored in publicly accessible repositories.
  * Spring Boot applications using direct JDBC connections or external API calls without dynamic configuration.

* **Not applicable when:**

  * Credentials are stored and retrieved securely (environment variables, secret stores, configuration servers).
  * Application uses OAuth, OpenID Connect, or API Gateway token-based authentication with dynamic secrets.
  * Credentials are ephemeral and rotated automatically.

---

## **Detection Clues**

* **Code patterns to flag:**

  * `private static final String USERNAME = "..."`
  * `spring.datasource.username=` / `spring.datasource.password=` in config with literal values
  * `@Value("hardcoded")` annotations
  * Default credential strings: `"admin"`, `"password"`, `"12345"`, `"changeme"`

---

<summary>🚨 Vulnerable Code Example (application.properties)</summary>

```properties
# ❌ Hardcoded credentials
spring.datasource.username=admin
spring.datasource.password=Admin123
```



<summary>🚨 Vulnerable Code Example (Java)</summary>

```java
@RestController
public class AdminController {

    private static final String ADMIN_USER = "admin";
    private static final String ADMIN_PASS = "Admin123";

    @GetMapping("/admin")
    public String adminAccess(@RequestParam String user, @RequestParam String pass) {
        if (ADMIN_USER.equals(user) && ADMIN_PASS.equals(pass)) {
            return "Access granted";
        }
        return "Access denied";
    }
}
```



---

## **Security Recommendations**

* **Do not hardcode credentials** in source code or configs.
* Use **Spring Boot externalized configuration** to inject credentials dynamically via:

  * Environment variables
  * Configuration servers
  * Secret managers (Vault, AWS Secrets Manager, etc.)
* Implement **role-based authentication** using Spring Security rather than static credentials.
* **Enforce credential rotation** policies.
* Automate credential scanning in CI/CD with tools like **GitSecrets**, **TruffleHog**, or **Gitleaks**.

---

### ✅ Secure Implementation Patterns

<summary>✔️ Environment Variables for Credentials</summary>

```properties
spring.datasource.url=jdbc:mysql://localhost:3306/app
spring.datasource.username=${DB_USERNAME}
spring.datasource.password=${DB_PASSWORD}
```

```bash
export DB_USERNAME=appuser
export DB_PASSWORD=StrongP@ssword!
```



<summary>✔️ Spring Security with Externalized Credentials</summary>

```yaml
spring:
  security:
    user:
      name: ${ADMIN_USER}
      password: ${ADMIN_PASS}
```

```bash
export ADMIN_USER=admin
export ADMIN_PASS=StrongAdminPass!
```



---

## **Extra Notes**

* **CWE Reference:** [CWE-259: Use of Hard-coded Password](https://cwe.mitre.org/data/definitions/259.html)
* **OWASP Reference:** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
* **Compliance Requirements:**

  * PCI DSS – Protect authentication credentials
  * NIST 800-53 IA-5 – Authenticator management
  * ISO 27001 A.9.2.4 – Authentication information protection

---

**Key Difference from Hardcoded Secrets:**

* *Hardcoded Secrets* is a general term for sensitive embedded information (keys, tokens, credentials).
* *Use of Hardcoded Credentials* focuses **specifically** on authentication-related hardcoded values that provide access to systems and services.

---

