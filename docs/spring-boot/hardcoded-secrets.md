---
id: spring-boot-hardcoded-secrets
title: Hardcoded Secrets
sidebar_label: Hardcoded Secrets
tags: [spring-boot, secrets, security, sensitive-data]
---
# 🔐 Vulnerability Triaging Playbook Entry – Hardcoded Secret in Spring Boot
---

## **Vulnerability Name**

**Hardcoded Secret**

---

## **Description**

Hardcoding secrets (e.g., passwords, API keys, database credentials, encryption keys, tokens) directly in Spring Boot source code, configuration files, or version control exposes sensitive data.

If attackers gain access to the source code, artifact (JAR/WAR), or repo history, they can extract these secrets and use them to compromise databases, cloud services, or APIs.

This risk is **critical** because:

* Secrets are often reused across environments.
* Compromised credentials can bypass authentication and authorization layers.
* Secrets can remain exposed indefinitely due to code commits persisting in version control history.

---

## **Attack Scenario**

1. Developer hardcodes AWS credentials in `application.properties` or directly in a service class.
2. The code is pushed to GitHub (even private repos may leak in breaches or via insider threats).
3. An attacker scans public repos or stolen JAR files, extracts the credentials, and gains access to the AWS account.
4. The attacker can escalate to full system compromise by reading/writing sensitive data, spinning malicious resources, or shutting down services.

📌 **Extended Variant:**

* Even if the application fetches secrets from a database marked as “trusted,” storing them without proper encryption or rotation means an attacker with DB access can laterally move into external systems.

---

## **Applicability**

* **Applicable when:**

  * Secrets are stored in source code (`.java` classes, `application.properties`, `.yml`).
  * Secrets are in version control (`.git`, `.svn`).
  * Constants or environment-specific configs are committed with sensitive values.
  * Third-party service tokens (e.g., Stripe, Twilio, AWS, GCP, DB) are in code.
  * Test cases or logs contain secrets.

* **Not applicable when:**

  * Application loads secrets from environment variables or secure secret managers (Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault).
  * Secrets are injected via Kubernetes ConfigMaps/Secrets or CI/CD pipelines.
  * Placeholder values are used in committed code (e.g., `API_KEY=changeme`).
  * Strong secret rotation and encryption practices are enforced.

---

## **Detection Clues**

* **Code patterns / Keywords:**

  * `String password = "..."`
  * `private static final String API_KEY =`
  * `spring.datasource.password=` in `application.properties`
  * `spring.mail.password=` in `.yml`
  * **Annotations**: `@Value("${hardcoded-secret}")` with literal defaults.

---

<summary>🚨 Vulnerable Code Example (Java class)</summary>

```java
@Service
public class PaymentService {
    // ❌ Hardcoded secret
    private static final String STRIPE_SECRET_KEY = "sk_test_51abcdXYZ123...";

    public void processPayment() {
        Stripe.apiKey = STRIPE_SECRET_KEY;
        // process transaction
    }
}
```



<summary>🚨 Vulnerable Code Example (application.properties)</summary>

```properties
# ❌ Hardcoded DB credentials
spring.datasource.url=jdbc:mysql://localhost:3306/app
spring.datasource.username=appuser
spring.datasource.password=SuperSecret123
```



---

## **Security Recommendations**

* **Never hardcode secrets** in code, configs, or version control.
* Use **environment variables** or **secret managers** (Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager).
* Configure Spring Boot to externalize secrets:

  * `@Value("${DB_PASSWORD}")` injected from env var.
  * `application.properties` should only reference placeholders, not real values.
* **Encrypt at rest** (use JCE, Vault transit encryption, or KMS).
* **Secret rotation policies:** regularly rotate API keys, DB passwords, and tokens.
* **Automated secret scanning:** integrate tools like GitLeaks, TruffleHog, or GitHub Secret Scanning.
* Use **Spring Cloud Config + Vault integration** for centralized secret management.

---

### ✅ Secure Implementation Patterns

<summary>✔️ Using Environment Variables (application.properties)</summary>

```properties
spring.datasource.url=jdbc:mysql://localhost:3306/app
spring.datasource.username=${DB_USER}
spring.datasource.password=${DB_PASSWORD}
```



<summary>✔️ Secure Secret Injection via Vault (Spring Cloud)</summary>

```yaml
spring:
  cloud:
    vault:
      uri: http://127.0.0.1:8200
      authentication: token
      token: ${VAULT_TOKEN}
      kv:
        enabled: true
```

```java
@Service
public class PaymentService {
    @Value("${stripe.api.secret}")
    private String stripeSecret;

    public void processPayment() {
        Stripe.apiKey = stripeSecret;
    }
}
```



---

## **Extra Notes**

* **CWE Reference:** [CWE-798: Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)
* **OWASP Reference:** [OWASP Secrets Management](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
* **Compliance:**

  * **PCI DSS 3.5 & 3.6** – Protect stored cardholder data and keys.
  * **ISO 27001 A.9.2.4** – Secure authentication info.
  * **NIST 800-53 IA-5** – Authenticator management.

---

✅ **Key Takeaway:**

* **Secrets are never trusted just because they are “internal.”**
* Always externalize, encrypt, and rotate secrets.
* Treat secrets as sensitive runtime configuration, **not code artifacts**.

---
