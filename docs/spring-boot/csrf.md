---
id: spring-boot-csrf
title: Cross-Site Request Forgery (CSRF)
sidebar_label: CSRF
tags: [spring-boot, web, security, csrf]
---

# 🔐 Vulnerability Triaging Playbook Entry – CSRF in Spring Boot
---

## **Vulnerability Name**

**Cross-Site Request Forgery (CSRF)**

---

## **Description**

Cross-Site Request Forgery (CSRF) is a web security vulnerability where an attacker tricks an authenticated user’s browser into making unintended requests to a Spring Boot backend. Since Spring Boot applications often rely on cookies (e.g., `JSESSIONID`) that are automatically sent with requests, state-changing operations (like password resets or fund transfers) can be exploited if CSRF protection is missing or disabled.

In JWT-based stateless APIs, CSRF is generally **not applicable** since the client must explicitly include tokens in the `Authorization` header, preventing automatic request forgery.

---

## **Attack Scenario**

1. A Spring Boot endpoint `/user/updatePassword` accepts POST requests and has CSRF protection disabled.
2. The victim logs in, and a session cookie is stored in their browser.
3. The attacker creates a malicious page containing a hidden form that auto-submits a password change request.
4. When the victim visits this page, their browser sends the session cookie automatically, updating the password without their consent.
5. The attacker now controls the victim’s account with the new password.

---

## **Applicability**

* **Applicable when:**

  * `.csrf().disable()` is used in Spring Security configuration.
  * Session-based authentication with cookies is used.
  * Sensitive endpoints (`POST`, `PUT`, `DELETE`) perform state-changing operations without CSRF validation.
  * Forms in JSP/Thymeleaf pages don’t embed CSRF tokens.
  * AJAX calls fail to include CSRF tokens in request headers.

* **Not applicable when:**

  * Stateless REST APIs rely on `Authorization: Bearer <JWT>` headers instead of cookies.
  * CSRF protection is enabled (default in Spring Security for session-based apps).
  * Endpoints are strictly read-only (e.g., GET-only APIs with no side effects).
  * Cookies are configured with `SameSite=Strict` and CSRF tokens are properly enforced.

---

## **Detection Clues**

* **Vulnerable patterns:**

  * Use of `.csrf().disable()` in `WebSecurityConfigurerAdapter`.
  * Forms without CSRF tokens in Thymeleaf templates.
  * Sensitive controllers with `@PostMapping` / `@PutMapping` but no CSRF protection.

* **Indicators in Spring Boot code:**

  * `http.csrf().disable()`
  * Missing CSRF token in `<form>` (`${_csrf.token}`).
  * Absent CSRF header (`X-CSRF-TOKEN`) in AJAX requests.

<summary>🚨 Vulnerable Spring Boot Code Example</summary>

```java
@RestController
@RequestMapping("/user")
public class UserController {

    @PostMapping("/updatePassword")
    public String updatePassword(@RequestParam String newPassword) {
        // ❌ Vulnerable: No CSRF validation
        userService.updatePassword(newPassword);
        return "Password updated";
    }
}

@Configuration
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        // ❌ CSRF disabled (bad practice for session-based apps)
        http.csrf().disable();
    }
}
```



---

## **Security Recommendations**

### ✅ 1. Session-Based Spring Boot Apps (Thymeleaf/JSP)

* **Do not disable CSRF** (default is enabled).
* Always include CSRF tokens in HTML forms and AJAX requests.
* Configure cookies as `HttpOnly`, `Secure`, and `SameSite=Lax` or `Strict`.

<summary>✔️ Secure SecurityConfig (CSRF Enabled)</summary>

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .csrf().and() // ✅ CSRF enabled
            .authorizeRequests()
            .anyRequest().authenticated();
    }
}

```



<summary>✔️ Secure Thymeleaf Form with CSRF Token</summary>

```html
<form th:action="@{/user/updateEmail}" method="post">
    <input type="email" name="email" placeholder="Enter new email" required />
    
    <!-- ✅ Hidden CSRF token -->
    <input type="hidden" th:name="${_csrf.parameterName}" th:value="${_csrf.token}" />
    
    <button type="submit">Update Email</button>
</form>
```



<summary>✔️ AJAX Request with CSRF Token</summary>

```html
<script th:inline="javascript">
    const token = /*[[${_csrf.token}]]*/ '';
    const header = /*[[${_csrf.headerName}]]*/ '';

    fetch('/user/updateEmail', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            [header]: token // ✅ Include CSRF token
        },
        body: new URLSearchParams({ email: "secure@example.com" })
    });
</script>
```


---

### ✅ 2. JWT-Based Stateless REST APIs

* **CSRF protection not required** since tokens are explicitly sent by clients.
* Use `Authorization: Bearer <token>` headers instead of cookies.
* Mark cookies (if used for refresh tokens) as `HttpOnly`, `Secure`, `SameSite=Strict`.
* Disable sessions with `SessionCreationPolicy.STATELESS`.

<summary>✔️ Secure SecurityConfig for JWT</summary>

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .csrf().disable() // ✅ Safe here (stateless JWT)
            .sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS)
            .and()
            .authorizeRequests()
            .antMatchers("/auth/login").permitAll()
            .anyRequest().authenticated()
            .and()
            .addFilterBefore(new JwtAuthenticationFilter(), UsernamePasswordAuthenticationFilter.class);
    }
}
```



<summary>✔️ Client Request with JWT</summary>

```http
POST /user/updateEmail HTTP/1.1
Host: api.example.com
Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
Content-Type: application/json

{
  "email": "secure@example.com"
}
```

---

## **Extra Notes**

* **CWE Reference:** CWE-352 (Cross-Site Request Forgery).
* **OWASP Reference:** [OWASP Top 10 – A05:2021 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/).
* **Compliance mappings:**

  * **PCI DSS 6.5.9** – Prevent CSRF.
  * **OWASP ASVS V4.2.2** – CSRF protection required for session-based apps.
* Related issues: **Session Fixation, Broken Access Control, IDOR**.

---

✅ **Summary:**

* For **session-based apps**, always enforce CSRF tokens in forms and AJAX.
* For **JWT-based stateless APIs**, CSRF is not required; rely on `Authorization` headers.

---
