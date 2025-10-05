---
id: spring-boot-path-traversal
title: Path Traversal
sidebar_label: Path Traversal
tags: [path-traversal, file, spring-boot]
---

# 🔐 Vulnerability Triaging Playbook Entry – Path Traversal in Spring Boot

## **Vulnerability Name**

**Path Traversal**

---

## **Description**

Path Traversal (Directory Traversal) occurs when an application constructs file system paths using unsanitized input. Attackers exploit this to escape intended directories and access or modify arbitrary files.

In Spring Boot, this commonly arises in endpoints dealing with **file download/upload, resource rendering, or log access**.

⚠️ **Important Note:** Input cannot be considered safe just because it originates from a “trusted” source such as a database or configuration file. Data may have been inserted by an attacker in an earlier step or through another compromised system. Validation and sanitization must always be enforced at the **point of use**.

---

## **Attack Scenario**

1. A Spring Boot endpoint `/files/download?file=report.pdf` retrieves the `file` parameter.
2. The backend concatenates the value with `/var/app/files/` and serves the file.
3. The attacker manipulates the parameter to `../../../../etc/passwd` and retrieves system files.

📌 **Extended Scenario (Trusted Source Misconception):**

* A developer claims the file path is safe because it is loaded from a database table (`files.filename`).
* However, the attacker previously uploaded a malicious record with value `../../../../etc/shadow`.
* When retrieved from the DB and used without validation, the server still processes the traversal payload, exposing sensitive files.

---

## **Applicability**

* **Applicable when:**

  * File paths are derived from **direct user input** (`@RequestParam`, `@PathVariable`).
  * File paths are derived from **indirect sources** (e.g., database values, config files, message queues) without re-validation.
  * Developers use low-level file APIs (`new File`, `FileInputStream`, `Paths.get`) with unchecked strings.
  * Upload/download features concatenate unvalidated filenames.

* **Not applicable when:**

  * Paths are validated and canonicalized (`getCanonicalPath()`) before usage.
  * Applications enforce allowlists of valid filenames or IDs.
  * The application maps file identifiers from the DB to a controlled filesystem path.
  * Path handling utilities (`StringUtils.cleanPath`) are used consistently.

---

## **Detection Clues**

* **Code indicators:**

  * Direct concatenation: `new File(baseDir + userInput)`.
  * Path resolution: `Paths.get(baseDir, userInput)`.
  * DB fetch used as file path: `String path = fileRepository.findById(id).getFilename(); new File(path)`.
  * Annotations exposing file input: `@RequestParam String file`, `@PathVariable String filename`.

<summary>🚨 Vulnerable Code Example (User Input)</summary>


```java
@GetMapping("/download")
public ResponseEntity<Resource> downloadFile(@RequestParam String file) throws IOException {
    // ❌ Vulnerable: direct concatenation
    File target = new File("/var/app/files/" + file);
    InputStreamResource resource = new InputStreamResource(new FileInputStream(target));
    return ResponseEntity.ok().body(resource);
}
 ```

<summary>🚨 Vulnerable Code Example (From Database – “Trusted” Source)</summary>

```java
@GetMapping("/download/{id}")
public ResponseEntity<Resource> downloadFile(@PathVariable Long id) throws IOException {
    // ❌ Vulnerable: assumes DB values are safe
    String filename = fileRepository.findById(id).get().getFilename();
    File target = new File("/var/app/files/" + filename);
    InputStreamResource resource = new InputStreamResource(new FileInputStream(target));
    return ResponseEntity.ok().body(resource);
}
```


---

## **Security Recommendations**

* **Never trust input based on source** – always validate at the point of use, whether input comes from a request, database, or another service.
* **Path normalization:** Use `getCanonicalPath()` and verify the resolved path remains within a known base directory.
* **Sanitization:** Apply `StringUtils.cleanPath()` to remove `../` and other malicious sequences.
* **Allowlists:** Restrict file access to a predefined set of safe filenames or enforce ID-to-file mappings.
* **Separation of storage and logic:** Store only **IDs/metadata** in the DB, not full user-controlled paths. Map IDs to validated file paths on the server.
* **Authorization checks:** Ensure the requesting user owns or has permission for the file.

---

### ✅ Secure Implementation Examples

<summary>✔️ Safe Canonical Path Validation</summary>

```java
@GetMapping("/download")
public ResponseEntity<Resource> downloadFile(@RequestParam String file) throws IOException {
    String cleanedFile = StringUtils.cleanPath(file);

    File target = new File("/var/app/files/", cleanedFile);
    String canonicalBase = new File("/var/app/files/").getCanonicalPath();
    String canonicalTarget = target.getCanonicalPath();

    if (!canonicalTarget.startsWith(canonicalBase)) {
        throw new SecurityException("Invalid file path");
    }

    InputStreamResource resource = new InputStreamResource(new FileInputStream(target));
    return ResponseEntity.ok().body(resource);
}

```



<summary>✔️ Secure DB-Backed Mapping (No Direct Paths)</summary>

```java
@GetMapping("/download/{id}")
public ResponseEntity<Resource> downloadFile(@PathVariable Long id) throws IOException {
    FileEntity fileEntity = fileRepository.findById(id)
        .orElseThrow(() -> new FileNotFoundException("File not found"));

    // ✅ Only store safe filenames in DB, not full paths
    String safeFileName = StringUtils.cleanPath(fileEntity.getStoredName());
    File target = new File("/var/app/files/", safeFileName);

    // ✅ Canonical check
    String canonicalBase = new File("/var/app/files/").getCanonicalPath();
    String canonicalTarget = target.getCanonicalPath();
    if (!canonicalTarget.startsWith(canonicalBase)) {
        throw new SecurityException("Invalid file path");
    }

    InputStreamResource resource = new InputStreamResource(new FileInputStream(target));
    return ResponseEntity.ok().body(resource);
}
```



---

## **Extra Notes**

* **CWE Reference:** CWE-22 (*Improper Limitation of a Pathname to a Restricted Directory – Path Traversal*).
* **OWASP Reference:** [OWASP Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal).
* **Compliance mappings:**

  * **PCI DSS 6.5.8** – Protect against insecure file access.
  * **OWASP ASVS V5.1.1** – Validate and sanitize all path inputs.
* Related issues: **Unrestricted File Upload, LFI, Insecure File Permissions**.

---

✅ **Key Takeaway:**

* **All inputs must be treated as untrusted** – even if they come from “trusted” sources like a DB, config, or internal system.
* Path Traversal prevention = **normalize → validate → restrict → authorize**.

---
