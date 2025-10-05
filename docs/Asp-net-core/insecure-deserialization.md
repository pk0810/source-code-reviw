---
id: insecure-deserialization-aspnetcore
title: Insecure Deserialization in ASP.NET Core
description: Vulnerability triage playbook entry for Insecure Deserialization in ASP.NET Core — attack scenarios, detection clues, and mitigation strategies.
tags: [security, vulnerability, insecure-deserialization, aspnetcore]

---

# Insecure Deserialization ⚠️📦

## Description

**Insecure Deserialization** occurs when untrusted data is deserialized into objects without sufficient validation or type restrictions. In .NET, insecure use of `BinaryFormatter`, `NetDataContractSerializer`, or enabling type name handling in JSON serializers (e.g., `TypeNameHandling.Auto` in Newtonsoft.Json) can allow attackers to instantiate unexpected types, leading to remote code execution, data tampering, or privilege escalation.

---

## Attack Scenario 🔍

1. An endpoint accepts serialized data (binary blob, base64 payload, JSON with `$type`, or XML) from an untrusted source.
2. Server code deserializes it using insecure APIs that allow arbitrary types or object graph construction.
3. Attacker crafts payload that leverages gadget chains in the application or loaded libraries to execute code during deserialization, escalate privileges, or run arbitrary commands.
4. Results can include RCE, denial-of-service, or unauthorized access.

---

## Applicability ✅ / ❌

**Applicable when:**

* Code uses `BinaryFormatter.Deserialize`, `NetDataContractSerializer`, `LosFormatter`, or other serializers that deserialize types by name.
* `Newtonsoft.Json` is used with `TypeNameHandling.All` or `Auto` and user input controls `$type`.
* `DataContractSerializer`/`XmlSerializer` used insecurely with untrusted input and type resolution.
* Applications accept serialized objects over APIs, message queues, cookies, or file uploads.

**Not applicable when:**

* Only safe serializers are used with explicit types (e.g., `System.Text.Json` `Deserialize<T>` with known `T`).
* The data comes from a trusted, authenticated source and is integrity-protected (signed) and versioned.
* Input is validated, and a type binder/allowed list is used to restrict deserialized types.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — BinaryFormatter.Deserialize</summary>

```csharp
// Vulnerable: BinaryFormatter deserializing untrusted input
[HttpPost("upload-binary")]
public IActionResult Upload([FromBody] byte[] blob)
{
    var bf = new BinaryFormatter();
    using var ms = new MemoryStream(blob);
    var obj = bf.Deserialize(ms); // dangerous on untrusted data
    return Ok();
}
```

<summary>Vulnerable Example 2 — Newtonsoft JsonConvert with TypeNameHandling</summary>

```csharp
// Vulnerable: allowing $type to control deserialized type
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
var obj = JsonConvert.DeserializeObject(userInputJson, settings); // dangerous
```

<summary>Vulnerable Example 3 — Deserializing cookies or viewstate-like blobs</summary>

```csharp
// Vulnerable: deserializing cookie content or request body without validation
var payload = Request.Cookies["payload"];
var obj = SomeSerializer.Deserialize(payload); // risky if serializer is unsafe
```

**Common detection keywords / APIs:**

* `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`
* `JsonConvert.DeserializeObject` with `TypeNameHandling` enabled
* `XmlSerializer`/`DataContractSerializer` without explicit type restrictions
* Code that deserializes user-supplied blobs (cookies, files, queue messages)

---

<summary>Safe Example 1 — Avoid BinaryFormatter; use explicit typed deserialization</summary>

```csharp
// Safe: use System.Text.Json with explicit type
public MyModel DeserializeSafe(string json)
{
    return System.Text.Json.JsonSerializer.Deserialize<MyModel>(json);
}
```

<summary>Safe Example 2 — Newtonsoft with restricted TypeNameHandling (or custom binder)</summary>

```csharp
// Safer: avoid TypeNameHandling.All; if required, use a SerializationBinder/ISerializationBinder to whitelist types
var settings = new JsonSerializerSettings
{
    TypeNameHandling = TypeNameHandling.None // safest default
};

// If you must support polymorphism, implement a strict binder that only allows specific types
```

<summary>Safe Example 3 — Integrity + authenticity (signed payloads)</summary>

```text
# Architectural mitigation
- Sign serialized payloads (HMAC) and verify signature before deserialization.
- Only accept deserialization from known, authenticated sources.
```

---

## Security Recommendations 🔐

* **Do not use `BinaryFormatter`, `NetDataContractSerializer`, `ObjectStateFormatter`, or `LosFormatter`** with untrusted input — they are insecure for untrusted data.
* **Prefer `System.Text.Json` or `JsonSerializer` with explicit target types** (`Deserialize<T>`) and avoid polymorphic type resolution from user data.
* **Disable type name handling** in Newtonsoft (`TypeNameHandling = None`) unless absolutely necessary; if required, use a strict `SerializationBinder` whitelist.
* **Validate and authenticate** serialized payloads (use HMAC signatures, JWT, or other integrity mechanisms) before deserialization.
* **Limit deserialization surface**: accept only well-known DTO types; avoid deserializing raw object graphs from clients.
* **Patch and inventory**: keep libraries updated; know which gadget chains are present in your dependency tree.
* **Apply least privilege**: run processes with minimal rights so any exploitation is limited.

---

## Extra Notes 📚

* **CWE Reference:** CWE‑502 — Deserialization of Untrusted Data.
* **OWASP:** Insecure Deserialization is included in OWASP Top 10 guidance; detailed guidance on secure deserialization exists.
* **Compliance:** Deserialization leading to RCE or data compromise can cause major regulatory breaches (GDPR, PCI).

---


