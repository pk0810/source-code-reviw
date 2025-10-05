---
id: xxe-aspnetcore
title: XML External Entity (XXE) in ASP.NET Core
description: Vulnerability triage playbook entry for XML External Entity (XXE) in ASP.NET Core applications — attack scenarios, detection clues, and remediation guidance.
tags: [security, vulnerability, xxe, aspnetcore]
---

# XML External Entity (XXE) 🕵️‍♂️📄

## Description

**XXE** occurs when an XML parser processes external entities or DTDs supplied by untrusted input. In ASP.NET Core apps, this can allow attackers to read local files, perform SSRF (server-side request forgery), or cause DoS by expanding entities. Risk includes sensitive local file exfiltration, internal network access, and application instability.

---

## Attack Scenario 🔍

1. An HTTP endpoint accepts XML (request body, file upload, SOAP payload, SAML response).
2. Backend code parses the XML using `XmlDocument`, `XmlSerializer`, `XDocument.Load`, or `XmlReader` **without disabling DTDs / external resources** or without nulling `XmlResolver`.
3. The attacker sends XML containing an external entity referencing `file:///etc/passwd` or a remote URL.
4. The parser resolves the external entity and includes file contents or fetched network data in application output or logs.
5. Sensitive data reaches attacker (direct response, logs, or outbound request to attacker-controlled host).

---

## Applicability ✅ / ❌

**Applicable when:**

* Parsing XML from untrusted sources: request bodies, uploaded XML files, SAML assertions, SOAP.
* Using `XmlDocument.Load`, `XmlDocument.LoadXml`, `XDocument.Load(Stream/String)`, `XmlSerializer.Deserialize` with default settings.
* `XmlReader`/`XmlReaderSettings` used but `DtdProcessing` is not restricted and `XmlResolver` is non-null.
* Using legacy .NET XML APIs that allow external resource resolution.

**Not applicable when:**

* The application only consumes JSON (no XML input).
* XML parsing is done with `XmlReader` configured to `DtdProcessing = Prohibit` and `XmlResolver = null`.
* Using secure libraries or safe deserializers that do not resolve external entities.
* Input is strictly validated to disallow DTDs and entity declarations before parsing.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — XmlDocument.LoadXml (synchronous)</summary>

```csharp
// Vulnerable: default XmlDocument will resolve external entities
[HttpPost("upload-xml")]
public IActionResult UploadXml([FromBody] string xml)
{
    var doc = new XmlDocument();
    doc.LoadXml(xml); // vulnerable to XXE if xml contains <!DOCTYPE ...> and external entities
    // process doc...
    return Ok();
}
```

<summary>Vulnerable Example 2 — XmlSerializer.Deserialize</summary>

```csharp
// Vulnerable: XmlSerializer reads DTDs / external entities via XmlReader default behavior
[HttpPost("deserialize")]
public IActionResult DeserializeXml([FromBody] string xml)
{
    var serializer = new XmlSerializer(typeof(MyModel));
    using var reader = new StringReader(xml);
    var model = (MyModel)serializer.Deserialize(reader); // may process external entities
    return Ok(model);
}
```

**Common keywords / APIs to look for:**

* `XmlDocument.Load`, `LoadXml`
* `XDocument.Load`
* `XmlSerializer.Deserialize`
* `XmlReader.Create` without secure `XmlReaderSettings`
* `XmlResolver != null` or missing `XmlResolver = null`
* Presence of `<!DOCTYPE` in input or logs

---

<summary>Safe Example 1 — XmlReaderSettings (recommended)</summary>

```csharp
// Safe: disable DTD processing and remove external resolver
public MyModel ParseXmlSecure(string xml)
{
    var settings = new XmlReaderSettings
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null
    };

    using var stringReader = new StringReader(xml);
    using var reader = XmlReader.Create(stringReader, settings);
    var serializer = new XmlSerializer(typeof(MyModel));
    return (MyModel)serializer.Deserialize(reader);
}
```

<summary>Safe Example 2 — XDocument with XmlReaderSettings</summary>

```csharp
// Safe: load XDocument with secure XmlReader
public XDocument LoadXDocumentSecure(string xml)
{
    var settings = new XmlReaderSettings
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null
    };
    using var reader = XmlReader.Create(new StringReader(xml), settings);
    return XDocument.Load(reader);
}
```

<summary>Safe Example 3 — Reject DTDs up-front</summary>

```csharp
// Safe: quick DTD guard before parsing
public IActionResult UploadXmlSafe([FromBody] string xml)
{
    if (xml.Contains("<!DOCTYPE", StringComparison.OrdinalIgnoreCase))
        return BadRequest("DTDs are not allowed.");

    // proceed with secure parsing (XmlReaderSettings with DtdProcessing.Prohibit)
}
```

---

## Security Recommendations 🔐

* **Disable DTDs**: set `XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit`.
* **Null the XmlResolver**: `XmlReaderSettings.XmlResolver = null` and `XmlDocument.XmlResolver = null`.
* **Prefer secure parsing**: use `XmlReader` with secure settings for `XmlSerializer` and `XDocument`.
* **Reject DTDs early**: quick string checks for `<!DOCTYPE` or entity declarations.
* **Limit network and file access** for the application process (OS-level hardening).
* **Use Content Security Policies and inbound validation**: ensure only expected XML shapes are allowed.
* **Logging & monitoring**: detect unusual hostnames or file paths referenced in XML input.

---

## Extra Notes 📚

* **CWE Reference:** CWE-611 — Improper Restriction of XML External Entity Reference.
* **OWASP:** XXE is covered under OWASP Top 10 and XML vulnerabilities guidance.
* **Compliance:** Sensitive file exfiltration may violate data protection rules (GDPR, etc).

---
