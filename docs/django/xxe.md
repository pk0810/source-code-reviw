---
id: django-xxe
title: XXE in Django
description: Vulnerability triage playbook entry for XML External Entity (XXE) in Django applications — attack scenarios, detection clues, and remediation guidance.
tags: [security,vulnerability, xxe, django]
---

# XML External Entity (XXE) 🕵️‍♂️📄

## Description

XXE occurs when XML parsers resolve external entities or DTDs from untrusted XML, allowing attackers to read local files or cause SSRF/DoS. In /Django apps this can happen with `lxml`, `xml.etree.ElementTree`, or other XML parsers that allow external entity resolution unless disabled.

---

## Attack Scenario 🔍

1. Endpoint accepts XML (POST body, uploaded XML, SAML, SOAP).
2. Parser processes XML with default/unsafe settings and resolves external entity referencing `file://` or remote URL.
3. Parser includes entity contents, exposing file data or causing external requests.

---

## Applicability ✅ / ❌

**Applicable when:**

* Using `lxml.etree.parse`, `defusedxml` not used, or `xml.sax` with default resolvers.
* Consuming SAML assertions or SOAP payloads without protective settings.

**Not applicable when:**

* Using secure parsing libraries (`defusedxml`) or disabling external entity resolution.
* Only accepting JSON.

---

## Detection Clues 🔎

<summary>Vulnerable Example 1 — lxml parsing user XML</summary>

```
# Vulnerable: lxml resolves external entities by default
from lxml import etree

def upload_xml(request):
    xml = request.body
    doc = etree.fromstring(xml)  # may process external entities
    ...
```

<summary>Vulnerable Example 2 — ElementTree parsing without protections</summary>

```
# Vulnerable: xml.etree may be unsafe for external entities in some contexts
import xml.etree.ElementTree as ET
def parse_xml(text):
    ET.fromstring(text)  # could be risky depending on parser
```

**Patterns to search:**

* `lxml.etree` usage on untrusted input
* `xml.etree.ElementTree.fromstring`, `parse` with untrusted data
* Parsing SAML or SOAP payloads from request bodies

---

<summary>Safe Example 1 — use defusedxml (recommended)</summary>

```
# Safe: use defusedxml to avoid XXE
from defusedxml.ElementTree import fromstring

def parse_safe(xml_text):
    doc = fromstring(xml_text)
    return doc
```

<summary>Safe Example 2 — disable external entity resolution in lxml</summary>

```
# Safe: disable resolving of external entities in lxml
from lxml import etree
parser = etree.XMLParser(resolve_entities=False, no_network=True)

def parse_lxml_safe(xml_text):
    doc = etree.fromstring(xml_text, parser=parser)
    return doc
```

<summary>Safe Example 3 — reject DTD up-front</summary>

```
# Safe: quick reject DTDs before parsing
if b'<!DOCTYPE' in xml_text:
    raise ValueError("DTDs are not allowed")
```

---

## Security Recommendations 🔐

* **Use `defusedxml`** for XML parsing of untrusted input.
* **Disable entity resolution** and network access in parser configs.
* **Block DTDs** early (simple string checks) and validate expected XML shapes.
* **Limit file/network permissions** for the process.

---

## Extra Notes 📚

* **CWE:** CWE‑611 — XXE.
* **OWASP:** XXE guidance — SAML and SOAP integrations require special attention.

---
