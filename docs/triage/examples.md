---
id: triage-examples
title: AppSec Triage Examples
sidebar_label: Examples
---

# 🧠 Example Triage Scenarios

## Example 1: DAST Vulnerability (XSS)
**Finding:** Reflected XSS on login page  
**Verification:** Confirm input reflection  
**Remediation:** Encode user input before rendering in HTML

## Example 2: Source Code Issue (Hardcoded Secret)
**Finding:** API key found in source code  
**Verification:** Search for hardcoded credentials  
**Remediation:** Move secrets to environment variables and rotate credentials

## Example 3: Missing Security Header
**Finding:** X-Frame-Options header missing  
**Remediation:** Add header in web server config
