---
id: triage-troubleshooting
title: Troubleshooting Guide
sidebar_label: Troubleshooting
---

# 🧰 Troubleshooting Common Issues

### ⚠️ Issue: Module not found
**Fix:**  
```bash
rm -rf node_modules
npm install
```

### ⚠️ Issue: Port 3000 already in use
**Fix:**
```bash
npm start -- --port 4000
```

### ⚠️ Issue: Sidebar not showing new docs
**Fix:**  
Ensure the new doc’s `id` is added to `sidebars.js`.
