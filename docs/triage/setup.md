---
id: triage-setup
title: Local Setup Guide
sidebar_label: Setup
---

# ⚙️ Local Setup

Follow these steps to run the **Internal Triage Docs** locally and contribute new documentation content.

---

## 1️⃣ Clone the Repository
Clone the project to your local machine.

```bash
git clone <your-repo-url>
cd <your-repo-folder>
````

---

## 2️⃣ Install Dependencies

Use **npm** to install the required dependencies.

```bash
npm install --legacy-peer-deps
```

---

## 3️⃣ Run the Documentation Site Locally

Start the local development server.

```bash
npm start
```

Once started, open your browser and visit:
👉 **[http://localhost:3000](http://localhost:3000)**

You’ll see the documentation site running locally.


## 5️⃣ Folder Structure Overview

```
/docs         → All markdown documentation files (.md)
/src          → React components and pages
sidebars.js   → Sidebar configuration (controls navigation)
docusaurus.config.js → Main site configuration
```

---

## 6️⃣ Adding New Documentation Pages

To add new content, follow these steps carefully:

### **Step 1: Create a new Markdown file**

Inside the `/docs` directory (or a subfolder like `/docs/guides`), create a new `.md` file.
Each Markdown file represents a documentation page.

**Example:**

```
/docs/guides/getting-started.md
```

### **Step 2: Add Front-Matter Metadata**

At the top of your `.md` file, include a YAML block like this:

```markdown
---
id: getting-started
title: Getting Started
sidebar_label: Getting Started
description: How to get started with the Internal Triage Docs.
---
```

> 💡 **Note:**
>
> * The `id` field **must be unique** — it identifies the page internally.
> * `sidebar_label` defines the text shown in the sidebar.
> * `title` is the page’s main heading.

### **Step 3: Write Your Content**

Below the front-matter, add your documentation content in Markdown:

# 🚀 Getting Started

Welcome! This guide helps you quickly get started with the Internal Triage Docs.
```
## Steps
1. Clone the repo  
2. Install dependencies  
3. Run `npm start`
```

---

## 7️⃣ Updating the Sidebar (sidebars.js)

The site’s navigation menu (sidebar) is controlled by the **`sidebars.js`** file at the root of the repo.
After adding your new `.md` file, you must **add its `id`** to this file.

### **Example: Before**

```js
module.exports = {
  docs: [
    'triage-setup',
    {
      type: 'category',
      label: 'Guides',
      items: ['overview'],
    },
  ],
};
```

### **Example: After (add your new doc)**

```js
module.exports = {
  docs: [
    'triage-setup',
    {
      type: 'category',
      label: 'Guides',
      items: [
        'overview',
        'getting-started', // 👈 added new doc ID here
      ],
    },
  ],
};
```

> ✅ Once saved, restart the local server (`npm start`), and your new page should appear automatically in the sidebar under “Guides”.

---

## 8️⃣ Preview Your Changes

Run the site locally again if it’s not already running:

```bash
npm start
```

Check that:

* The new doc appears in the sidebar
* The sidebar label matches what you set
* The content renders correctly

---

## 9️⃣ Commit & Push Changes

After verifying everything works:

```bash
git add docs/guides/getting-started.md sidebars.js
git commit -m "docs: add getting-started page and update sidebar"
git push
```

Then open a **Pull Request** (PR) so maintainers can review and merge your new page.

---

## ✅ Summary Checklist

| Task                 | Description                            | Status |
| -------------------- | -------------------------------------- | ------ |
| 📝 Create `.md` file | Add your new doc under `/docs`         | ☐      |
| 🏷️ Add metadata     | Include `id`, `title`, `sidebar_label` | ☐      |
| 📚 Update sidebar    | Add `id` to `sidebars.js`              | ☐      |
| 👀 Preview locally   | Run `npm start` and verify             | ☐      |
| 🚀 Commit & push     | Submit PR for review                   | ☐      |

---

🎉 **That’s it!**
You’ve successfully added a new documentation page and made it visible in the sidebar.

---
