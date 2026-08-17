# Why Does cert-in-watch Exist? 🛡️

A simple, plain-English guide to understanding the purpose, problem, and value of this project.

---

## 1. The Background: What is CERT-In?

**CERT-In** (Indian Computer Emergency Response Team) is the national cybersecurity agency of the Government of India (under the Ministry of Electronics and IT - MeitY).

Whenever a major security bug is discovered in popular software (like Google Chrome, Microsoft Windows, Apple iOS, Android, Cisco routers, banking servers, or WordPress), CERT-In issues official **Vulnerability Notes & Advisories** warning Indian organizations and citizens to patch their software immediately.

---

## 2. The Problem: Why Did We Need to Build This?

Even though CERT-In publishes critical warnings every day, their website has major technical limitations:

| The Limitation | Why It's a Pain in Real Life |
| :--- | :--- |
| **No RSS/Atom Feed** | You cannot subscribe in an RSS reader or news aggregator. |
| **No Developer API** | Automated security systems, firewalls, and bots cannot fetch data in JSON. |
| **No Push Alerts** | Nobody gets notified when a critical 0-day vulnerability drops. |
| **Old JSP Website Structure** | Security teams and IT admins are forced to manually visit `cert-in.org.in` every day and click through pages to check for updates. |

> 💡 **The Risk**: If a critical vulnerability is published on Friday afternoon and no one manually visits the website until Monday, systems remain vulnerable to cyberattacks and data breaches for days.

---

## 3. The Solution: What cert-in-watch Does

**cert-in-watch** acts as a 24/7 automated bridge between CERT-In's website and modern tools:

```
┌───────────────────────────────┐
│     CERT-In Website           │  (Government JSP Portal - No API)
│  (https://cert-in.org.in)     │
└──────────────┬────────────────┘
               │  [1] Automated Scraper checks every few hours
               ▼
┌───────────────────────────────┐
│       cert-in-watch           │  • Cleans & parses messy HTML
│      (Core Engine)            │  • Extracts CVEs, severity, affected apps
│                               │  • Stores neatly in SQLite database
└──────────────┬────────────────┘
               │
   ┌───────────┼───────────────┬────────────────┐
   ▼           ▼               ▼                ▼
┌──────────┐ ┌───────────────┐ ┌──────────────┐ ┌──────────────┐
│ Visual   │ │ Instant Phone │ │ REST API     │ │ AI Assistant │
│ Web      │ │ Alerts        │ │ (FastAPI)    │ │ (MCP Tool)   │
│ Dashboard│ │ (Telegram)    │ │              │ │              │
└──────────┘ └───────────────┘ └──────────────┘ └──────────────┘
  (For Humans) (For Immediate)   (For DevOps/     (Ask in chat:
               (Action)          (Scripts)        "Is Chrome safe?")
```

---

## 4. Who Is This Tool For?

### 👤 1. Everyday Non-Technical Users
- **What they want**: *"Tell me if there is a dangerous virus or bug in Chrome/WhatsApp/Windows that I need to update right now."*
- **How they use it**: They open the **Visual Web Dashboard** with 1 click, or receive simple alerts on **Telegram**.

### 🏢 2. Companies & IT/DevOps Teams
- **What they want**: Under Indian cybersecurity laws, organizations are legally mandated to report and remediate security vulnerabilities rapidly.
- **How they use it**: Connect the **REST API** (`/advisories?severity=CRITICAL`) to their internal Slack channel, Jira ticketing system, or security monitoring dashboards.

### 🤖 3. AI Power Users (Claude Desktop / Antigravity / ChatGPT)
- **What they want**: Real-time context in AI conversations.
- **How they use it**: Through the **MCP (Model Context Protocol)** server, an AI assistant can answer:
  - *"Check CERT-In advisories for any Cisco vulnerabilities released this week."*
  - *"Generate an executive email summary of critical vulnerabilities affecting our tech stack."*

---

## 5. Summary in One Sentence

> **cert-in-watch turns an unnotified, manual government website into a real-time, automated cybersecurity radar with instant alerts, modern APIs, and a visual dashboard for everyone.**
