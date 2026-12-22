# 🛡️ Cybersecurity | SOC Analyst Portfolio

**Hands-on cybersecurity projects, security monitoring, SIEM detection, incident investigation, and continuous learning.**

Welcome to my cybersecurity portfolio! This repository documents my practical learning journey, technical projects, security investigations, and development toward becoming a successful **Security Analyst**.

My focus is on building practical cybersecurity skills through hands-on labs, understanding security events, identifying suspicious activity, investigating potential threats, and learning defensive security techniques.

---

## 👩‍💻 About Me

I am an aspiring Security Analyst developing practical knowledge and technical skills in cybersecurity and Security Operations Center (SOC) activities.

I believe cybersecurity skills are built through continuous learning, hands-on practice, investigation, and understanding how security technologies work in real environments.

Through this portfolio, I aim to demonstrate my progress through practical projects, documented exercises, technical evidence, and lessons learned.

## 🎯 Career Goal

My goal is to become a successful **Security Analyst** with strong technical knowledge, investigation skills, and practical experience in security monitoring, threat detection, incident response, and defensive security operations.

I am committed to continuous learning and developing the skills needed to contribute effectively to a professional cybersecurity team.

---

## 🚀 Featured Projects

### 1. Windows Server & Splunk SOC Detection Lab

<text>This is my main hands-on SOC project, where I built a security monitoring environment using Windows Server 2022 and Splunk Enterprise.</text>

**Project highlights:**
- Windows Server 2022 security event monitoring.
- Splunk Enterprise SIEM deployment.
- Splunk Universal Forwarder configuration.
- Sysmon event collection.
- Windows Security and System log analysis.
- Detection engineering using Splunk Search Processing Language (SPL).
- Investigation of authentication and system activity.
- Documentation of detection results and evidence.

**15 hands-on detection and investigation exercises:**

| # | Detection / Investigation | Event ID |
|---|---|---|
| 01 | Failed Login Attempts | 4625 |
| 02 | Successful Login Monitoring | 4624 |
| 03 | New User Account Creation | 4720 |
| 04 | Security Group Membership Changes | 4732 |
| 05 | Process Creation Monitoring | Sysmon 1 |
| 06 | Suspicious PowerShell Activity | PowerShell logs |
| 07 | Process Termination Monitoring | Sysmon 5 |
| 08 | Network Connection Monitoring | Sysmon 3 |
| 09 | Audit Policy Changes | 4719 |
| 10 | Account Lockout Monitoring | 4740 |
| 11 | Failed Logins Followed by Successful Login | 4625 / 4624 |
| 12 | Privileged Security Group Membership Changes | 4732 |
| 13 | Scheduled Task Creation Monitoring | 4698 |
| 14 | Windows Service Installation Monitoring | 7045 |
| 15 | Lateral Movement Investigation Through Network Logons | 4624 / 4648 / 4672 |

**Project documentation and evidence:**

[Explore the SOC Detection Lab](./01-SOC-Detection-Lab/)

---

### 2. AI SOC Project

A separate project focused on exploring the use of Artificial Intelligence in Security Operations Center workflows.

The project has its own documentation and investigation area.

**Repository contents:**
- Project overview.
- Investigation documentation.
- AI-related SOC project development.

**Project documentation:**

[Explore AI SOC Project](./aisoc-project/)

[Read AI SOC Project Overview](./aisoc-project/project-overview.md)

---

### 3. Important Notes

A dedicated section for cybersecurity learning notes, technical references, important concepts, and useful information gathered throughout my learning journey.

[Explore Important Notes](./Important-Notes/)

---

## 🧰 Technologies & Tools

| Technology / Tool | Purpose |
|---|---|
| Windows Server 2022 | Windows security monitoring environment |
| Splunk Enterprise | SIEM, log analysis, and detection |
| Splunk Universal Forwarder | Windows event forwarding |
| Sysmon | Detailed system activity monitoring |
| Ubuntu Server 24.04 | Splunk hosting environment |
| Tailscale | Private connectivity between lab systems |
| PowerShell | Windows administration and event verification |
| SPL | Security searches, analysis, and detection |
| GitHub | Project documentation and evidence |

---

## 🏗️ SOC Lab Architecture

The main SOC Detection Lab uses the following architecture:

```text
       Windows Server 2022
       ┌──────────────────────┐
       │ Windows Security Logs│
       │ System / App Logs    │
       │ Sysmon Events        │
       │ Universal Forwarder  │
       └──────────┬───────────┘
                  │
                  │ Tailscale
                  │ Private Connectivity
                  ▼
       Ubuntu Server 24.04
       ┌──────────────────────┐
       │   Splunk Enterprise  │
       │                      │
       │ Log Collection       │
       │ Search & Analysis    │
       │ Detection & Reports  │
       └──────────────────────┘
```

The Windows environment generates security events, which are forwarded to Splunk for centralized monitoring, searching, and investigation.

---

## 🔍 Skills Developed

Through these projects and practical exercises, I am developing skills in:

- Security Information and Event Management (SIEM).
- Windows Event Log Analysis.
- Security Monitoring.
- Threat Detection.
- Authentication Event Investigation.
- Account and Privilege Monitoring.
- Process and Network Activity Analysis.
- Basic Detection Engineering.
- Splunk Search Processing Language (SPL).
- PowerShell Fundamentals.
- Incident Investigation and Documentation.
- Technical Reporting.
- Cybersecurity Lab Administration.

---

## 📸 Practical Evidence

I document practical work using screenshots, Splunk search results, detection reports, and project documentation.

Evidence is stored within the relevant project folders so that each exercise can be reviewed alongside its explanation and findings.

---

## 📂 Repository Structure

This repository is organized into separate projects and learning resources to make my cybersecurity work easy to explore.

```text
My-SOC-Portfolio/
│
├── README.md
│   └── Main portfolio overview
│
├── 01-SOC-Detection-Lab/
│   ├── architecture/
│   ├── setup/
│   ├── detections/
│   ├── investigations/
│   ├── screenshots/
│   ├── lessons-learned.md
│   └── README.md
│
├── aisoc-project/
│   ├── investigations/
│   └── project-overview.md
│
└── Important-Notes/
```

---

## 📚 Continuous Learning

Cybersecurity is constantly evolving, and I believe practical experience and continuous learning are essential for professional development.

I continue to improve my knowledge through:
- Hands-on cybersecurity labs.
- SIEM practice and detection development.
- Windows security monitoring.
- Investigation of security events.
- Learning defensive security techniques.
- Documenting findings and lessons learned.

---

## ⚠️ Project Scope & Documentation

The projects in this repository are conducted for educational and defensive cybersecurity learning purposes.

Detection results are documented based on observed lab activity. A security event or detection match does not automatically establish malicious activity or a confirmed compromise.

I aim to distinguish between controlled testing, normal system activity, investigation findings, and confirmed security incidents.

---

## 🤝 Professional Objective

I am working toward becoming a capable and dependable Security Analyst by building practical technical skills, strengthening my investigation abilities, and developing a solid understanding of defensive cybersecurity operations.

I welcome opportunities to learn, grow, collaborate, and contribute to the cybersecurity community.

---

**Thank you for visiting my portfolio!**

*Learn continuously. Investigate carefully. Defend effectively.* 🛡️
