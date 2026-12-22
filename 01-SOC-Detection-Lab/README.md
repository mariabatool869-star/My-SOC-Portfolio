# SOC Detection and Monitoring Lab

## 1. Project Overview

This project is a hands-on Security Operations Centre (SOC) lab designed to develop practical skills in security monitoring, log collection, SIEM analysis, detection engineering, and incident investigation.

The lab simulates a small enterprise environment where Windows security events and endpoint activities are collected, forwarded to a central SIEM platform, and analysed to identify suspicious behaviour.

## 2. Project Objectives

- Build a practical SOC monitoring environment.
- Configure Windows security event collection.
- Monitor endpoint activity using Sysmon.
- Forward logs to Splunk Enterprise.
- Develop detection searches using Splunk Processing Language (SPL).
- Investigate security events and document findings.
- Practise the workflow of a SOC analyst.

## 3. Lab Technologies

| Component | Purpose |
|---|---|
| Windows Server 2022 | Windows endpoint and server environment |
| Active Directory | Domain account and authentication management |
| Sysmon | Endpoint activity monitoring |
| Splunk Universal Forwarder | Log collection and forwarding |
| Ubuntu Server 24.04 | SIEM hosting platform |
| Splunk Enterprise 10.9 | Centralised log analysis |
| Tailscale | Private connectivity between lab systems |

---

## 9. SOC Lab Architecture

The following diagram illustrates the architecture of my SOC Detection and Monitoring Lab, showing how Windows security events are collected, forwarded, and analysed using Splunk Enterprise.

```mermaid
flowchart TD
    subgraph WINDOWS["Windows Server 2022"]
        AD["Active Directory"]
        SEC["Windows Security Logs"]
        SYS["Sysmon Events"]
    end

    AD --> SEC
    AD --> SYS

    SEC --> UF["Splunk Universal Forwarder"]
    SYS --> UF

    UF --> TS["Tailscale Private Connectivity"]

    subgraph UBUNTU["Ubuntu Server 24.04"]
        SPLUNK["Splunk Enterprise 10.9"]
    end

    TS -->|Port 9997| SPLUNK

    SPLUNK --> SEARCH["Log Indexing and SPL Searches"]
    SEARCH --> SOC["SOC Analyst Investigation"]
```

**Log flow:** Windows Server → Windows Security and Sysmon → Splunk Universal Forwarder → Tailscale → Ubuntu Server → Splunk Enterprise → SOC Investigation.



## 4. Detection Use Cases

- Windows failed logon detection (Event ID 4625).
- Process creation monitoring (Sysmon Event ID 1).
- Suspicious PowerShell activity.
- Active Directory account monitoring.
- Account lockout monitoring.

## 5. Project Workflow

1. Generate activity on the Windows Server.
2. Record activity in Windows Security and Sysmon logs.
3. Collect logs using Splunk Universal Forwarder.
4. Forward events to Splunk Enterprise.
5. Search and analyse events using SPL.
6. Investigate suspicious activity.
7. Document findings and evidence.

## 6. Current Progress

- Windows Server and Ubuntu lab environments configured.
- Active Directory installed.
- Tailscale connectivity established.
- Splunk Enterprise installed and running.
- Splunk Universal Forwarder configured.
- Windows Security events successfully received in Splunk.
- A controlled failed logon event (Event ID 4625) generated and detected.
- Sysmon process creation activity tested using Notepad.

## 7. Future Improvements

- Develop additional detection searches.
- Investigate suspicious PowerShell activity.
- Monitor account and privilege changes.
- Build Splunk dashboards.
- Configure and test alerting.
- Document further investigations and lessons learned.

## 8. Evidence and Documentation

Screenshots, detection queries, investigation reports, configuration notes, and technical findings will be added as the lab develops.
