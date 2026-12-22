# Detection 15 — Lateral Movement Investigation Through Network Logons

## Objective

Investigate Windows network logons and related authentication events to identify activity that may warrant further investigation for lateral movement.

## Data Sources

Windows Server Security Event Log, collected by Splunk Universal Forwarder.

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4648 | Logon attempted using explicit credentials |
| 4672 | Special privileges assigned to a new logon |

## Detection Query

```spl
index=main sourcetype="WinEventLog:Security"
(EventCode=4624 OR EventCode=4648 OR EventCode=4672)
| eval logon_type=tonumber(Logon_Type)
| where EventCode!=4624 OR logon_type=3
| table _time EventCode Account_Name Logon_Type Source_Network_Address Workstation_Name
| sort -_time
```

## Investigation Procedure

1. Searched Windows Security logs for successful network logons (Event ID 4624, Logon Type 3).
2. Grouped network logons by account and source address to identify patterns.
3. Investigated Administrator network logons.
4. Reviewed related Event IDs 4648 and 4672.
5. Compared event timestamps to identify related authentication activity.

## Observations

- Splunk returned approximately 1,680–1,682 Event ID 4624 network logon events during the initial investigation.
- Most observed network logons involved computer accounts.
- Two Administrator network logons were identified from a source address recognized by the lab operator.
- NTLM authentication was observed in the Administrator network logon records.
- Related Event IDs 4648 and 4672 were present.
- The combined investigation search returned 3,913 events.

## Findings

The investigation identified successful network authentication and related explicit-credential and privileged-logon events.

The source address was recognized as belonging to the operator's network. The available evidence does not establish that the activity was malicious or that lateral movement occurred.

## Limitations

- Event ID 4624 with Logon Type 3 does not independently prove lateral movement.
- Event ID 4648 does not independently indicate credential theft or misuse.
- Event ID 4672 is also generated during legitimate privileged logons.
- The investigation did not establish the exact originating device or remote service.
- No controlled lateral-movement attack was simulated.
- Further correlation with network share access (5140/5145), Kerberos activity (4769), and process telemetry would improve detection confidence.

## Result

**Status: Investigation completed — no confirmed lateral movement.**

This detection demonstrates Windows authentication-log analysis, Splunk searching, event correlation, and evidence-based investigation.

## Evidence

![Detection 15 — Lateral Movement Investigation](../15-lateral-movement-detection.png)

## Tools Used

- Windows Server 2022
- Windows Security Event Logging
- Splunk Enterprise
- Splunk Universal Forwarder
- PowerShell
