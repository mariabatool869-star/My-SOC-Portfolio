# Detection 10: Windows Account Lockout Monitoring

## 1. Objective

Monitor Windows account lockout events to help identify repeated failed authentication attempts and potential account compromise activity.

## 2. Log Source

- Operating System: Windows Server 2022
- Log Provider: Microsoft-Windows-Security-Auditing
- Event ID: 4740 — A User Account Was Locked Out
- Splunk Sourcetype: `WinEventLog:Security`
- Index: `main`

## 3. Splunk Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4740
| table _time Account_Name TargetUserName Caller_Computer_Name
| head 15
```

## 4. Windows Audit Policy Verification

Executed the following PowerShell command:

```powershell
auditpol /get /subcategory:"Account Lockout"
```

Result:

```text
Account Lockout    Success
```

This confirmed that Windows Account Lockout auditing was enabled.

## 5. PowerShell Event Verification

Executed the following command to check the Windows Security log directly:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4740
} -MaxEvents 10 |
Select-Object TimeCreated, Id, ProviderName
```

Result:

```text
No events were found that match the specified selection criteria.
```

Windows had no matching Event ID 4740 records available during testing.

## 6. Splunk Verification

Searched Splunk for Event ID 4740.

Result: **0 events found** during the selected search period.

Both Windows PowerShell and Splunk confirmed that no matching lockout event was available.

## 7. Findings

- Account Lockout auditing was enabled.
- No Event ID 4740 events were found in the Windows Security log.
- No Event ID 4740 events were found in Splunk.
- No actual account lockout event was available to validate the detection.

## 8. Limitations

- Detection validation remains pending until an actual Event ID 4740 event is collected.
- No automated alert has been configured.
- The absence of events does not establish that the detection will work under real lockout conditions.
- No deliberate account lockout was performed during testing.

## 9. Evidence

### Account Lockout Audit Policy

![Account Lockout Audit Policy](../account-lockout-audit-policy.png)

### Windows PowerShell Verification

![PowerShell Event ID 4740 Verification](../account-lockout-powershell-check.png)

### Splunk Verification

![Splunk Event ID 4740 Verification](../account-lockout-splunk-check.png)

## 10. Status

**Pending validation.**

Windows auditing is enabled, but no Event ID 4740 event was available in the lab during testing.
