# Detection 9: Windows Audit Policy Change Monitoring

## Objective
Monitor changes to Windows audit policy using Security Event ID 4719. Audit policy changes can affect which security events Windows records and may reduce visibility if made without authorization.

## Log Source
- Operating System: Windows Server 2022
- Log Provider: Microsoft-Windows-Security-Auditing
- Event ID: 4719 — System Audit Policy Was Changed
- Splunk Sourcetype: `WinEventLog:Security`
- Index: `main`

## Splunk Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4719
| table _time Account_Name EventCode Message
| head 15
```

## Testing and Validation
- Initial search returned zero matching events.
- Confirmed that the Windows Audit Policy Change subcategory was configured for Success auditing.
- Temporarily disabled auditing for the Other System Events subcategory.
- Windows successfully executed the policy change.
- Splunk detected one Event ID 4719 event.
- Restored Other System Events to its original Success and Failure setting.
- Verified the restored setting using `auditpol`.

## Findings
The lab successfully captured a Windows audit policy change event in Splunk.

This demonstrates that audit policy modifications can be monitored and reviewed during a SOC investigation.

## Limitations
- The test was a controlled administrative change, not a malicious activity simulation.
- Event ID 4719 alone does not establish that a change was unauthorized.
- No automated alert has been configured.

## Evidence

Add your Splunk screenshot here:

![Windows Audit Policy Change Monitoring](../windows-audit-policy-change-monitoring.png)

## Status
Event ID 4719 collection and detection query successfully tested. Original audit policy restored.
