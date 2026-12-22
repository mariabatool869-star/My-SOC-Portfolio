# Detection 14 — Windows Service Installation Monitoring

## 1. Objective

Detect newly installed Windows services that could potentially be used for unauthorized persistence or execution.

## 2. Log Source

- Windows System Event ID 7045 — A new service was installed.
- Service Control Manager.
- Splunk Enterprise.

## 3. Detection Logic

The detection identifies:

- Newly installed Windows services.
- Service names.
- Service executable paths.
- Service accounts.

## 4. Splunk SPL Query

```spl
index=main sourcetype="WinEventLog:System" EventCode=7045
| rex field=Message "Service Name:\s*(?<service_name>[^\r\n]+)"
| rex field=Message "Service File Name:\s*(?<service_path>[^\r\n]+)"
| rex field=Message "Service Account:\s*(?<service_account>[^\r\n]+)"
| eval service_name=trim(service_name), service_path=trim(service_path), service_account=trim(service_account)
| stats count as installations values(service_path) as service_paths values(service_account) as service_accounts by service_name
| sort -installations
```

## 5. Observed Results

Splunk received two Event ID 7045 events.

| Service name | Executable path | Service account |
|---|---|---|
| SysmonDrv | C:\Windows\SysmonDrv.sys | Not populated |
| sysmon64 | C:\Windows\sysmon64.exe | LocalSystem |

Both events were associated with the Sysmon installation in the lab.

## 6. Findings

The detection successfully identified two Windows service installation events.

Splunk extracted the service names and executable paths. The service account was populated for one event.

These were expected Sysmon-related installations, not evidence of malicious activity.

## 7. Security Significance

Unexpected service installations may indicate:

- Persistence through malicious services.
- Unauthorized software installation.
- Execution under privileged service accounts.
- Potential misuse of service control mechanisms.

Analysts should investigate the service executable, digital signature, installation account, service configuration, and surrounding activity.

## 8. Limitations

- Event ID 7045 detects service installation, not every service modification.
- Legitimate software installations can trigger the detection.
- The current query does not validate executable signatures or file reputation.
- A service installation alone does not prove malicious activity.

## 9. Validation Status

**Status:** Successfully tested against existing lab telemetry.

Two Event ID 7045 events were received and extracted by Splunk. Both were associated with the Sysmon installation.

## 10. Evidence

### Splunk Detection Result

![Windows Service Installation Detection](../14-windows-service-installation.png)
