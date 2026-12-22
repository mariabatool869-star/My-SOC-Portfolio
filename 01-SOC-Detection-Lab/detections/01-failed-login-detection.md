# Detection 01 — Windows Failed Login Detection

## 1. Objective

Detect failed Windows authentication attempts using Windows Security Event ID 4625 and Splunk Enterprise.

## 2. Security Relevance

Repeated failed authentication attempts may indicate password guessing, brute-force activity, or unauthorised access attempts.

## 3. Log Source

- Platform: Windows Server 2022
- Log: Windows Security
- Event ID: 4625
- SIEM: Splunk Enterprise 10.9

## 4. Detection Logic

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| rex field=Message "Account For Which Logon Failed:[\s\S]*?Account Name:\s*(?<failed_user>[^ \t\r\n]+)"
| stats count as failed_attempts by failed_user, Source_Network_Address
| sort -failed_attempts
```

## 5. Testing and Validation

A controlled failed login attempt was generated in the Windows lab environment.

The following results were verified:

- Windows generated Event ID 4625.
- The event was forwarded to Splunk.
- Splunk successfully identified the failed authentication event.
- The SPL query extracted the failed account.

## 6. Result

The detection successfully identified the controlled failed-login event.

## 7. Limitations

A single failed login does not establish malicious activity. Additional context, event frequency, source information, and account behaviour are needed to assess suspicious activity.

## 8. Status

Basic detection logic tested successfully.

## 9. Evidence

### Splunk Failed Login Detection

The following screenshot shows the Windows Event ID 4625 event successfully received by Splunk.

![Splunk Failed Login Detection](../screenshots/failed-login-detection.png)
