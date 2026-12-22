# Detection 02 — Windows Successful Login Monitoring

## 1. Objective

Monitor successful Windows authentication events using Event ID 4624 and Splunk Enterprise.

## 2. Security Relevance

Monitoring successful logins helps SOC analysts understand account activity and investigate unusual authentication patterns.

## 3. Log Source

- Platform: Windows Server 2022
- Log: Windows Security
- Event ID: 4624
- SIEM: Splunk Enterprise 10.9

## 4. Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4624
| stats count as successful_logins by Account_Name, Logon_Type, Source_Network_Address
| sort -successful_logins
```

## 5. Testing and Validation

The query was executed in Splunk Search & Reporting.

Successful Windows logon events were returned and grouped by account, logon type, and source network address.

## 6. Result

Splunk successfully displayed successful Windows logon activity.

## 7. Limitations

A successful login is not necessarily suspicious. Further investigation is required to identify unusual login times, locations, accounts, or authentication patterns.

## 8. Evidence

### Splunk Successful Login Monitoring

![Successful Login Detection](../successful-login-detection.png)

## 9. Status

Basic successful-login monitoring query tested successfully.
