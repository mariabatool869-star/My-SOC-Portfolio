# Detection 03 — Windows New User Account Creation Monitoring

## 1. Objective

Monitor newly created Windows user accounts using Security Event ID 4720 and Splunk Enterprise.

## 2. Security Relevance

Unexpected user account creation can indicate unauthorised account provisioning or persistence activity. Monitoring these events helps SOC analysts investigate who created an account and which account was created.

## 3. Log Source

- Platform: Windows Server 2022
- Log Source: Windows Security
- Event ID: 4720 — A user account was created
- SIEM: Splunk Enterprise 10.9

## 4. Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4720
| rex field=Message "Subject:[\s\S]*?Account Name:\s*(?<creator>\S+)[\s\S]*?New Account:[\s\S]*?Account Name:\s*(?<new_account>\S+)"
| stats count as accounts_created by creator, new_account
| sort -accounts_created
```

## 5. Testing and Validation

- Executed the search in Splunk Search & Reporting.
- Found 6 Windows account-creation events.
- Inspected the raw Windows event message.
- Identified that creator and new account fields required extraction from the raw Message field.
- Tested the corrected SPL extraction successfully.
- Confirmed that the results displayed the creator, new account, and account-creation count.

## 6. Findings

Splunk successfully identified Windows user-account creation activity and extracted the account responsible for creating each account and the newly created account.

## 7. Security Relevance and Limitations

New account creation is not automatically malicious. SOC analysts should investigate whether account creation was authorised and whether it matches expected administrative activity.

## 8. Evidence

![New User Account Creation Detection](../new-user-account-creation.png)

## 9. Status

Basic Windows user-account creation monitoring query tested successfully.
