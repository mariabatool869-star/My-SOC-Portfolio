# Detection 11 — Brute Force Followed by Successful Login

## 1. Objective

Identify repeated failed Windows authentication attempts followed by a successful login for the same account within a defined time window.

This pattern may indicate a possible account compromise and should be investigated.

## 2. Log Sources

- Windows Security Event ID 4625 — Failed logon.
- Windows Security Event ID 4624 — Successful logon.
- Splunk Enterprise — Log collection and correlation.

## 3. Detection Logic

The detection searches for:

- At least two failed login events.
- At least one successful login event.
- The same account name.
- All matching events within a 20-minute period.

## 4. Splunk SPL Query

```spl
index=main sourcetype="WinEventLog:Security"
(EventCode=4624 OR EventCode=4625)
| rex field=Message "Account For Which Logon Failed:[\s\S]*?Account Name:\s*(?<failed_user>[^\r\n]+)"
| rex field=Message "New Logon:[\s\S]*?Account Name:\s*(?<successful_user>[^\r\n]+)"
| eval account=lower(trim(coalesce(failed_user,successful_user)))
| search account="arham"
| eval failed=if(EventCode=4625,1,0)
| eval successful=if(EventCode=4624,1,0)
| stats sum(failed) as failed_attempts sum(successful) as successful_logins min(_time) as first_event max(_time) as last_event by account
| eval time_window_minutes=round((last_event-first_event)/60,2)
| where failed_attempts>=2 AND successful_logins>=1 AND time_window_minutes<=20
| table account failed_attempts successful_logins time_window_minutes
```

## 5. Controlled Lab Test

A controlled authentication exercise was performed using a dedicated standard user account.

Observed results:

| Event | Count |
|---|---:|
| Failed logins (4625) | 2 |
| Successful logins (4624) | 1 |
| Correlation time | 18.74 minutes |

The successful authentication used Logon Type 3 (network authentication).

## 6. Findings

The detection successfully correlated two failed authentication events followed by a successful authentication event for the same test account.

The activity was deliberately generated for testing purposes. No real brute-force attack or account compromise was observed.

## 7. Security Significance

Repeated failed logins followed by a successful login may indicate:

- Password guessing.
- Brute-force activity.
- Possible credential compromise.

An analyst should investigate the source, account, authentication method, timing, and surrounding activity before classifying the event as malicious.

## 8. Limitations

- This is an initial account-level correlation, not a strict event-sequence detector.
- The current query filters for one specific test account.
- It does not correlate source IP addresses.
- It does not distinguish malicious activity from legitimate user mistakes.
- Production use requires additional tuning, testing, and alert configuration.

## 9. Validation Status

**Status:** Successfully tested in a controlled lab.

The correlation returned two failed logins, one successful login, and a time span of 18.74 minutes.

## 10. Evidence

### Splunk Correlation Result

The screenshot below shows two failed login events followed by one successful login for the same test account, correlated within 18.74 minutes.

![Brute Force Followed by Successful Login Correlation](../brute-force-correlation-result.png)
