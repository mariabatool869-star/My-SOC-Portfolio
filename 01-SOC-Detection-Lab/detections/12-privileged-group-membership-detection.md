# Detection 12 — Privileged Security Group Membership Changes

## 1. Objective

Detect additions to selected privileged Windows security groups that may indicate unauthorized privilege escalation.

## 2. Log Source

- Windows Security Event ID 4732 — A member was added to a security-enabled local group.
- Splunk Enterprise — Log collection, field extraction, and detection.

## 3. Detection Logic

The detection identifies:

- Membership additions to selected privileged security groups.
- The account that performed the change.
- The account added to the group.
- The affected security group.

## 4. Splunk SPL Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4732
| rex field=Message "Subject:[\s\S]*?Account Name:\s*(?<actor>[^\r\n]+)"
| rex field=Message "Member:[\s\S]*?Account Name:\s*(?<member_dn>[^\r\n]+)"
| rex field=Message "Group:[\s\S]*?Group Name:\s*(?<group_name>[^\r\n]+)"
| rex field=member_dn "CN=(?<member>[^,]+)"
| eval actor=trim(actor), member=trim(member), group_name=trim(group_name)
| search group_name IN ("Domain Admins","Enterprise Admins","Administrators","Print Operators","Backup Operators","Server Operators","Account Operators")
| stats count as membership_changes values(member) as affected_users values(actor) as change_actors by group_name
| sort -membership_changes
```

## 5. Controlled Lab Test

A controlled test was performed using a standard lab account.

- Temporarily added the test account to Print Operators.
- Verified the membership change in Active Directory.
- Removed the test account after testing.
- Verified that the group was empty again.
- Confirmed that Splunk received Event ID 4732.

## 6. Observed Results

| Field | Result |
|---|---|
| Windows Event ID | 4732 |
| Membership changes detected | 1 |
| Affected group | Print Operators |
| Actor | Administrator |
| Affected account | Test account |

## 7. Findings

The detection successfully identified the controlled addition of a user to the Print Operators security group.

Splunk extracted the actor, affected account, and group name correctly.

The test account was removed after validation. No unauthorized privilege escalation was observed.

## 8. Security Significance

Unexpected additions to privileged groups may indicate:

- Unauthorized privilege escalation.
- Compromised administrator credentials.
- Persistence through privileged group membership.
- Misuse of administrative access.

Analysts should verify whether the change was authorized and investigate the actor, affected account, timestamp, and surrounding activity.

## 9. Limitations

- This detection currently focuses on Event ID 4732.
- It does not cover every Active Directory group membership change event.
- The selected group list requires environment-specific tuning.
- A legitimate administrative change can also trigger the detection.
- Event ID 4732 alone does not prove malicious activity.

## 10. Validation Status

**Status:** Successfully tested in a controlled lab.

One controlled privileged-group membership addition was captured and identified by Splunk. The test account was subsequently removed.

## 11. Evidence

### Splunk Detection Result

![Privileged Security Group Membership Detection](../12-privileged-group-membership-detection.png)
