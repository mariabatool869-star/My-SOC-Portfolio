# Detection 04 — Windows Security Group Membership Changes

## 1. Objective

Monitor changes to Windows security-enabled local groups using Security Event ID 4732 and Splunk Enterprise.

## 2. Security Relevance

Adding accounts to security groups can change their permissions and access levels. Unauthorised membership changes may create security risks or provide additional privileges to an account.

## 3. Log Source

- Platform: Windows Server 2022
- Log Source: Windows Security
- Event ID: 4732 — A member was added to a security-enabled local group
- SIEM: Splunk Enterprise 10.9

## 4. Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4732
| rex field=Message "Subject:[\s\S]*?Account Name:\s*(?<creator>[^\r\n]+)"
| rex field=Message "Member:[\s\S]*?Account Name:\s*(?<member_added>[^\r\n]+)"
| rex field=Message "Group:[\s\S]*?Group Name:\s*(?<group_name>[^\r\n]+)"
| stats count as membership_changes by creator, member_added, group_name
| sort -membership_changes
```

## 5. Testing and Validation

- Executed the Event ID 4732 search in Splunk Search & Reporting.
- Found 11 matching Windows Security events.
- Inspected the raw Windows event message.
- Identified the Subject, Member, and Group sections.
- Developed SPL field extractions for the creator, member added, and group name.
- Confirmed that the member and group fields were extracted in the displayed results.

## 6. Findings

The inspected event showed a membership change involving the Denied RODC Password Replication Group.

The event identified:
- Initiating account: ANONYMOUS LOGON
- Member added: Read-only Domain Controllers
- Target group: Denied RODC Password Replication Group

This is an observed Windows event and should not automatically be classified as malicious.

## 7. Security Relevance and Limitations

Security group membership changes should be investigated to determine whether they were authorised.

Event ID 4732 covers additions to security-enabled local groups. Other group types use different Windows Security event IDs.

The creator field extraction should be verified before treating the complete query as fully validated.

## 8. Evidence

![Security Group Membership Changes](../security-group-membership-changes.png)

## 9. Status

Event search tested successfully. Member and group extraction confirmed. Creator extraction requires final verification.
