# Detection 13 — Windows Scheduled Task Creation Monitoring

## 1. Objective

Detect newly created Windows scheduled tasks that could potentially be abused for persistence or unauthorized automatic execution.

## 2. Log Source

- Windows Security Event ID 4698 — A scheduled task was created.
- Splunk Enterprise — Log collection, field extraction, and detection.

## 3. Audit Configuration

Successful auditing was enabled for the Windows **Other Object Access Events** subcategory.

The audit policy was verified before performing the controlled test.

## 4. Detection Logic

The detection identifies:

- Scheduled task creation events.
- The account responsible for creating the task.
- The scheduled task name.
- The number of tasks created by each account.

## 5. Splunk SPL Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4698
| rex field=Message "Subject:[\s\S]*?Account Name:\s*(?<creator>[^\r\n]+)"
| rex field=Message "Task Name:\s*(?<task_name>[^\r\n]+)"
| eval creator=trim(creator), task_name=trim(task_name)
| stats count as tasks_created values(task_name) as task_names by creator
| sort -tasks_created
```

## 6. Controlled Lab Test

A temporary scheduled task named `SOC-Detection13-Test` was created on the Windows Server.

The task was configured to launch Windows Calculator and was scheduled for a one-time execution.

The task creation was recorded in the Windows Security log.

After validation, the temporary task was removed.

## 7. Observed Results

| Field | Result |
|---|---|
| Windows Event ID | 4698 |
| Events received by Splunk | 1 |
| Creator | Administrator |
| Task name | SOC-Detection13-Test |
| Field extraction | Successful |
| Cleanup | Completed |

## 8. Findings

The detection successfully identified the scheduled-task creation event.

Splunk received Event ID 4698 and correctly extracted the creator account and task name.

The temporary task was removed after testing. No malicious persistence activity was observed.

## 9. Security Significance

Attackers may abuse scheduled tasks to:

- Maintain persistence.
- Execute malicious programs automatically.
- Run commands under specific user accounts.
- Re-establish access after system restarts.

Analysts should inspect the task action, executable path, command-line arguments, execution account, trigger, and surrounding activity before classifying a task as suspicious.

## 10. Limitations

- Event ID 4698 identifies task creation but does not establish malicious intent.
- The current query focuses on task creation, not task modification or deletion.
- The detection does not yet inspect task actions or executable paths.
- Legitimate administrative and application activity can trigger this detection.
- Production deployment requires additional tuning and correlation.

## 11. Validation Status

**Status:** Successfully tested in a controlled lab.

One scheduled-task creation event was captured by Windows Security auditing, forwarded to Splunk, and successfully extracted. The temporary task was removed after validation.

## 12. Evidence

### Splunk Detection Result

![Windows Scheduled Task Creation Detection](../screenshots/13-windows-scheduled-task-creation.png)
