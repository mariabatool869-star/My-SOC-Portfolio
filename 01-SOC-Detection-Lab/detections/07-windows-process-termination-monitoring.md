# Detection 7: Windows Process Termination Monitoring

## Objective
Monitor Windows process termination events using Sysmon Event ID 5. This helps a SOC analyst review which processes have stopped running.

## Log Source
- Operating System: Windows Server 2022
- Log Provider: Microsoft-Windows-Sysmon
- Event ID: 5 — Process Terminated
- Splunk Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Index: `main`

## Splunk Query

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<sysmon_event_id>\d+)</EventID>"
| search sysmon_event_id=5
| rex field=_raw "<Data Name='Image'>(?<process_image>[^<]+)</Data>"
| rex field=_raw "<Data Name='ProcessId'>(?<process_id>[^<]+)</Data>"
| rex field=_raw "<Data Name='UtcTime'>(?<termination_time>[^<]+)</Data>"
| table _time process_image process_id termination_time
| head 15
```

## Testing and Validation
- Confirmed that Splunk received Sysmon events.
- Initial Event ID 5 search returned 3,305 events.
- Extracted process image, process ID, and termination time.
- Confirmed that all three fields appeared in Splunk results.

## Findings
The lab successfully collected and displayed process termination events.

These events provide visibility into when processes stop running and can support further investigation when correlated with process creation events.

## Limitations
- Process termination alone does not indicate malicious activity.
- No automated alert has been configured.
- The query displays only the first 15 matching events.

## Evidence

Add your Splunk screenshot here:

![Windows Process Termination Monitoring](../windows-process-termination-monitoring.png)

## Status
Process termination event extraction and field display successfully tested in the lab.
