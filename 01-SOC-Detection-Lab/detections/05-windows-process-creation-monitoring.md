# Detection 5: Windows Process Creation Monitoring

## Objective
Monitor Windows process creation events using Sysmon Event ID 1. This helps a SOC analyst review which executables are running, their command-line arguments, and their parent processes.

## Log Source
- Operating System: Windows Server 2022
- Log Provider: Microsoft-Windows-Sysmon
- Event ID: 1 — Process Create
- Splunk Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Index: `main`

## Detection Query

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<sysmon_event_id>\d+)</EventID>"
| search sysmon_event_id=1
| rex field=_raw "<Data Name='Image'>(?<process_image>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)</Data>"
| rex field=_raw "<Data Name='ParentImage'>(?<parent_process>[^<]+)</Data>"
| table _time process_image command_line parent_process
| head 10
```

## Testing and Validation

- Confirmed that Splunk was receiving Sysmon events.
- Initial search using `EventID=1` returned zero events because the Event ID was not extracted as a searchable field.
- Inspected the raw XML event and confirmed that it contained `<EventID>1</EventID>`.
- Used `rex` to extract the Event ID from `_raw`.
- Successfully retrieved process image, command line, and parent process fields.

## Observations

The results included normal system and application activity, including Windows processes and Tailscale-related processes.

These results demonstrate that process creation events can be searched and reviewed in Splunk.

## Limitations

- This is process creation monitoring, not a confirmed malware detection.
- The query displays the first 10 matching events.
- No automated alert or malicious-process classification has been configured.

## Evidence

Add the screenshot of the successful Splunk search here:

![Windows Process Creation Monitoring](../windows-process-creation-monitoring.png)

## Status

Process creation event extraction and field display successfully tested in the lab.
