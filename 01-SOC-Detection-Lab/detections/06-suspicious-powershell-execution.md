# Detection 6: Suspicious PowerShell Execution

## Objective
Review Windows PowerShell process creation events and identify command-line indicators that may warrant further security investigation.

## Log Source
- Operating System: Windows Server 2022
- Log Provider: Microsoft-Windows-Sysmon
- Event ID: 1 — Process Create
- Splunk Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Index: `main`

## Investigation Query

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<sysmon_event_id>\d+)</EventID>"
| search sysmon_event_id=1
| rex field=_raw "<Data Name='Image'>(?<process_image>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)</Data>"
| rex field=_raw "<Data Name='ParentImage'>(?<parent_process>[^<]+)</Data>"
| search process_image="*\\powershell.exe"
| table _time process_image command_line parent_process
```

## Command-Line Indicator Search

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<sysmon_event_id>\d+)</EventID>"
| search sysmon_event_id=1
| rex field=_raw "<Data Name='Image'>(?<process_image>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?<command_line>[^<]+)</Data>"
| search process_image="*\\powershell.exe"
| where match(command_line,"(?i)-enc|-encodedcommand|-executionpolicy\s+bypass|-windowstyle\s+hidden|downloadstring")
| table _time process_image command_line
```

## Testing and Validation

- Identified 503 PowerShell-related process creation events in an initial search.
- A later search returned 505 events.
- Excluded the Splunk Universal Forwarder helper process and identified one `powershell.exe` event.
- Observed `explorer.exe` as the parent process.
- The observed command line contained no additional arguments.
- The command-line indicator search returned zero matching events.

## Findings

The observed PowerShell launch was consistent with an interactive launch from Windows Explorer.

No matching command-line indicators were found in the searched time range.

No malicious activity was confirmed.

## Limitations

- Command-line indicators are investigation clues, not proof of malicious activity.
- The search covers only the configured Sysmon process creation logs and selected indicators.
- Zero matches do not prove that no suspicious PowerShell activity occurred.
- No automated alert has been configured.

## Evidence

Add the screenshot of the successful Splunk search here:

![Suspicious PowerShell Execution](../SSuspicious PowerShell Execution.png)

## Status

PowerShell process investigation and command-line indicator search successfully tested in the lab.
