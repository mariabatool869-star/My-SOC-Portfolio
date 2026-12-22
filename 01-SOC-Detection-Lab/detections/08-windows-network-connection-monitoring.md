# Detection 8: Windows Network Connection Monitoring

## Objective
Monitor network connections created by processes on Windows Server using Sysmon Event ID 3. This provides visibility into process network activity and supports SOC investigations.

## Log Source
- Operating System: Windows Server 2022
- Log Provider: Microsoft-Windows-Sysmon
- Event ID: 3 — Network Connection
- Splunk Sourcetype: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`
- Index: `main`

## Sysmon Configuration
Network connection monitoring was initially disabled.

Enabled it using a Sysmon XML configuration containing:

```xml
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <NetworkConnect onmatch="exclude" />
  </EventFiltering>
</Sysmon>
```

Verified that Sysmon reported Network connection as enabled.

## Splunk Query

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| rex field=_raw "<EventID>(?<sysmon_event_id>\d+)</EventID>"
| search sysmon_event_id=3
| rex field=_raw "<Data Name='Image'>(?<process_image>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationIp'>(?<destination_ip>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationPort'>(?<destination_port>[^<]+)</Data>"
| rex field=_raw "<Data Name='Protocol'>(?<protocol>[^<]+)</Data>"
| table _time process_image destination_ip destination_port protocol
| head 15
```

## Testing and Validation
- Enabled Sysmon NetworkConnect monitoring.
- Generated a normal HTTPS connectivity test using `Test-NetConnection`.
- Confirmed the test succeeded.
- Splunk initially returned zero Event ID 3 events before NetworkConnect was enabled.
- After enabling it, Splunk returned 20 events.
- Confirmed that the network connection detail fields appeared in the results.

## Findings
The lab successfully collected Sysmon network connection telemetry and extracted process image, destination IP, destination port, and protocol.

## Limitations
- A network connection is not automatically malicious.
- The test confirms telemetry collection, not malicious activity detection.
- No automated alert or threat-intelligence correlation has been configured.
- The query displays only the first 15 matching events.

## Evidence

Add your Splunk screenshot here:

![Windows Network Connection Monitoring](../windows-network-connection-monitoring.png)

## Status
Sysmon Event ID 3 collection and Splunk field extraction successfully tested.
