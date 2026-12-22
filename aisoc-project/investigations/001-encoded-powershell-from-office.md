

# SOC Investigation 001: Encoded PowerShell from Office
AiSOC lab alert and that the available event evidence is limited.
## 1. Investigation Overview

Golden pipeline: encoded PowerShell from Office [e94a5aaf312e]
I found this alert in the AiSOC platform while exploring the alerts dashboard. 
I selected it to understand why the activity was detected as suspicious and how a SOC analyst investigates this type of alert.


## 2. Alert Details
Alert name: Golden pipeline: encoded PowerShell from Office

Alert ID: e94a5aaf312e

Severity: High

Status: Triaged

Detection confidence: 58/100 (Medium)

Risk score: 80

Detection source: CrowdStrike Falcon

Affected user: j.doe

Affected device: WIN-FIN-01

Date and time: 19 December 2026, 14:45:26 UTC

MITRE ATT&CK technique: T1059.001 – PowerShell

Parent process: winword.exe

Child process: powershell.exe

## 3. Why the Alert Is Suspicious

I know Microsoft Word is normally used to create and handle documents.
However, in this alert, Word launches PowerShell with an encoded command. 
This looks suspicious because PowerShell can execute commands, and encoding can make the command less readable and harder to understand.

## 4. Evidence Reviewed

I reviewed the raw event data and found that winword.exe spawned powershell.exe with an encoded command line on the device WIN-FIN-01.

The affected user was j.doe, and the event action was process.create. The event source was CrowdStrike Falcon.

The PowerShell command line was:

powershell.exe -nop -w hidden -enc JABzAD0A  the encoded string is short, and we don't yet know what the complete command was intended to do.

powershell.exe -nop -w hidden -enc JABzAD0A

-nop means PowerShell does not load its profile.

-w hidden requests a hidden window.

-enc indicates an encoded command.

T1059.001 is the MITRE ATT&CK technique for PowerShell.

## 5. Investigation Steps

The raw event data shows that Microsoft Word launched PowerShell on WIN-FIN-01. 
However, the available event does not contain the Word document's filename, file path, download URL or email details.

I wanted to find out where the Word document came from.

I would check email security logs to see whether the user received the document as an email attachment.

I would also check the file name, sender and file hash.

## 6. Findings
1. Microsoft Word (winword.exe) launched PowerShell (powershell.exe).
2. PowerShell was launched with -nop, -w hidden, and -enc options.
3. The activity occurred on WIN-FIN-01 under user j.doe.
4. The event was classified as a high-severity security finding.
5. The available evidence does not identify the Word document's origin or confirm malicious activity.
## 7. Conclusion
From my investigation, I found that Microsoft Word started PowerShell with an encoded command. 
This activity looks suspicious because PowerShell can execute commands and the command was hidden and encoded. 
However, I cannot confirm that it was a malicious activity because I don't have enough evidence. 
I also could not find where the Word document came from.
## 8. Recommended Actions
- Check more endpoint activity in CrowdStrike Falcon.
- Find the name and location of the Word document.
- Check whether the document came from an email attachment or a website download.
- Investigate the full PowerShell command to understand what it was doing.
- Check network activity around the time of the alert.
- If further evidence confirms malicious activity, follow the organisation's incident response process.

## 9. What I Learned
From this investigation, I learned how to read a security alert and understand the raw event data. 
I learned that when Microsoft Word launches PowerShell with an encoded command, it can be suspicious and needs further investigation. 
I also learned that a SOC analyst needs to collect more evidence before deciding whether an activity is malicious or not. 
I understood that not all the information is available in one alert, so we need to check other security logs to get more details.
