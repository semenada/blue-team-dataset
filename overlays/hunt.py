"""Expert overlay for the threat-hunting records."""

OVERLAY = {
    "bt-hunt-001": {
        "mitre": [("T1059.001", "PowerShell"), ("T1027.010", "Command Obfuscation"), ("T1105", "Ingress Tool Transfer")],
        "rules": {
            "sigma": """title: PowerShell With Obfuscation Or Download Primitive
id: 1a7c3e58-4d92-4b06-a83f-5c2e9d1b7f01
status: stable
description: Script block contains encoding, execution-policy bypass or a download cradle.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: powershell
  definition: 'Requires Script Block Logging (EventID 4104)'
detection:
  selection_encoded:
    EventID: 4104
    ScriptBlockText|contains:
      - '-EncodedCommand'
      - ' -enc '
      - 'FromBase64String'
  selection_cradle:
    EventID: 4104
    ScriptBlockText|contains:
      - 'DownloadString'
      - 'DownloadData'
      - 'Invoke-WebRequest'
      - 'Net.WebClient'
      - 'Invoke-Expression'
  selection_bypass:
    EventID: 4104
    ScriptBlockText|contains:
      - 'ExecutionPolicy Bypass'
      - ' -ep bypass'
      - ' -w hidden'
      - ' -nop '
  filter_admin_tools:
    ScriptBlockText|contains:
      - 'Microsoft.PowerShell'
      - 'Import-Module ActiveDirectory'
  condition: (selection_encoded and selection_bypass) or selection_cradle
falsepositives:
  - Software deployment and configuration-management scripts
  - Monitoring agents that download updates over HTTP
level: high
tags:
  - attack.execution
  - attack.defense_evasion
  - attack.t1059.001""",
            "kusto": """DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", "executionpolicy bypass", "downloadstring", "invoke-expression", " -w hidden")
| extend Decoded = iff(ProcessCommandLine has "-enc", base64_decode_tostring(extract(@"-e(?:nc(?:odedcommand)?)?\\s+([A-Za-z0-9+/=]+)", 1, ProcessCommandLine)), "")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine, Decoded
| order by Timestamp desc""",
        },
        "sections": [
            ("Data Requirements", """PowerShell hunting is only as good as the logging you enabled:
- **4104 Script Block Logging** - the actual code, including decoded `-EncodedCommand` payloads. Enable via GPO or `ScriptBlockLogging` registry; without it you see process command lines at best.
- **4103 Module Logging** - pipeline execution, very high volume; use for targeted windows, not continuous collection.
- **4688 + "Include command line in process creation events"** - the fallback when 4104 is off. It gives you the launcher, not the script body.
- **Transcription** - file-based, survives log clearing, but only if the transcript share is monitored.

The first question in any hunt is therefore "is 4104 actually on, and for which hosts?" Coverage is usually partial: servers yes, workstations no, or vice versa."""),
            ("Baseline and Thresholds", """Do not hunt on keywords alone; hunt on **context**. Useful baselines:
- which parent processes normally spawn PowerShell (SCCM agent, monitoring, login scripts), and at what hours;
- how many distinct scripts each host runs per day;
- which hosts ever make outbound HTTP from PowerShell.

A single `DownloadString` from `svchost.exe` at 03:00 is far more interesting than a hundred `-ExecutionPolicy Bypass` hits from your deployment tool. Build the parent-process and hour-of-day baseline first, then subtract it."""),
            ("False Positives and Tuning", """Heavy false-positive sources: SCCM/Intune scripts, monitoring and backup agents, Exchange management scripts, and administrators pasting one-liners. All of them have recognizable parents and signing.

Two practical filters: exclude script blocks whose hash has been seen more than N times in the estate (benign repetition), and require at least two indicators (encoded + hidden window, or cradle + unusual parent). Single-keyword alerts on `IEX` are almost pure noise."""),
            ("Pivots and Next Steps", """When a script block looks malicious:
1. Decode it (`-EncodedCommand` is base64 UTF-16LE, not UTF-8 - a common analysis error).
2. Pivot to the parent process and to the network connection the script made (Sysmon 3/22, proxy logs).
3. Search the extracted URLs/hashes across the estate, not just the host.
4. Check 4103/4688 for what the script executed next - PowerShell is usually a loader, not the payload."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1059/001/",
            "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows",
            "https://www.fireeye.com/blog/threat-research/2016/02/greater_visibilityt.html",
        ],
    },
    "bt-hunt-002": {
        "mitre": [("T1021.001", "Remote Desktop Protocol"), ("T1021.002", "SMB/Windows Admin Shares"), ("T1021.006", "Windows Remote Management"), ("T1550.002", "Pass the Hash")],
        "rules": {
            "sigma": """title: Network Logon From A Workstation To Multiple Servers
id: 9c4b7a12-6e35-4f80-b2d9-3a7e1c5f0d02
status: experimental
description: A network logon from an interactive logon type. The lateral-movement shape (one account, several destinations) is computed by the SIEM query over this selection.
references:
  - https://attack.mitre.org/techniques/T1021/002/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4624
    LogonType: 3
  filter_machine:
    TargetUserName|endswith: '$'
  condition: selection and not filter_machine
falsepositives:
  - Backup, monitoring and vulnerability-scanning service accounts
  - Jump hosts and administration servers used to manage many systems
level: medium
tags:
  - attack.lateral_movement
  - attack.t1021.002""",
            "kusto": """SecurityEvent
| where EventID == 4624 and LogonType == 3
| where TargetUserName !endswith "$"
| summarize Servers = dcount(Computer), Targets = make_set(Computer, 10) by TargetUserName, IpAddress, bin(TimeGenerated, 10m)
| where Servers >= 3
| order by Servers desc""",
        },
        "sections": [
            ("Data Requirements", """Lateral movement is visible in four places, and the hunt should combine them:
- **4624 type 3** (network logon) on the *destination*, with `IpAddress` and `AuthenticationPackage` (NTLM vs Kerberos). NTLM type 3 between servers in a Kerberos environment is itself a finding.
- **4648** (explicit credentials) on the source - runas, PsExec with alternate creds, scheduled tasks.
- **5140/5145** (share access) - needs "Audit File Share"; ADMIN$ and C$ access is the classic PsExec trail.
- **Sysmon 3** (network connect) or EDR - gives you the process that made the connection, which logs alone never do.

Without destination-side 4624 you can still see SMB sessions on the source (net use), but you will miss RDP and WinRM."""),
            ("Baseline and Thresholds", """"One account, many servers, short window" must be calibrated against your admin model. If you have jump hosts, the baseline is: administrators log on to many servers *from* one or two jump hosts. The anomaly is a workstation or a user laptop as the source, or a service account appearing on hosts it never touches.

Useful derived metrics: distinct destination hosts per account per hour; first-seen (account, host) pairs; NTLM share of network logons; logon hour versus the account's normal hours."""),
            ("False Positives and Tuning", """Backup, monitoring, patching and vulnerability scanners legitimately authenticate to hundreds of hosts, usually with a service account and a fixed schedule. Put those accounts in a lookup and suppress them explicitly - do not raise the threshold until the rule is silent, or you will also hide the attacker who moves slowly.

Second common FP: clustered applications and load balancers that authenticate on behalf of users. Those show up as machine accounts or a single service identity, which the `*$` filter and the lookup handle."""),
            ("Pivots and Next Steps", """Once an account looks anomalous:
1. Reconstruct its timeline: 4624 (where), 4648 (with what), 4672 (what privileges), 5140 (what shares).
2. Check the *source* host for the tool that made the connection (Sysmon 1/3).
3. Look for the follow-on action on each destination: service creation, scheduled task, process execution under that account.
4. If NTLM was used, assume credential theft and plan rotation; a pass-the-hash session leaves no 4648 by design."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1021/",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5140",
        ],
    },
    "bt-hunt-003": {
        "mitre": [("T1053.005", "Scheduled Task"), ("T1543.003", "Windows Service"), ("T1547.001", "Registry Run Keys / Startup Folder")],
        "rules": {
            "sigma": """title: Scheduled Task Created With Suspicious Action
id: 2f8d1c64-0b47-4e29-9a13-6d5c8e2b4a03
status: test
description: A scheduled task was registered whose action points to a user-writable path or runs an interpreter.
references:
  - https://attack.mitre.org/techniques/T1053/005/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4698
  selection_action:
    TaskContent|contains:
      - '\\Users\\'
      - '\\ProgramData\\'
      - '\\AppData\\'
      - 'powershell'
      - 'cmd.exe /c'
      - 'wscript'
      - 'mshta'
  filter_microsoft:
    TaskContent|contains: '\\Microsoft\\'
  condition: selection and selection_action and not filter_microsoft
falsepositives:
  - Software updaters that register per-user tasks (Chrome, Edge, Adobe, Teams)
  - Management agents deploying maintenance jobs
level: high
tags:
  - attack.persistence
  - attack.t1053.005""",
            "kusto": """DeviceEvents
| where ActionType == "ScheduledTaskCreated"
| extend Task = tostring(parse_json(AdditionalFields).TaskContent)
| where Task has_any ("\\\\Users\\\\", "\\\\ProgramData\\\\", "powershell", "cmd.exe /c", "mshta", "wscript")
| project Timestamp, DeviceName, AccountName, Task, InitiatingProcessFileName""",
        },
        "sections": [
            ("Data Requirements", """Persistence hunting needs **creation** events, not just execution:
- **4698** (task created) - subcategory *Audit Other Object Access Events*. Verify the policy on your build: a missing policy means silence, not absence of tasks.
- **TaskScheduler operational log, event 106** - registered task, with the action in the event data. Often the easiest source to collect.
- **7045/4697** - service creation (7045 in System, 4697 in Security under *Audit Security System Extension*).
- **Sysmon 12/13/14** - registry keys/values (Run keys, services), or `4657` when *Audit Registry* is enabled.

Note that `EventID 13` is a **Sysmon** id and does not exist in the Security log; queries that mix 7045 and 13 in one index are wrong (a common copy-paste error)."""),
            ("Baseline and Thresholds", """Baseline by *publisher and path*: a task pointing to `C:\\Program Files\\...` signed by a known vendor is normal; the same task pointing to `C:\\Users\\Public\\` is not. Track first-seen task names per host, and the delta in task count per day.

Useful thresholds: a task whose trigger fires every minute or at logon of any user; a task created outside business hours by an account that normally does not create tasks; a task that runs `powershell -enc`."""),
            ("False Positives and Tuning", """Browsers and collaboration tools create per-user updater tasks constantly (Chrome, Edge, Teams, Adobe). They are signed and live in the user profile - exclude by signer and by the exact task path under `\\Microsoft\\Windows\\...`.

Do not filter by task name: attackers reuse `OneDrive Reporting Task` and similar names deliberately. Filter by action path and interpreter instead."""),
            ("Pivots and Next Steps", """1. Extract the task XML and resolve the binary hash.
2. Find who created it (4698 `SubjectUserName`, 106 `UserContext`) and from where (4624 type 3/10).
3. Hunt the same task name and binary hash estate-wide.
4. Check the trigger: logon/every-minute tasks are persistence; one-shot tasks are usually staging."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1053/005/",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698",
            "https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page",
        ],
    },
    "bt-hunt-004": {
        "mitre": [("T1003.001", "LSASS Memory"), ("T1558.003", "Kerberoasting"), ("T1110.002", "Password Cracking"), ("T1555", "Credentials from Password Stores")],
        "rules": {
            "sigma": """title: Kerberoasting - RC4 Service Ticket Request
id: 7d5e2b93-3c18-4a67-8b04-9e1f6c2d5a04
status: stable
description: An RC4 (0x17) service ticket was requested for a non-machine service - the raw material of Kerberoasting. Volume and SPN-diversity thresholds live in the SIEM query.
references:
  - https://attack.mitre.org/techniques/T1558/003/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
  filter_machine:
    ServiceName|endswith: '$'
  filter_krbtgt:
    ServiceName: 'krbtgt'
  condition: selection and not filter_machine and not filter_krbtgt
falsepositives:
  - Legacy applications that still negotiate RC4
  - Linux/Unix hosts using MIT/Heimdal Kerberos with RC4 enabled
level: medium
tags:
  - attack.credential_access
  - attack.t1558.003""",
            "kusto": """SecurityEvent
| where EventID == 4769 and TicketEncryptionType == "0x17"
| where ServiceName !endswith "$" and ServiceName != "krbtgt"
| summarize Tickets = count(), Services = dcount(ServiceName) by TargetUserName, IpAddress, bin(TimeGenerated, 10m)
| where Services >= 5
| order by Services desc""",
        },
        "sections": [
            ("Data Requirements", """Credential-access hunting spans three very different data sets, and you should hunt them separately:
- **Memory access**: Sysmon 10 with `TargetImage` lsass, EDR process-access telemetry.
- **Kerberos abuse**: 4769 (service ticket) with `TicketEncryptionType 0x17` (RC4) and `TicketOptions 0x40810000`, 4768 (TGT) with RC4, 4771 failures. 4769 logging requires "Audit Kerberos Service Ticket Operations" - frequently off.
- **Password stores**: 4656/4663 on `%APPDATA%\\Microsoft\\Protect`, browser credential files, and Sysmon 11/23 file reads by non-browser processes.

Hunting "credential access" with one generic query guarantees garbage; pick the mechanism."""),
            ("Baseline and Thresholds", """For Kerberoasting, the discriminator is *volume and encryption downgrade*: normal users request a handful of service tickets per day, mostly AES; a roasting run requests many distinct SPNs in minutes, usually RC4 (attackers ask for RC4 because it cracks faster).

Establish which accounts and hosts still legitimately use RC4 in your domain. In a modern domain that set should be empty or tiny - which makes `0x17` an unusually clean signal."""),
            ("False Positives and Tuning", """RC4 false positives come from legacy apps and from non-Windows Kerberos clients. Memory-access false positives come from the security stack itself (see the LSASS detection record for the allowlist approach).

Avoid hunting on file names (`mimikatz.exe`), tool strings, or `procdump` alone; every one of those is trivially renamed. Behaviour - who opened LSASS with what rights, who requested which tickets - survives renaming."""),
            ("Pivots and Next Steps", """1. For 4769 bursts: identify the requesting account and host, and check whether that account then authenticated elsewhere (credential use follows theft).
2. For LSASS access: hash and sign the accessing binary; check its parent and network activity.
3. For password-store access: determine whether the process is the legitimate browser/credential manager.
4. Assume any account whose credential was accessible on the host is compromised, and rotate in privilege order."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1558/003/",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768",
        ],
    },
    "bt-hunt-005": {
        "mitre": [("T1685.005", "Clear Windows Event Logs"), ("T1685", "Disable or Modify Tools"), ("T1686", "Disable or Modify System Firewall"), ("T1112", "Modify Registry")],
        "rules": {
            "sigma": """title: Audit Log Cleared Or Event Logging Stopped
id: 5b2f8e07-9a41-4c36-b7d5-1e8c3a6f2b05
status: stable
description: Security/System log cleared, event log service stopped, or audit policy changed outside a maintenance window.
references:
  - https://attack.mitre.org/techniques/T1070/001/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: security
detection:
  selection_cleared:
    EventID:
      - 1102
      - 104
  selection_stopped:
    EventID: 1100
  selection_policy:
    EventID: 4719
  filter_maintenance:
    SubjectUserName|endswith: '$'
  condition: (selection_cleared or selection_stopped or selection_policy) and not filter_maintenance
falsepositives:
  - Administrators clearing logs under a documented procedure
  - Log-rotation or SIEM agent scripts that restart the event log service
level: critical
tags:
  - attack.defense_evasion
  - attack.t1685.005
  - attack.t1685""",
            "kusto": """union
  (SecurityEvent | where EventID in (1102, 4719) | extend Source="Security"),
  (Event | where EventID in (104, 1100) | extend Source="System")
| project TimeGenerated, Computer, EventID, Source, SubjectUserName, Activity
| order by TimeGenerated desc""",
        },
        "sections": [
            ("Data Requirements", """Defence-evasion hunting requires logs that survive the evasion:
- **1102 / 104** - log cleared. If the attacker clears the log, the 1102 is written *after* the clear, so it survives; but everything before it is gone. Forwarding to a SIEM is the only real protection.
- **1100** - event logging service shut down (often the last event before a gap).
- **4719** - audit policy changed; "Audit: Force audit policy subcategory settings" must be enabled or this is bypassed via `auditpol`.
- **4688** with `wevtutil cl`, `auditpol /clear`, `sc stop eventlog`, `net stop winmgmt`.
- **Defender 5001/5010** (real-time protection disabled) and EDR tamper events.
- **4946/4947/4950** - firewall rule added/changed; requires "Audit Filtering Platform Policy Change"."""),
            ("Baseline and Thresholds", """Gaps in log continuity are themselves a detection: a host that normally emits thousands of events per hour and then emits zero for 20 minutes, followed by 1102, is a much stronger signal than the 1102 alone. Build a per-host event-rate baseline and alert on silence.

For policy changes, baseline which GPOs and scripts legitimately modify audit policy (usually none outside change windows) and which accounts run `auditpol`."""),
            ("False Positives and Tuning", """Administrators clearing logs, log-rotation scripts restarting the eventlog service, and EDR updates that temporarily disable a Defender component all produce hits. Require a change ticket reference (host + time window) and suppress by process signer for the rotation scripts.

Do not suppress 1102 wholesale - it is one of the few high-fidelity, low-volume events Windows gives you."""),
            ("Pivots and Next Steps", """1. Find the gap: what was the last event before the clear, and which account/process was active then?
2. Check EDR telemetry for the same window - endpoint agents usually retain what the event log lost.
3. Hunt the actor's other actions in the preceding hour (4624, 4688, service creation), which may still exist on *other* hosts.
4. Treat log clearing as an indicator of an active intruder, not as housekeeping."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1685/005/",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719",
        ],
    },
    "bt-hunt-006": {
        "mitre": [("T1041", "Exfiltration Over C2 Channel"), ("T1567.002", "Exfiltration to Cloud Storage"), ("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol"), ("T1020", "Automated Exfiltration")],
        "rules": {
            "sigma": """title: Exfiltration Tooling Executed
id: 8e6d3f24-7c19-4b58-a0d2-4f3b9e1c6d06
status: test
description: Command lines typical of rclone, MEGAsync, WinSCP scripting or cloud CLI bulk uploads.
references:
  - https://attack.mitre.org/techniques/T1567/002/
author: blue-team
date: 2026/11/30
logsource:
  category: process_creation
  product: windows
detection:
  selection_rclone:
    Image|endswith: '\\rclone.exe'
  selection_args:
    CommandLine|contains:
      - 'copy '
      - 'sync '
      - '--transfers'
      - 'megacmd'
      - 'megasync'
      - 'aws s3 cp'
      - 'aws s3 sync'
      - 'gsutil cp'
      - 'azcopy copy'
  selection_archive:
    CommandLine|contains|all:
      - 'Compress-Archive'
      - '-Path'
  condition: selection_rclone or (selection_args and not selection_archive)
falsepositives:
  - Legitimate backup and sync jobs using rclone or cloud CLIs
  - Developer workflows uploading build artifacts
level: high
tags:
  - attack.exfiltration
  - attack.t1567.002""",
            "splunk": """index=proxy sourcetype=proxy:json
| bin _time span=1h
| stats sum(bytes_out) as out_bytes, dc(dest) as destinations by _time, src_ip
| eventstats avg(out_bytes) as avg_out, stdev(out_bytes) as sd_out by src_ip
| where out_bytes > (avg_out + 3*sd_out) AND out_bytes > 100000000
| sort - out_bytes""",
        },
        "sections": [
            ("Data Requirements", """Exfiltration needs **volume** data, not event data. Sources that matter:
- Proxy/secure web gateway logs with request and response bytes per destination.
- NetFlow/IPFIX or Zeek `conn.log` for egress volume and long-lived connections.
- Cloud audit: M365 Unified Audit (`FileDownloaded`, `FileSyncDownloadedFull`), CloudTrail (`GetObject`), Google Workspace.
- DLP alerts - they are late but they name the data class.
- Endpoint: Sysmon 3, EDR network events, archive creation (Sysmon 11 for `.zip`/`.7z` in temp).

Internal-to-internal volume is rarely exfiltration; the hunt should focus on **egress to rare destinations** (new ASN, new country, personal cloud storage)."""),
            ("Baseline and Thresholds", """Per-host egress baselines beat global thresholds: a build server legitimately uploads gigabytes, a reception PC does not. Compute daily outbound bytes per host and per destination ASN, then alert on:
- a host exceeding its own 99th percentile by 3x;
- first-ever connection to a cloud-storage ASN;
- sustained upload where download is near zero (one-way flow).

For cloud storage, the signal is usually *many small file reads* (the enumeration) followed by a burst of downloads, not one large transfer."""),
            ("False Positives and Tuning", """Backups, OS/application updates, OneDrive/SharePoint sync, video calls, and developer uploads dominate egress volume. Exclude by destination category (known CDN, update endpoints, corporate cloud tenant) rather than by raw byte count.

Second FP source: security tools uploading samples to sandboxes. Those go to known vendor ranges and are often triggered by the same host you are investigating."""),
            ("Pivots and Next Steps", """1. Confirm the destination: ASN, registration date, category. Personal cloud storage or a VPS is a finding; a CDN is not.
2. Identify the process that generated the traffic (EDR network events, proxy user-agent).
3. Check the data side: which files were read/archived in the hours before the upload.
4. Quantify bytes and file count - that number drives breach notification, so capture it before containment changes the picture."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1041/",
            "https://attack.mitre.org/techniques/T1567/002/",
            "https://learn.microsoft.com/en-us/purview/audit-log-activities",
        ],
    },
}