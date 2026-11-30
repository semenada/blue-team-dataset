"""Expert overlay for the attack-detection records.

Every `rules` value below is a complete, self-contained detection artifact:
Sigma follows the Sigma spec (logsource/detection/condition/falsepositives/level),
YARA compiles as a standalone rule, SPL is valid Splunk, and network signatures
use Suricata/Snort-compatible syntax. Technique ids/names are canonical ATT&CK.
"""

OVERLAY = {
    "bt-detect-001": {
        "mitre": [("T1110.001", "Password Guessing"), ("T1110.003", "Password Spraying"), ("T1078", "Valid Accounts")],
        "severity": "medium",
        "rules": {
            "sigma": """title: Password Spraying Against Multiple Accounts
id: 5f3c1a2e-8b41-4d6a-9c77-2a1f0e9d4b11
status: test
description: Failed network authentication (logon type 3/10), machine accounts excluded. The spray threshold (distinct users per source per hour) is applied in the SIEM query.
references:
  - https://attack.mitre.org/techniques/T1110/003/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: security
detection:
  selection_failed:
    EventID: 4625
    LogonType:
      - 3
      - 10
  selection_success:
    EventID: 4624
    LogonType:
      - 3
      - 10
  filter_machine_accounts:
    TargetUserName|endswith: '$'
  condition: selection_failed and not filter_machine_accounts
falsepositives:
  - Vulnerability scanners replaying default credentials
  - Stale cached credentials on laptops after a password change
  - NAT or reverse proxy collapsing many users to one source address
level: medium
tags:
  - attack.credential_access
  - attack.t1110.001
  - attack.t1110.003""",
            "splunk": """index=windows sourcetype=WinEventLog:Security EventCode=4625
| eval user=lower(TargetUserName), src=coalesce(SrcIp, IpAddress, SourceNetworkAddress)
| bin _time span=1h
| stats dc(user) as users_failed, count as attempts by _time, src
| where users_failed >= 10
| join type=left src
    [ search index=windows sourcetype=WinEventLog:Security EventCode=4624 LogonType IN (3,10)
      | eval src=coalesce(SrcIp, IpAddress, SourceNetworkAddress) | stats count as successes by src ]
| where successes > 0""",
            "suricata": """alert tcp any any -> $HOME_NET 22 (msg:"SSH authentication brute force (10 failures/60s)"; flow:to_server,established; detection_filter: track by_src, count 10, seconds 60; metadata:attack_target Server, created_until 2026_11_30; classtype:attempted-admin; sid:1000001; rev:2;)""",
        },
        "sections": [
            ("Telemetry and Preconditions", """You need failed-authentication events with the *source address*, not just the username. On Windows that means 4625/4771/4776 with `IpAddress` populated (Kerberos failures do not always carry it); on Linux, `auth.log`/`secure` lines from sshd, sudo and PAM; on the perimeter, VPN/IdP sign-in logs, which are often the only place the real client IP survives NAT.

Two distinctions decide whether this is an incident:
- **Brute force**: one account, many attempts. Expect lockouts (4740) and credential-stuffing lists.
- **Password spray**: one attempt against many accounts. It stays under lockout thresholds by design, so per-user counters never fire; you must count *distinct users per source per hour*.

The 4625 `SubStatus` is the cheapest triage signal: `0xC000006A` means the password was wrong (the account exists), `0xC0000064` means no such user - sustained `0xC0000064` is username enumeration and should be treated as recon, not noise."""),
            ("Tuning and False Positives", """Hard-coded "more than 10 failures in 5 minutes" produces a steady stream of false positives from three sources: vulnerability scanners replaying default credentials, service accounts with stale cached secrets after a password rotation, and NAT/proxy devices that collapse hundreds of users onto one source IP. Baseline the count per source per hour for two weeks before enabling, then alert on deviation (for example P95 x 3) rather than a fixed number.

Suppress the following deliberately: machine accounts (`*$`), loopback and RFC1918 scanners you own, and sources that also produce 4624 for the same accounts within the window (that is usually a working application, not an attacker)."""),
            ("First-Hour Response", """1. Confirm whether any 4624 followed the failures from the same source. A successful logon after a spray is the actual incident; the failures alone are noise.
2. If a session exists: kill it (VPN session termination, `logoff <id>`), reset the credential, and check what the account touched in the next 24h.
3. Block the source at the edge only after confirming it is not your scanner or a partner integration; otherwise you will blind a legitimate feed.
4. If the source is a residential proxy/VPS range, expect the same actor to return from a different address within hours - add the ASN, not just the IP."""),
            ("Limitations", """Per-source counting fails against distributed botnets (one attempt per IP). It also fails when the perimeter does not log the original client IP. In both cases the only reliable signal is the *outcome*: a successful authentication from a never-seen ASN/geo/device for that user. Treat this rule as a low-severity hunting lead, not an incident trigger, unless combined with 4740 or a post-auth anomaly."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1110/001/",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740",
        ],
    },
    "bt-detect-002": {
        "mitre": [("T1021.002", "SMB/Windows Admin Shares"), ("T1569.002", "Service Execution"), ("T1570", "Lateral Tool Transfer")],
        "severity": "high",
        "rules": {
            "sigma": """title: Remote Service Creation Consistent With PsExec
id: 8f0a6c1d-2e63-4c1a-9b0e-3f5d7c9a2b44
status: test
description: A service binary was created outside System32 with a name/path typical of remote execution tooling.
references:
  - https://attack.mitre.org/techniques/T1569/002/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: system
detection:
  selection_event:
    EventID: 7045
  selection_name:
    ServiceName|contains:
      - 'PSEXESVC'
      - 'PAEXESVC'
      - 'PSEXEC'
  selection_path:
    ImagePath|contains:
      - '\\PSEXESVC'
      - '\\Windows\\Temp\\'
      - '\\Users\\Public\\'
      - '\\ProgramData\\'
  filter_system32:
    ImagePath|startswith: 'C:\\Windows\\System32\\'
  condition: selection_event and (selection_name or selection_path) and not filter_system32
falsepositives:
  - Legitimate PsExec/PaExec use by administrators or software deployment
  - Backup and patch agents that install a temporary service from a staging directory
level: high
tags:
  - attack.lateral_movement
  - attack.execution
  - attack.t1021.002
  - attack.t1569.002""",
            "splunk": """index=windows sourcetype=WinEventLog:System EventCode=7045
| eval svc=lower(ServiceName), path=lower(ImagePath)
| where (like(svc,"%psexesvc%") OR like(svc,"%paexesvc%") OR like(path,"%\\temp\\%") OR like(path,"%\\programdata\\%") OR like(path,"%\\users\\public\\%"))
| stats earliest(_time) as first_seen, latest(_time) as last_seen, values(ImagePath) as paths by ComputerName, ServiceName
| convert ctime(first_seen) ctime(last_seen)""",
            "yara": """rule PsExec_Service_Binary
{
    meta:
        description = "PsExec-family service binary (PSEXESVC/PAEXESVC) or its embedded service name"
        author = "blue-team"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1569/002/"
    strings:
        $svc1 = "PSEXESVC" ascii wide nocase
        $svc2 = "PAEXESVC" ascii wide nocase
        $pipe = "\\\\PSEXESVC" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and 2 of ($svc*)
}""",
        },
        "sections": [
            ("Telemetry and Preconditions", """PsExec leaves a layered trace; use several of them because the tool is trivially renamed:
- **7045** (System log) - service installed. `PSEXESVC` is the default, but PaExec, RemCom and Csexec use other names, so score on *path* (Temp, ProgramData, Users\\Public) and on service lifetime in minutes, not on the string.
- **4697** (Security log) - same event, only if "Audit Security System Extension" is enabled. Many estates have 7045 without 4697; do not assume both exist.
- **Sysmon 1** - `PSEXESVC.exe` with `ParentImage: C:\\Windows\\System32\\services.exe` and `User: NT AUTHORITY\\SYSTEM`.
- **Sysmon 17/18** - named pipe `\\PSEXESVC` created and connected. This is the highest-fidelity, lowest-volume signal.
- **5145** - detailed file share access to `\\*\\ADMIN$` requires "Audit Detailed File Share" and is extremely noisy; enable it only during an investigation.

Without Sysmon or EDR you get 7045 and SMB session events (5140), which is enough to detect but not to attribute."""),
            ("Tuning and False Positives", """The false-positive set is real: SCCM, backup agents, monitoring and patch tools all install temporary services. Filter on the binary path and on whether the service was deleted within minutes - legitimate installers usually leave the service registered.

Do not filter by service name alone: `PSEXESVC` renamed to `WinDefendSvc` defeats it. Correlate instead: service installed + SMB session from a workstation + `cmd.exe`/`powershell.exe` as a child of the service process + a 4624 type 3 on the target within 60 seconds. Two of those four together is a strong lead; three is an incident."""),
            ("First-Hour Response", """1. Capture the service binary before it is deleted (`Copy-Item` of ImagePath, plus the 7045 record) - PsExec removes the service on exit.
2. Identify the *source* host from 5140/4624 type 3 or EDR network telemetry, and isolate both ends.
3. Check the compromised account's recent auth (4648, 4624 type 3) - PsExec needs admin rights, so the credential is already stolen.
4. Sweep the estate for the same service name/path and for the named pipe; PsExec is rarely used on a single host."""),
            ("Limitations", """7045 does not exist on Windows editions where the service control manager audit is disabled, and Sysmon must be configured to log pipes. In environments that legitimately use PsExec at scale (many do, despite the risk), this rule's value drops sharply - the discriminator becomes *who* ran it (a workstation admin account authenticating to a server at 03:00), which requires identity context the event does not carry."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1569/002/",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-7045",
            "https://learn.microsoft.com/en-us/sysinternals/downloads/psexec",
        ],
    },
    "bt-detect-003": {
        "mitre": [("T1190", "Exploit Public-Facing Application"), ("T1059", "Command and Scripting Interpreter")],
        "severity": "high",
        "rules": {
            "sigma": """title: Web Request Containing SQL Injection Primitives
id: c1d9e2f4-7a05-4b8c-8d31-6e2f9a0b7c55
status: experimental
description: URI or body parameters carry SQL syntax typical of automated injection tooling.
references:
  - https://attack.mitre.org/techniques/T1190/
author: blue-team
date: 2026/11/30
logsource:
  category: webserver
detection:
  selection_union:
    cs-uri-query|contains:
      - 'union'
      - 'UNION'
  selection_union_select:
    cs-uri-query|contains:
      - 'select'
      - 'SELECT'
  selection_comments:
    cs-uri-query|contains:
      - '/**/'
      - '--'
      - '%23'
  selection_time:
    cs-uri-query|contains:
      - 'sleep('
      - 'benchmark('
      - 'pg_sleep('
      - 'waitfor delay'
  selection_meta:
    cs-uri-query|contains:
      - 'information_schema'
      - 'xp_cmdshell'
      - 'load_file('
  condition: (selection_union and selection_union_select) or selection_comments or selection_time or selection_meta
falsepositives:
  - Search or admin consoles that legitimately submit SQL text
  - Vulnerability scanners on an authorised schedule
  - Product names containing "select" or "union"
level: high
tags:
  - attack.initial_access
  - attack.t1190""",
            "splunk": """index=web sourcetype=access_combined
| eval raw_uri=urldecode(uri_query)
| eval sqli=if(match(raw_uri,"(?i)(union(\\s|/\\*.*?\\*/)+select|\\bselect\\b.*\\bfrom\\b|sleep\\(|benchmark\\(|pg_sleep\\(|information_schema|xp_cmdshell|load_file\\()"),1,0)
| where sqli=1
| stats count as hits, dc(uri_path) as paths, values(uri_path) as sample by src_ip
| where hits >= 3
| sort - hits""",
            "suricata": """alert http any any -> $HOME_NET any (msg:"SQL injection primitives in URI (union select)"; flow:established,to_server; http.uri; content:"union"; nocase; content:"select"; nocase; distance:0; within:40; classtype:web-application-attack; sid:1000002; rev:2;)""",
        },
        "sections": [
            ("Telemetry and Preconditions", """Web server access logs must retain the **query string and body**, which most default formats do not (Common Log Format logs the path only). Enable a format that includes `cs-uri-query`, and make sure the WAF preserves the original payload rather than only the verdict.

Log-only detection sees requests, not outcomes. The high-value correlations are:
- the same client sends injection primitives and then receives 200s from an endpoint that normally returns 200 only for valid IDs;
- a burst of 500s from one client with SQL error text in the response;
- the request is followed by database-side evidence: long-running queries, `xp_cmdshell` execution, or an unusual `EXECUTE AS`.

If the database audit log is available (SQL Server Audit, PostgreSQL `log_statement=all` for a short window), it converts a "possible attempt" into "the statement executed"."""),
            ("Tuning and False Positives", """Keyword matching alone is unreliable in both directions. It misses `/*!50000UNION*/SELECT`, URL-encoded payloads, and blind/time-based injection that never uses the word `select`. It fires on search boxes, CMS admin panels and API clients that legitimately send SQL.

Tune in this order: (1) decode the payload before matching; (2) require two independent primitives, not one keyword; (3) exclude known scanner user-agents and source ranges; (4) score by *endpoint behaviour* (error rate, response size change, latency) rather than by the payload alone."""),
            ("First-Hour Response", """1. Identify the endpoint and parameter; reproduce against a staging copy, never production.
2. Pull the full request history for that client (all paths, all status codes) to see whether the injection succeeded.
3. Check database logs for the statements; if `xp_cmdshell`/`COPY ... PROGRAM`/`lo_import` appears, treat it as host compromise, not just data access.
4. Rotate the application's database credential, and review whether the app account had rights it should not have (DDL, file access, xp_cmdshell)."""),
            ("Limitations", """Most successful SQLi produces no distinctive log line; the request looks like a normal one. Detection therefore depends on the application returning errors or on database auditing being on. Treat absence of alerts as absence of *evidence*, not absence of compromise. Also note the WAF may block the request before it reaches the app - log the WAF verdict separately, or blocked attacks will silently disappear from your dataset."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1190/",
            "https://owasp.org/www-community/attacks/SQL_Injection",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        ],
    },
    "bt-detect-004": {
        "mitre": [("T1486", "Data Encrypted for Impact"), ("T1490", "Inhibit System Recovery"), ("T1489", "Service Stop")],
        "severity": "critical",
        "rules": {
            "sigma": """title: Recovery Inhibition Commands
id: 3b7d5e91-6c24-4f8a-a1d2-9e0c4b8f7a66
status: stable
description: Shadow copies, backup catalog or boot configuration modified or deleted - a near-universal ransomware precursor.
references:
  - https://attack.mitre.org/techniques/T1490/
author: blue-team
date: 2026/11/30
logsource:
  category: process_creation
  product: windows
detection:
  selection_vss:
    CommandLine|contains:
      - 'vssadmin delete shadows'
      - 'vssadmin resize shadowstorage'
      - 'wmic shadowcopy delete'
      - 'Get-WmiObject Win32_ShadowCopy'
  selection_backup:
    CommandLine|contains:
      - 'wbadmin delete catalog'
      - 'wbadmin delete systemstatebackup'
      - 'bcdedit /set {default} recoveryenabled no'
      - 'bcdedit /set {default} bootstatuspolicy ignoreallfailures'
  selection_service:
    CommandLine|contains:
      - 'net stop vss'
      - 'net stop wbengine'
      - 'net stop "SQLSERVERAGENT"'
      - 'sc config vss start= disabled'
  condition: selection_vss or selection_backup or selection_service
falsepositives:
  - Backup software maintenance windows
  - Storage migrations that legitimately resize shadow storage
  - Server decommissioning scripts
level: critical
tags:
  - attack.impact
  - attack.t1490
  - attack.t1489""",
            "splunk": """index=windows (sourcetype=WinEventLog:Security EventCode=4688) OR (sourcetype=WinEventLog:Sysmon EventCode=1)
| eval cl=lower(CommandLine)
| where match(cl,"vssadmin\\s+delete\\s+shadows|wmic\\s+shadowcopy\\s+delete|wbadmin\\s+delete\\s+(catalog|systemstatebackup)|bcdedit\\s+/set.*(recoveryenabled|bootstatuspolicy)|net\\s+stop\\s+(vss|wbengine)")
| stats earliest(_time) as first_seen, values(CommandLine) as cmds by ComputerName, User
| convert ctime(first_seen)""",
            "yara": """rule Ransomware_Recovery_Inhibition_Strings
{
    meta:
        description = "Common ransomware recovery-inhibition and note strings"
        author = "blue-team"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1490/"
    strings:
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "wbadmin delete catalog" ascii wide nocase
        $vss3 = "bcdedit /set" ascii wide nocase
        $note1 = "your files have been encrypted" ascii wide nocase
        $note2 = "readme_decrypt" ascii wide nocase
        $note3 = "how_to_decrypt" ascii wide nocase
        $ext1 = ".encrypted" ascii wide nocase
        $ext2 = ".locked" ascii wide nocase
    condition:
        any of ($vss*) or 2 of ($note*) or 1 of ($ext1, $ext2)
}""",
        },
        "sections": [
            ("Telemetry and Preconditions", """Ransomware is detected late by definition if you wait for file encryption. The reliable early signals are:
- **Recovery inhibition**: `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit /set recoveryenabled no`, service stops for VSS/wbengine. This is the single highest-fidelity precursor and happens minutes before encryption.
- **Canary files**: read-only decoys in every share, opened by a service account; a modification event is a near-zero-FP alarm and works even when endpoint telemetry is missing.
- **Encryption burst**: Sysmon 11 `FileCreate` rate, or 4663 `WriteData` when object-access auditing with a SACL is configured. 4663 for mass encryption is expensive to collect and usually unavailable; plan for it but do not depend on it.
- **Defender/EDR**: 1116/1117 detections and tamper events (5001, 5010) are the last line before impact, not the first."""),
            ("Tuning and False Positives", """Backup agents legitimately delete shadow copies; storage migrations resize shadow storage; server decommissioning stops VSS. The discriminator is context: a backup job runs on schedule under a service account with a matching job id, while an attacker runs it interactively (parent `cmd.exe`/`powershell.exe`, user context of a logged-in admin) outside the backup window.

Do not alert on file-extension changes alone. Legitimate installers rename thousands of files, and synchronized tools (OneDrive, backup) rewrite timestamps. Use the canary plus the recovery-inhibition command; the extension list is a triage aid, not a detector."""),
            ("First-Hour Response", """1. Isolate the host at the network layer, not by shutdown: memory contains the encryption key material and the ransom note; powering off destroys both.
2. Disable the account that ran the command, and check whether it authenticated to other hosts in the last hour (lateral encryption is the norm).
3. Protect the backups: revoke the backup service account's delete rights, verify offline/immutable copies, and check that the attacker has not already reached the backup server.
4. Identify the variant (sample hash, note text, extension) before deciding on recovery - some families have working decryptors.
5. Preserve one infected host untouched for law enforcement and for the ransom-negotiation decision, which is a management/legal call, not a SOC one."""),
            ("Limitations", """The precursor set is behavioural and can be executed by a legitimate administrator. Conversely, ransomware that runs in safe mode or via a signed vulnerable driver may never touch VSS. Canary coverage is only as good as its placement: one canary per share root misses mounted sub-shares and cloud sync folders."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1486/",
            "https://attack.mitre.org/techniques/T1490/",
            "https://www.cisa.gov/stopransomware",
        ],
    },
}
