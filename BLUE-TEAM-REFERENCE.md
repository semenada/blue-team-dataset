# Blue team reference

Generated from `blue-team-dataset.json`. Every section below is the assistant answer of one record, verbatim.

## Contents

**Attack patterns and detection**

- [bt-detect-001 - Brute Force Authentication Attack](#bt-detect-001)
- [bt-detect-002 - Lateral Movement via PsExec](#bt-detect-002)
- [bt-detect-003 - SQL Injection Attack](#bt-detect-003)
- [bt-detect-004 - Ransomware File Encryption Activity](#bt-detect-004)
- [bt-detect-005 - Credential Dumping via Mimikatz](#bt-detect-005)
- [bt-detect-006 - Data Exfiltration via DNS Tunneling](#bt-detect-006)
- [bt-detect-007 - Privilege Escalation via Windows Service Exploitation](#bt-detect-007)
- [bt-detect-008 - Cross-Site Scripting (XSS) Attack](#bt-detect-008)
- [bt-detect-009 - Command Injection Attack](#bt-detect-009)
- [bt-detect-010 - Network Scanning and Reconnaissance](#bt-detect-010)

**Threat hunting**

- [bt-hunt-001 - Suspicious PowerShell Execution](#bt-hunt-001)
- [bt-hunt-002 - Lateral Movement Detection](#bt-hunt-002)
- [bt-hunt-003 - Persistence Mechanism Detection](#bt-hunt-003)
- [bt-hunt-004 - Credential Access Detection](#bt-hunt-004)
- [bt-hunt-005 - Defense Evasion Detection](#bt-hunt-005)
- [bt-hunt-006 - Exfiltration Detection](#bt-hunt-006)

**Incident response**

- [bt-ir-001 - Ransomware Incident Response](#bt-ir-001)
- [bt-ir-002 - Phishing Incident Response](#bt-ir-002)
- [bt-ir-003 - Data Breach Incident Response](#bt-ir-003)

**Log analysis**

- [bt-log-001 - Windows Security Event Log Analysis](#bt-log-001)
- [bt-log-002 - Linux Authentication Log Analysis](#bt-log-002)
- [bt-log-003 - Web Server Log Analysis](#bt-log-003)
- [bt-log-004 - Firewall Log Analysis](#bt-log-004)

**Hardening**

- [bt-harden-001 - Windows Server Hardening](#bt-harden-001)
- [bt-harden-002 - Linux Server Hardening](#bt-harden-002)
- [bt-harden-003 - Web Application Hardening](#bt-harden-003)

**Worked scenarios**

- [bt-scenario-001 - Microsoft Exchange Server Vulnerabilities - Detection and Response (2021)](#bt-scenario-001)
- [bt-scenario-002 - SolarWinds Threat Hunting Campaign (2020-2021)](#bt-scenario-002)
- [bt-scenario-003 - A SOC analyst detects and responds to an active ransomware attack in progress.](#bt-scenario-003)
- [bt-scenario-004 - How to set up a Security Operations Center (SOC)?](#bt-scenario-004)

---

# Attack patterns and detection

<a id="bt-detect-001"></a>

## bt-detect-001 - Brute Force Authentication Attack

*severity: medium | ATT&CK: T1110.001, T1110.003, T1078*

## Brute Force Authentication Attack

**MITRE ATT&CK:** T1110.001 - Password Guessing; T1110.003 - Password Spraying; T1078 - Valid Accounts

### How the Attack Works

Use Hydra, Medusa, or custom scripts to try thousands of password combinations against login endpoints. Target SSH, RDP, FTP, web logins. Use credential lists from data breaches. Rotate source IPs to avoid rate limiting.

### How to Detect

Monitor for multiple failed authentication attempts from same source. Threshold: >10 failures in 5 minutes. Watch for distributed brute force from botnets.

### Log Analysis

#### Windows Event Logs

Event ID 4625 (failed logon) - Filter by SourceNetworkAddress, count by IpAddress. Event ID 4771 (Kerberos pre-auth failed). Event ID 4776 (NTLM auth failed).

#### Linux Logs

```bash
cat /var/log/auth.log | grep 'Failed password' | awk '{print $11}' | sort | uniq -c | sort -rn. cat /var/log/secure | grep 'authentication failure'.
```

#### Web Server Logs

cat access.log | grep 'POST /login' | grep '401' | awk '{print $1}' | sort | uniq -c | sort -rn. Count 401 responses per IP.

#### Firewall Logs

grep 'DENY.*22' firewall.log | awk '{print $3}' | sort | uniq -c | sort -rn. Look for repeated connection attempts to auth ports.

### Detection Rules

**Sigma**

```yaml
title: Password Spraying Against Multiple Accounts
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
  - attack.t1110.003
```

**Splunk**

```kusto
index=windows sourcetype=WinEventLog:Security EventCode=4625
| eval user=lower(TargetUserName), src=coalesce(SrcIp, IpAddress, SourceNetworkAddress)
| bin _time span=1h
| stats dc(user) as users_failed, count as attempts by _time, src
| where users_failed >= 10
| join type=left src
    [ search index=windows sourcetype=WinEventLog:Security EventCode=4624 LogonType IN (3,10)
      | eval src=coalesce(SrcIp, IpAddress, SourceNetworkAddress) | stats count as successes by src ]
| where successes > 0
```

**Suricata**

```snort
alert tcp any any -> $HOME_NET 22 (msg:"SSH authentication brute force (10 failures/60s)"; flow:to_server,established; detection_filter: track by_src, count 10, seconds 60; metadata:attack_target Server, created_until 2026_11_30; classtype:attempted-admin; sid:1000001; rev:2;)
```


### Defense Steps

- Implement account lockout policies (5 attempts, 30 min lockout)
- Enable multi-factor authentication (MFA) on all accounts
- Deploy fail2ban or similar IP blocking
- Use CAPTCHA after 3 failed attempts
- Implement geo-blocking for unexpected regions
- Use certificate-based authentication where possible
- Monitor and alert on brute force patterns
- Implement rate limiting on login endpoints
- Use passwordless authentication (FIDO2/WebAuthn)
- Regular password audits and breach checks

### Telemetry and Preconditions

You need failed-authentication events with the *source address*, not just the username. On Windows that means 4625/4771/4776 with `IpAddress` populated (Kerberos failures do not always carry it); on Linux, `auth.log`/`secure` lines from sshd, sudo and PAM; on the perimeter, VPN/IdP sign-in logs, which are often the only place the real client IP survives NAT.

Two distinctions decide whether this is an incident:
- **Brute force**: one account, many attempts. Expect lockouts (4740) and credential-stuffing lists.
- **Password spray**: one attempt against many accounts. It stays under lockout thresholds by design, so per-user counters never fire; you must count *distinct users per source per hour*.

The 4625 `SubStatus` is the cheapest triage signal: `0xC000006A` means the password was wrong (the account exists), `0xC0000064` means no such user - sustained `0xC0000064` is username enumeration and should be treated as recon, not noise.

### Tuning and False Positives

Hard-coded "more than 10 failures in 5 minutes" produces a steady stream of false positives from three sources: vulnerability scanners replaying default credentials, service accounts with stale cached secrets after a password rotation, and NAT/proxy devices that collapse hundreds of users onto one source IP. Baseline the count per source per hour for two weeks before enabling, then alert on deviation (for example P95 x 3) rather than a fixed number.

Suppress the following deliberately: machine accounts (`*$`), loopback and RFC1918 scanners you own, and sources that also produce 4624 for the same accounts within the window (that is usually a working application, not an attacker).

### First-Hour Response

1. Confirm whether any 4624 followed the failures from the same source. A successful logon after a spray is the actual incident; the failures alone are noise.
2. If a session exists: kill it (VPN session termination, `logoff <id>`), reset the credential, and check what the account touched in the next 24h.
3. Block the source at the edge only after confirming it is not your scanner or a partner integration; otherwise you will blind a legitimate feed.
4. If the source is a residential proxy/VPS range, expect the same actor to return from a different address within hours - add the ASN, not just the IP.

### Limitations

Per-source counting fails against distributed botnets (one attempt per IP). It also fails when the perimeter does not log the original client IP. In both cases the only reliable signal is the *outcome*: a successful authentication from a never-seen ASN/geo/device for that user. Treat this rule as a low-severity hunting lead, not an incident trigger, unless combined with 4740 or a post-auth anomaly.

### References

- https://attack.mitre.org/techniques/T1110/001/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740

<a id="bt-detect-002"></a>

## bt-detect-002 - Lateral Movement via PsExec

*severity: high | ATT&CK: T1021.002, T1569.002, T1570*

## Lateral Movement via PsExec

**MITRE ATT&CK:** T1021.002 - SMB/Windows Admin Shares; T1569.002 - Service Execution; T1570 - Lateral Tool Transfer

### How the Attack Works

Use PsExec to execute commands on remote Windows systems. Requires admin credentials. PsExec creates a Windows service on target, executes command, returns output. Common for post-exploitation lateral movement.

### How to Detect

Monitor for new service creation (Event ID 7045). Watch for PSEXESVC named pipe connections. Detect SMB connections followed by service creation. Monitor for cmd.exe/powershell.exe spawned by services.exe with unusual parents.

### Log Analysis

#### Windows Event Logs

Event ID 7045 (service installed) - Filter by ServiceName containing 'PSEXE'. Event ID 4624 Type 3 (network logon). Event ID 5145 (network share access). Sysmon Event ID 1 (process creation) with ParentImage services.exe.

#### Network Logs

SMB connections on port 445 followed by named pipe access \\*\pipe\PSEXESVC. Monitor for DCERPC traffic to port 135 followed by SMB.

#### SIEM Query

```spl
index=windows (EventCode=7045 ServiceName=*PSEX*) OR (EventCode=4624 LogonType=3) | stats count by ComputerName, SubjectUserName
```

### Detection Rules

**Sigma**

```yaml
title: Remote Service Creation Consistent With PsExec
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
      - '\PSEXESVC'
      - '\Windows\Temp\'
      - '\Users\Public\'
      - '\ProgramData\'
  filter_system32:
    ImagePath|startswith: 'C:\Windows\System32\'
  condition: selection_event and (selection_name or selection_path) and not filter_system32
falsepositives:
  - Legitimate PsExec/PaExec use by administrators or software deployment
  - Backup and patch agents that install a temporary service from a staging directory
level: high
tags:
  - attack.lateral_movement
  - attack.execution
  - attack.t1021.002
  - attack.t1569.002
```

**Splunk**

```kusto
index=windows sourcetype=WinEventLog:System EventCode=7045
| eval svc=lower(ServiceName), path=lower(ImagePath)
| where (like(svc,"%psexesvc%") OR like(svc,"%paexesvc%") OR like(path,"%\temp\%") OR like(path,"%\programdata\%") OR like(path,"%\users\public\%"))
| stats earliest(_time) as first_seen, latest(_time) as last_seen, values(ImagePath) as paths by ComputerName, ServiceName
| convert ctime(first_seen) ctime(last_seen)
```

**Yara**

```yara
rule PsExec_Service_Binary
{
    meta:
        description = "PsExec-family service binary (PSEXESVC/PAEXESVC) or its embedded service name"
        author = "blue-team"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1569/002/"
    strings:
        $svc1 = "PSEXESVC" ascii wide nocase
        $svc2 = "PAEXESVC" ascii wide nocase
        $pipe = "\\PSEXESVC" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and 2 of ($svc*)
}
```


### Defense Steps

- Implement privileged access workstations (PAW)
- Restrict admin credential usage to specific systems
- Enable PowerShell logging (Module, ScriptBlock, Transcription)
- Deploy EDR with lateral movement detection
- Implement network segmentation between user and server VLANs
- Monitor for new service creation events
- Restrict SMB access between workstations
- Use Windows Defender Application Control (WDAC)
- Implement just-in-time (JIT) admin access
- Regular credential rotation for admin accounts

### Telemetry and Preconditions

PsExec leaves a layered trace; use several of them because the tool is trivially renamed:
- **7045** (System log) - service installed. `PSEXESVC` is the default, but PaExec, RemCom and Csexec use other names, so score on *path* (Temp, ProgramData, Users\Public) and on service lifetime in minutes, not on the string.
- **4697** (Security log) - same event, only if "Audit Security System Extension" is enabled. Many estates have 7045 without 4697; do not assume both exist.
- **Sysmon 1** - `PSEXESVC.exe` with `ParentImage: C:\Windows\System32\services.exe` and `User: NT AUTHORITY\SYSTEM`.
- **Sysmon 17/18** - named pipe `\PSEXESVC` created and connected. This is the highest-fidelity, lowest-volume signal.
- **5145** - detailed file share access to `\*\ADMIN$` requires "Audit Detailed File Share" and is extremely noisy; enable it only during an investigation.

Without Sysmon or EDR you get 7045 and SMB session events (5140), which is enough to detect but not to attribute.

### Tuning and False Positives

The false-positive set is real: SCCM, backup agents, monitoring and patch tools all install temporary services. Filter on the binary path and on whether the service was deleted within minutes - legitimate installers usually leave the service registered.

Do not filter by service name alone: `PSEXESVC` renamed to `WinDefendSvc` defeats it. Correlate instead: service installed + SMB session from a workstation + `cmd.exe`/`powershell.exe` as a child of the service process + a 4624 type 3 on the target within 60 seconds. Two of those four together is a strong lead; three is an incident.

### First-Hour Response

1. Capture the service binary before it is deleted (`Copy-Item` of ImagePath, plus the 7045 record) - PsExec removes the service on exit.
2. Identify the *source* host from 5140/4624 type 3 or EDR network telemetry, and isolate both ends.
3. Check the compromised account's recent auth (4648, 4624 type 3) - PsExec needs admin rights, so the credential is already stolen.
4. Sweep the estate for the same service name/path and for the named pipe; PsExec is rarely used on a single host.

### Limitations

7045 does not exist on Windows editions where the service control manager audit is disabled, and Sysmon must be configured to log pipes. In environments that legitimately use PsExec at scale (many do, despite the risk), this rule's value drops sharply - the discriminator becomes *who* ran it (a workstation admin account authenticating to a server at 03:00), which requires identity context the event does not carry.

### References

- https://attack.mitre.org/techniques/T1569/002/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-7045
- https://learn.microsoft.com/en-us/sysinternals/downloads/psexec

<a id="bt-detect-003"></a>

## bt-detect-003 - SQL Injection Attack

*severity: high | ATT&CK: T1190, T1059*

## SQL Injection Attack

**MITRE ATT&CK:** T1190 - Exploit Public-Facing Application; T1059 - Command and Scripting Interpreter

### How the Attack Works

Inject SQL code through user input fields. Use UNION-based, blind boolean, time-based, or error-based techniques. Tools: sqlmap, Havij, manual testing. Target login forms, search fields, URL parameters.

### How to Detect

Monitor web application logs for SQL keywords in input. Watch for 500 errors with SQL error messages. Detect unusual database query patterns. Monitor for information_schema queries.

### Log Analysis

#### Web Server Logs

grep -iE '(union|select|insert|update|delete|drop|exec|concat|char|0x)' access.log. grep '500' access.log | grep -i 'sql\|mysql\|oracle\|syntax'. Look for encoded SQL payloads.

#### WAF Logs

grep 'SQL Injection' waf.log | awk '{print $1}' | sort | uniq -c | sort -rn. Check blocked requests with SQL keywords.

#### Database Logs

Enable query logging. Look for SELECT FROM information_schema. Look for UNION SELECT queries. Monitor for database enumeration attempts.

#### SIEM Query

```spl
index=web (status=500 AND (uri=*union* OR uri=*select* OR uri=*drop*)) OR (waf_action=block AND waf_rule=*sqli*)
```

### Detection Rules

**Sigma**

```yaml
title: Web Request Containing SQL Injection Primitives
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
  - attack.t1190
```

**Splunk**

```kusto
index=web sourcetype=access_combined
| eval raw_uri=urldecode(uri_query)
| eval sqli=if(match(raw_uri,"(?i)(union(\s|/\*.*?\*/)+select|\bselect\b.*\bfrom\b|sleep\(|benchmark\(|pg_sleep\(|information_schema|xp_cmdshell|load_file\()"),1,0)
| where sqli=1
| stats count as hits, dc(uri_path) as paths, values(uri_path) as sample by src_ip
| where hits >= 3
| sort - hits
```

**Suricata**

```snort
alert http any any -> $HOME_NET any (msg:"SQL injection primitives in URI (union select)"; flow:established,to_server; http.uri; content:"union"; nocase; content:"select"; nocase; distance:0; within:40; classtype:web-application-attack; sid:1000002; rev:2;)
```


### Defense Steps

- Use parameterized queries / prepared statements for ALL database calls
- Implement input validation and whitelisting
- Deploy Web Application Firewall (WAF) with SQL injection rules
- Use ORM frameworks instead of raw SQL
- Apply principle of least privilege to database accounts
- Disable verbose error messages in production
- Implement rate limiting on database-intensive endpoints
- Regular security testing with sqlmap and manual testing
- Enable database query logging and monitoring
- Use stored procedures with parameterized inputs

### Telemetry and Preconditions

Web server access logs must retain the **query string and body**, which most default formats do not (Common Log Format logs the path only). Enable a format that includes `cs-uri-query`, and make sure the WAF preserves the original payload rather than only the verdict.

Log-only detection sees requests, not outcomes. The high-value correlations are:
- the same client sends injection primitives and then receives 200s from an endpoint that normally returns 200 only for valid IDs;
- a burst of 500s from one client with SQL error text in the response;
- the request is followed by database-side evidence: long-running queries, `xp_cmdshell` execution, or an unusual `EXECUTE AS`.

If the database audit log is available (SQL Server Audit, PostgreSQL `log_statement=all` for a short window), it converts a "possible attempt" into "the statement executed".

### Tuning and False Positives

Keyword matching alone is unreliable in both directions. It misses `/*!50000UNION*/SELECT`, URL-encoded payloads, and blind/time-based injection that never uses the word `select`. It fires on search boxes, CMS admin panels and API clients that legitimately send SQL.

Tune in this order: (1) decode the payload before matching; (2) require two independent primitives, not one keyword; (3) exclude known scanner user-agents and source ranges; (4) score by *endpoint behaviour* (error rate, response size change, latency) rather than by the payload alone.

### First-Hour Response

1. Identify the endpoint and parameter; reproduce against a staging copy, never production.
2. Pull the full request history for that client (all paths, all status codes) to see whether the injection succeeded.
3. Check database logs for the statements; if `xp_cmdshell`/`COPY ... PROGRAM`/`lo_import` appears, treat it as host compromise, not just data access.
4. Rotate the application's database credential, and review whether the app account had rights it should not have (DDL, file access, xp_cmdshell).

### Limitations

Most successful SQLi produces no distinctive log line; the request looks like a normal one. Detection therefore depends on the application returning errors or on database auditing being on. Treat absence of alerts as absence of *evidence*, not absence of compromise. Also note the WAF may block the request before it reaches the app - log the WAF verdict separately, or blocked attacks will silently disappear from your dataset.

### References

- https://attack.mitre.org/techniques/T1190/
- https://owasp.org/www-community/attacks/SQL_Injection
- https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html

<a id="bt-detect-004"></a>

## bt-detect-004 - Ransomware File Encryption Activity

*severity: critical | ATT&CK: T1486, T1490, T1489*

## Ransomware File Encryption Activity

**MITRE ATT&CK:** T1486 - Data Encrypted for Impact; T1490 - Inhibit System Recovery; T1489 - Service Stop

### How the Attack Works

Deploy ransomware payload via phishing, RDP compromise, or exploit. Encrypt files using AES-256 + RSA-2048. Delete shadow copies. Modify MBR. Display ransom note. Exfiltrate data before encryption (double extortion).

### How to Detect

Monitor for mass file rename operations. Watch for vssadmin delete shadows commands. Detect high CPU/disk usage. Monitor for .encrypted/.locked file extensions. Watch for ransom note file creation.

### Log Analysis

#### Windows Event Logs

Event ID 4663 (file access) - High volume of file modifications. Event ID 7045 (service creation for persistence). Sysmon Event ID 11 (file creation) with ransom extensions. PowerShell logs for vssadmin commands.

#### File System

Monitor for mass file extension changes. Watch for README_DECRYPT.txt creation. Detect high file I/O rates. Monitor recycle bin for shadow copy deletion.

#### Network Logs

Look for data exfiltration before encryption. Monitor for C2 communication. Watch for large outbound data transfers.

#### SIEM Query

```spl
index=windows (EventCode=4663 AND ObjectName=*.* AND AccessMask=0x2) | bucket _time span=1m | stats count by ComputerName | where count > 100
```

### Detection Rules

**Sigma**

```yaml
title: Recovery Inhibition Commands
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
  - attack.t1489
```

**Splunk**

```kusto
index=windows (sourcetype=WinEventLog:Security EventCode=4688) OR (sourcetype=WinEventLog:Sysmon EventCode=1)
| eval cl=lower(CommandLine)
| where match(cl,"vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+(catalog|systemstatebackup)|bcdedit\s+/set.*(recoveryenabled|bootstatuspolicy)|net\s+stop\s+(vss|wbengine)")
| stats earliest(_time) as first_seen, values(CommandLine) as cmds by ComputerName, User
| convert ctime(first_seen)
```

**Yara**

```yara
rule Ransomware_Recovery_Inhibition_Strings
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
}
```


### Defense Steps

- Maintain offline/air-gapped backups tested regularly
- Implement network segmentation (IT/OT, user/server)
- Deploy EDR with ransomware behavior detection
- Disable macros in Office documents via Group Policy
- Enable Controlled Folder Access in Windows Defender
- Implement application allowlisting
- Patch all systems within 48 hours for critical vulns
- Enable PowerShell logging and constrain language mode
- Block SMBv1 and restrict lateral movement
- Implement email security gateway with sandboxing
- Regular disaster recovery testing
- Incident response plan with ransomware-specific playbook

### Telemetry and Preconditions

Ransomware is detected late by definition if you wait for file encryption. The reliable early signals are:
- **Recovery inhibition**: `vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit /set recoveryenabled no`, service stops for VSS/wbengine. This is the single highest-fidelity precursor and happens minutes before encryption.
- **Canary files**: read-only decoys in every share, opened by a service account; a modification event is a near-zero-FP alarm and works even when endpoint telemetry is missing.
- **Encryption burst**: Sysmon 11 `FileCreate` rate, or 4663 `WriteData` when object-access auditing with a SACL is configured. 4663 for mass encryption is expensive to collect and usually unavailable; plan for it but do not depend on it.
- **Defender/EDR**: 1116/1117 detections and tamper events (5001, 5010) are the last line before impact, not the first.

### Tuning and False Positives

Backup agents legitimately delete shadow copies; storage migrations resize shadow storage; server decommissioning stops VSS. The discriminator is context: a backup job runs on schedule under a service account with a matching job id, while an attacker runs it interactively (parent `cmd.exe`/`powershell.exe`, user context of a logged-in admin) outside the backup window.

Do not alert on file-extension changes alone. Legitimate installers rename thousands of files, and synchronized tools (OneDrive, backup) rewrite timestamps. Use the canary plus the recovery-inhibition command; the extension list is a triage aid, not a detector.

### First-Hour Response

1. Isolate the host at the network layer, not by shutdown: memory contains the encryption key material and the ransom note; powering off destroys both.
2. Disable the account that ran the command, and check whether it authenticated to other hosts in the last hour (lateral encryption is the norm).
3. Protect the backups: revoke the backup service account's delete rights, verify offline/immutable copies, and check that the attacker has not already reached the backup server.
4. Identify the variant (sample hash, note text, extension) before deciding on recovery - some families have working decryptors.
5. Preserve one infected host untouched for law enforcement and for the ransom-negotiation decision, which is a management/legal call, not a SOC one.

### Limitations

The precursor set is behavioural and can be executed by a legitimate administrator. Conversely, ransomware that runs in safe mode or via a signed vulnerable driver may never touch VSS. Canary coverage is only as good as its placement: one canary per share root misses mounted sub-shares and cloud sync folders.

### References

- https://attack.mitre.org/techniques/T1486/
- https://attack.mitre.org/techniques/T1490/
- https://www.cisa.gov/stopransomware

<a id="bt-detect-005"></a>

## bt-detect-005 - Credential Dumping via Mimikatz

*severity: critical | ATT&CK: T1003.001, T1003, T1134*

## Credential Dumping via Mimikatz

**MITRE ATT&CK:** T1003.001 - LSASS Memory; T1003 - OS Credential Dumping; T1134 - Access Token Manipulation

### How the Attack Works

Execute Mimikatz to extract credentials from LSASS memory. Commands: privilege::debug, sekurlsa::logonpasswords, lsadump::sam. Use for pass-the-hash, pass-the-ticket, golden ticket attacks.

### How to Detect

Monitor for access to LSASS process. Watch for Event ID 4673 (privileged service called). Detect Mimikatz-specific strings in memory. Monitor for suspicious DLLs loaded into LSASS.

### Log Analysis

#### Windows Event Logs

Sysmon Event ID 10 (ProcessAccess) - TargetImage lsass.exe with GrantedAccess 0x1010. Event ID 4673 (SensSvc privilege). Event ID 4688 (process creation) for mimikatz.exe.

#### EDR Logs

Monitor for LSASS memory access. Watch for known Mimikatz DLL names. Detect credential dumping API calls (MiniDumpWriteDump, ReadProcessMemory).

#### SIEM Query

```spl
index=sysmon EventCode=10 TargetImage=*lsass.exe GrantedAccess=0x1010 | stats count by SourceImage | where count > 1
```

### Detection Rules

**Sigma**

```yaml
title: Suspicious LSASS Process Access
id: 6e2a9c47-1b83-4d05-8f7e-0c3a5d9b2e77
status: stable
description: A non-security product opened LSASS with memory-read rights, or via a debug-helper call trace.
references:
  - https://attack.mitre.org/techniques/T1003/001/
author: blue-team
date: 2026/11/30
logsource:
  category: process_access
  product: windows
detection:
  selection_target:
    TargetImage|endswith: '\lsass.exe'
  selection_access:
    GrantedAccess:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1fffff'
  selection_calltrace:
    CallTrace|contains:
      - 'dbgcore.dll'
      - 'dbghelp.dll'
  filter_known:
    SourceImage|endswith:
      - '\MsMpEng.exe'
      - '\csrss.exe'
      - '\wininit.exe'
      - '\wmiprvse.exe'
  condition: selection_target and (selection_access or selection_calltrace) and not filter_known
falsepositives:
  - Endpoint protection and EDR sensor performing memory scanning
  - Backup and monitoring agents with credential-access features
  - Sysinternals ProcDump used by an administrator
level: critical
tags:
  - attack.credential_access
  - attack.t1003.001
```

**Splunk**

```kusto
index=sysmon EventCode=10 TargetImage=*\\lsass.exe
| eval access=lower(GrantedAccess)
| where access IN ("0x1010","0x1410","0x1438","0x143a","0x1fffff") OR match(CallTrace,"dbg(core|help)\.dll")
| stats count min(_time) as first_seen by Computer, SourceImage, GrantedAccess, CallTrace
| convert ctime(first_seen)
| sort - count
```

**Yara**

```yara
rule Credential_Dumping_Tool_Markers
{
    meta:
        description = "Strings and imports typical of Mimikatz and its derivatives"
        author = "blue-team"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1003/001/"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "privilege::debug" ascii wide nocase
        $s3 = "lsadump::sam" ascii wide nocase
        $s4 = "kerberos::golden" ascii wide nocase
        $s5 = "dpapi::masterkey" ascii wide nocase
        $s6 = "mimidrv" ascii wide nocase
        $s7 = "ERROR kuhl_m_sekurlsa" ascii wide
    condition:
        2 of them
}
```


### Defense Steps

- Enable LSA Protection (RunAsPPL) via Group Policy
- Implement Credential Guard on Windows 10/Server 2016+
- Restrict debug privileges to specific admin accounts
- Deploy EDR with credential dumping detection
- Monitor LSASS process access events
- Implement privileged access workstations (PAW)
- Use Protected Users security group for admin accounts
- Regular credential rotation for all privileged accounts
- Implement tiered administration model
- Disable NTLM where possible, enforce Kerberos

### Telemetry and Preconditions

Detection lives at the **process-access** layer: Sysmon 10 (or EDR equivalent) with `TargetImage` ending in `lsass.exe`, plus `GrantedAccess` and `CallTrace`. The classic masks are `0x1010` (query-limited info + VM read) and `0x1410`/`0x1438`/`0x143a`; `CallTrace` containing `dbgcore.dll`/`dbghelp.dll` indicates a debugger-style read of the process.

Security log 4656/4663 with `ObjectType: Process` and `ProcessName: lsass.exe` works only when object-access auditing with a SACL on LSASS is configured - it is off by default and produces heavy volume. 4673 ("privileged service called") is not a memory-read signal; do not use it as the primary detector.

Preconditions matter more than thresholds here: without Sysmon 10 or EDR, you are blind to the technique until credentials are already used elsewhere.

### Tuning and False Positives

The permanent false-positive set is the security stack itself: Defender (`MsMpEng.exe`), EDR sensors, backup agents with credential features, and administrators running ProcDump. Maintain an explicit allowlist keyed by **signed binary + path**, not by name, and review it quarterly - attackers name binaries `MsMpEng.exe` precisely because analysts allowlist by name.

Everything else that opens LSASS with read rights deserves a look, but note the base rate: a workstation with a developer running a debugger will produce legitimate hits. Score by rarity (first time this binary touched LSASS on this host) rather than by access mask alone.

### First-Hour Response

1. Isolate the host; do not reboot. LSASS may still hold the dumped material and the tool may still be in memory.
2. Preserve: Sysmon 10 over the last 24h, process tree, the source binary (hash + signature), and the network connections of that process.
3. Treat every credential that authenticated on the host since the access as compromised - local admin, service accounts, and domain accounts (interactive, RDP, scheduled tasks). Rotate them in order: domain admin, then service accounts, then user accounts.
4. If a domain controller is involved (or a DC credential was present), plan a krbtgt reset, twice, with the documented interval.
5. Harden while you are in the incident: enable LSASS protection (`RunAsPPL`), Credential Guard, and remove debug privilege from non-admin groups.

### Limitations

Kernel-mode dump tools and signed vulnerable drivers can read LSASS without a user-mode handle, leaving no Sysmon 10 event. Conversely, EDR self-protection may block access before it is logged, so absence of events can mean "blocked", not "clean". The rule detects the *access*, not the exfiltration of secrets - proving credential theft requires the subsequent use (4624 type 3/10, 4648, Kerberos anomalies).

### References

- https://attack.mitre.org/techniques/T1003/001/
- https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
- https://github.com/gentilkiwi/mimikatz

<a id="bt-detect-006"></a>

## bt-detect-006 - Data Exfiltration via DNS Tunneling

*severity: high | ATT&CK: T1071.004, T1048.003*

## Data Exfiltration via DNS Tunneling

**MITRE ATT&CK:** T1071.004 - DNS; T1048.003 - Exfiltration Over Unencrypted Non-C2 Protocol

### How the Attack Works

Encode data in DNS queries using base32/base64 encoding. Use long subdomains to carry data. Tools: Iodine, DNScat2, Cobalt Strike DNS beacon. Bypass firewalls that allow DNS traffic.

### How to Detect

Monitor for unusually long DNS queries (>50 characters). Watch for high DNS query volume from single hosts. Detect base64 patterns in subdomains. Monitor for TXT record queries.

### Log Analysis

#### DNS Logs

awk 'length($0) > 100' dns.log. Look for queries to single domain with random subdomains. Monitor TXT record queries. Check query frequency per host.

#### Network Logs

Monitor DNS traffic volume. Look for DNS packets larger than normal (>512 bytes). Watch for DNS queries to unusual resolvers.

#### SIEM Query

```spl
index=dns | eval query_len=len(query) | where query_len > 50 | stats count by src_ip, query | where count > 100
```

### Detection Rules

**Sigma**

```yaml
title: Suspicious Long Or Encoded DNS Query
id: 9a4f2b18-5d67-4e93-b0c1-7f2e8a6d3c22
status: experimental
description: DNS query name is unusually long or dominated by base32/base64 characters, consistent with tunnelling.
references:
  - https://attack.mitre.org/techniques/T1071/004/
author: blue-team
date: 2026/11/30
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName|re: '^[A-Za-z0-9+/=_-]{52,}\.'
  filter_local:
    QueryName|endswith:
      - '.local'
      - '.internal'
      - '.in-addr.arpa'
  condition: selection and not filter_local
falsepositives:
  - CDN and anti-virus reputation lookups with long hashed labels
  - Telemetry endpoints that embed device IDs in the hostname
  - Kubernetes/cloud-generated hostnames
level: medium
tags:
  - attack.command_and_control
  - attack.exfiltration
  - attack.t1071.004
```

**Splunk**

```kusto
index=dns sourcetype=stream:dns
| eval labels=split(query,"."), base=mvjoin(mvindex(labels, 1, mvcount(labels)-1), ".")
| eval qlen=len(query), sub=mvindex(labels,0)
| where qlen >= 52
| bin _time span=10m
| stats count as queries, dc(sub) as unique_subdomains, avg(qlen) as avg_len by _time, src_ip, base
| where unique_subdomains >= 50 AND avg_len >= 52
| sort - unique_subdomains
```

**Zeek**

```zeek
event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
    {
    if ( |query| >= 52 && /[A-Za-z0-9+\/=]{30,}/ in query )
        NOTICE([$note=DNS::Tunnel_Suspect,
                $msg=fmt("Long or encoded DNS query (%d bytes): %s", |query|, query),
                $sub=query, $conn=c]);
    }
```

**Suricata**

```snort
alert dns any any -> any any (msg:"Long base32/base64-like DNS query label"; dns.query; pcre:"/^[A-Za-z0-9+\/=]{52,}\./"; classtype:trojan-activity; sid:1000003; rev:2;)
```


### Defense Steps

- Implement DNS query length limits
- Deploy DNS security solutions (Cisco Umbrella, Infoblox)
- Monitor DNS query patterns and anomalies
- Block DNS to unauthorized resolvers
- Implement DNS response policy zones (RPZ)
- Use DNS-over-HTTPS for internal resolution
- Analyze DNS query entropy
- Implement data loss prevention (DLP)
- Monitor for DNS beaconing patterns
- Restrict TXT record queries where possible

### Telemetry and Preconditions

DNS tunnelling is a **volumetric** behaviour, so detection needs full query logs with client IP, qname, qtype and answer, over a window long enough to see the pattern (10+ minutes). Zeek `dns.log`, Windows DNS Server debug/analytical logs, Infoblox/Umbrella, or Sysmon 22 on endpoints all work; firewall logs with only port 53 counts do not.

The signals, in order of reliability:
1. **Many unique subdomains under one parent domain** from one client - the tunnel needs a fresh label per chunk.
2. **Query length and label entropy** - base32/64 payloads are long and high-entropy.
3. **Record-type skew** - TXT, NULL, CNAME and AAAA are over-represented; some tools use TXT for upstream data.
4. **Answer size and timing** - regular beacon intervals with small responses.

None of these alone is decisive; the combination is.

### Tuning and False Positives

Expect long, random-looking queries from legitimate sources: CDNs, AV reputation lookups (for example `*.avqs.mcafee.com`), telemetry endpoints embedding device IDs, and Kubernetes-generated names. Suppress by **parent domain allowlist** with an owner and review date, not by disabling the rule.

Entropy thresholds must be calibrated per environment. Compute the 99th percentile of query length and unique-subdomain count for your top 500 parent domains over a week, then alert above it. A fixed ">50 characters" rule will be either silent or deafening depending on your estate.

### First-Hour Response

1. Capture packets from the client (`tcpdump`/`pktmon` on port 53) before blocking - the pcap is the only way to quantify what left.
2. Identify the parent domain and its registration date/ASN; newly registered domains carrying DNS traffic are almost always malicious.
3. Check the client for the tunnelling agent (iodine, dnscat2, Cobalt Strike DNS beacon) and for the initial access vector.
4. Block at the recursive resolver *and* at the egress firewall, then verify no other client queries the same parent domain.
5. Estimate exfiltrated volume from the pcap; this drives the breach-notification decision.

### Limitations

DNS over HTTPS/TLS to an external resolver bypasses resolver logs entirely; on endpoints, only EDR network telemetry or TLS inspection sees it. Tunnels can also use port 53 UDP directly to an external server, which looks like a normal DNS flow to the firewall. Low-and-slow tunnels (a few queries per hour) stay under volumetric thresholds indefinitely - for those, the only durable signal is a never-before-seen parent domain that resolves to a rare ASN.

### References

- https://attack.mitre.org/techniques/T1071/004/
- https://attack.mitre.org/techniques/T1048/003/
- https://docs.zeek.org/en/master/scripts/base/protocols/dns/main.zeek.html

<a id="bt-detect-007"></a>

## bt-detect-007 - Privilege Escalation via Windows Service Exploitation

*severity: high | ATT&CK: T1574.009, T1543.003, T1068*

## Privilege Escalation via Windows Service Exploitation

**MITRE ATT&CK:** T1574.009 - Path Interception by Unquoted Path; T1543.003 - Windows Service; T1068 - Exploitation for Privilege Escalation

### How the Attack Works

Find services with weak permissions (unquoted service paths, writable service binaries, DLL hijacking). Use accesschk.exe to enumerate permissions. Modify service binary or create malicious DLL. Restart service for SYSTEM access.

### How to Detect

Monitor for service configuration changes. Watch for Event ID 7045 (new service) and 7040 (service start type changed). Detect binary modification in service paths. Monitor for DLL creation in service directories.

### Log Analysis

#### Windows Event Logs

Event ID 7045 (service installed) - New service creation. Event ID 7040 (service start type changed). Event ID 4657 (registry value modification) for service keys. Sysmon Event ID 11 (file creation) in service directories.

#### File Integrity

Monitor Program Files and System32 for new files. Watch for DLL creation in service directories. Detect binary modifications to service executables.

#### SIEM Query

```spl
index=windows (EventCode=7045 OR EventCode=7040) | stats count by ComputerName, ServiceName, ImagePath
```

### Detection Rules

**Sigma**

```yaml
title: Service Installed With Suspicious Image Path
id: 2c8e7d36-9b14-4a5f-8e02-5d1b3f7c9a88
status: test
description: New service or service reconfiguration pointing outside System32, into a user-writable directory, or using an unquoted path with spaces.
references:
  - https://attack.mitre.org/techniques/T1574/009/
author: blue-team
date: 2026/11/30
logsource:
  product: windows
  service: system
detection:
  selection_install:
    EventID:
      - 7045
      - 4697
  selection_reconfig:
    EventID: 7040
  selection_path:
    ImagePath|contains:
      - '\Users\'
      - '\ProgramData\'
      - '\Temp\'
      - '\AppData\'
      - '\Public\'
  selection_unquoted:
    ImagePath|re: '^[A-Za-z]:\\[^"]*\s[^"]*\.exe'
  filter_signed_installers:
    ServiceName|startswith:
      - 'Microsoft'
      - 'Windows'
  condition: (selection_install or selection_reconfig) and (selection_path or selection_unquoted) and not filter_signed_installers
falsepositives:
  - Third-party software installers that place services in ProgramData
  - Agent-based tools installed by management suites
level: high
tags:
  - attack.privilege_escalation
  - attack.persistence
  - attack.t1574.009
  - attack.t1543.003
```

**Splunk**

```kusto
index=windows (sourcetype=WinEventLog:System EventCode=7045) OR (sourcetype=WinEventLog:Security EventCode=4697)
| eval p=lower(ImagePath)
| where match(p,"\\users\\|\\programdata\\|\\temp\\|\\appdata\\|\\public\\") OR match(ImagePath,"^[A-Za-z]:\\\\[^\"]*\\s[^\"]*\\.exe")
| stats values(ImagePath) as paths, values(ServiceName) as services, earliest(_time) as first_seen by ComputerName
| convert ctime(first_seen)
```

**Yara**

```yara
rule Unquoted_Service_Path_Config
{
    meta:
        description = "Registry export or config blob describing a service with an unquoted path containing spaces"
        author = "blue-team"
        date = "2026-11-30"
    strings:
        $k1 = "SYSTEM\\CurrentControlSet\\Services\\" ascii wide nocase
        $v1 = "ImagePath" ascii wide
        $p1 = /ImagePath.{0,40}[A-Za-z]:\\[^"\x00]{0,80}\s[^"\x00]{0,80}\.exe/ nocase wide
    condition:
        $k1 and $v1 and $p1
}
```


### Defense Steps

- Audit service permissions with accesschk.exe
- Fix unquoted service paths
- Restrict write permissions on service directories
- Implement service hardening via Group Policy
- Monitor for service configuration changes
- Deploy file integrity monitoring (FIM)
- Use Windows Service Hardening
- Implement application allowlisting
- Regular privilege escalation audits
- Use least privilege for service accounts

### Telemetry and Preconditions

Two different problems hide under "service exploitation", and they need different evidence:
- **Unquoted path with spaces** (`C:\Program Files\My App\svc.exe`): Windows tries `C:\Program.exe` first. Exploitation requires write permission to the parent directory, which is an ACL problem, not a log problem. Detect by inventorying unquoted paths and their directory ACLs, then watching for file creation next to them.
- **Weak service permissions**: the service binary or its directory is writable by a non-admin group. Detect by ACL scan (`accesschk -wuvc`) and by file-write events into the service directory.

For both, the runtime signal is the same: a service binary written by a non-installer process, or a service started immediately after its binary changed. 7045/4697 records the install; 7040 records start-type changes (attackers flip a disabled service to auto-start); Sysmon 11 records the binary landing.

### Tuning and False Positives

Installers legitimately write services into ProgramData and AppData (Electron updaters, JetBrains, Chrome). The discriminator is the **parent process and timing**: a service binary written by `msiexec.exe`/`setup.exe` is normal; one written by `powershell.exe`, `cmd.exe`, or an Office process is not.

Filtering on service names starting with "Microsoft" or "Windows" is exactly what attackers abuse - they name services `Windows Update Service` and place them in `C:\ProgramData`. Prefer path-based scoring plus a signed-binary check over name allowlists.

### First-Hour Response

1. Hash and signature-check the service binary; if unsigned or signed by an unexpected publisher, treat as persistence.
2. Identify the writer: 4688/Sysmon 1 for the process that created the file, and 4624 type 3/10 for how the actor reached the host.
3. Enumerate services created or modified in the last 24h across the estate - this is usually a campaign, not one host.
4. Revert: stop and delete the service, remove the binary, fix the ACL (remove write for `Users`/`Authenticated Users`), and re-quote the path.

### Limitations

7045/4697 are not recorded on all Windows versions/policies, and 7040 requires the service-control-manager audit to be enabled. Registry-based persistence that does not create a service is invisible to these rules. Finally, ACL weaknesses are invisible in logs until exploited - this is a configuration problem that must be found by scanning, not by detection.

### References

- https://attack.mitre.org/techniques/T1574/009/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697
- https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk

<a id="bt-detect-008"></a>

## bt-detect-008 - Cross-Site Scripting (XSS) Attack

*severity: medium | ATT&CK: T1190, T1189*

## Cross-Site Scripting (XSS) Attack

**MITRE ATT&CK:** T1190 - Exploit Public-Facing Application; T1189 - Drive-by Compromise

### How the Attack Works

Inject JavaScript into web application input fields. Reflected: payload in URL/request. Stored: payload saved to database. DOM-based: payload in client-side code. Goal: steal cookies, redirect users, keylogging.

### How to Detect

Monitor WAF logs for XSS payloads. Watch for script tags in HTTP requests. Detect onerror/onload handlers in input. Monitor CSP violation reports.

### Log Analysis

#### WAF Logs

grep -iE '(<script|onerror|onload|javascript:|alert\()' waf.log. Monitor blocked XSS attempts. Track source IPs.

#### Web Logs

grep -iE '(<script|onerror|onload)' access.log. Look for encoded XSS payloads. Monitor 403/406 responses from WAF.

#### Csp Reports

Monitor Content-Security-Policy-Report-Only headers. Collect CSP violation reports. Analyze blocked script sources.

#### SIEM Query

```spl
index=web (uri=*<script>* OR uri=*onerror=* OR uri=*javascript:*) | stats count by src_ip, uri
```

### Detection Rules

**Sigma**

```yaml
title: XSS Payload In Web Request
id: 4d1c8a55-3e72-4b09-9f6a-1c8e5b2d7f33
status: experimental
description: Request parameters or body contain HTML/JavaScript injection primitives. Correlate with reflected content or CSP reports before escalating.
references:
  - https://owasp.org/www-community/attacks/xss/
author: blue-team
date: 2026/11/30
logsource:
  category: webserver
detection:
  selection_tags:
    cs-uri-query|contains:
      - '<script'
      - '%3Cscript'
      - '<img'
      - '<svg'
  selection_handlers:
    cs-uri-query|contains:
      - 'onerror='
      - 'onload='
      - 'onmouseover='
      - 'javascript:'
  filter_benign:
    cs-uri-query|contains:
      - 'application/json'
      - 'text/html;'
  condition: (selection_tags or selection_handlers) and not filter_benign
falsepositives:
  - Rich-text editors and CMS previews that legitimately submit HTML
  - API clients posting HTML fragments
  - Authorised web scanners
level: medium
tags:
  - attack.initial_access
  - attack.t1190
```

**Splunk**

```kusto
index=waf sourcetype=waf:json
| eval payload=coalesce(urldecode(request_uri), request_uri)
| where match(payload,"(?i)(<script|<svg|onerror\s*=|onload\s*=|javascript:)")
| stats count as attempts, dc(client_ip) as sources, values(rule_id) as rules by host, uri_path
| where attempts > 5
| sort - attempts
```

**Suricata**

```snort
alert http any any -> $HOME_NET any (msg:"XSS primitive in URI (<script)"; flow:established,to_server; http.uri; content:"<script"; nocase; http.uri; content:"%3Cscript"; nocase; classtype:web-application-attack; sid:1000004; rev:2;)
```


### Defense Steps

- Implement output encoding for ALL user-generated content
- Deploy Content Security Policy (CSP) headers
- Use HTTPOnly and Secure flags on cookies
- Implement input validation on server side
- Use frameworks with built-in XSS protection (React, Angular)
- Deploy WAF with XSS rules
- Enable X-XSS-Protection header
- Regular security testing with XSStrike, Burp Suite
- Implement Trusted Types API
- Sanitize HTML with DOMPurify library

### Telemetry and Preconditions

XSS is not a single ATT&CK technique - keep the mapping honest: **T1190** covers server-side exploitation of the vulnerable application, **T1189** covers the client-side drive-by that XSS enables. The old mapping of XSS to T1189 alone describes the victim's view, not the attacker's action.

Server-side logs only see the *request*. That is enough for reflected XSS (payload in the query string, reflected in the response) and for WAF-blocked attempts. It is **not** enough for:
- **Stored XSS**: the payload arrives once, cleanly, and executes for other users days later. You need response-body inspection, a CSP `report-uri`, or database content scanning.
- **DOM XSS**: the payload never reaches the server; only browser telemetry or CSP reports see it.

So the useful telemetry set is: WAF logs with full request and response verdicts, access logs with query strings, CSP violation reports, and browser/EDR telemetry for the client side.

### Tuning and False Positives

HTML in a request is normal for CMS editors, support-ticket systems, and API clients. Do not alert on a single `<script` string: require an executable context (`onerror=`, `javascript:` URI, an event handler with a call), and correlate with the response - reflected payload in a 200 is far stronger than a blocked request.

WAF signatures are tuned for known payloads and miss encoding tricks (`<img src=x onerror=alert(1)>` split across parameters, UTF-7, `svg/onload`). Treat WAF blocks as triage data and WAF misses as the actual detection gap.

### First-Hour Response

1. Determine the class (reflected, stored, DOM) - the response decides the fix. Stored XSS is an active incident: every user who viewed the page is a potential victim.
2. Locate the injection point and the sink; check whether the payload executes in an authenticated context (session theft is the impact).
3. Rotate session cookies for affected users, invalidate sessions server-side, and review access logs for session reuse from new IPs.
4. Deploy CSP in report-only mode first; it gives you a detection channel that works for DOM XSS too.

### Limitations

Access-log detection has low precision and low recall for XSS: it sees only the request, cannot tell whether the payload executed, and misses stored/DOM variants. Its real value is discovering *scanning and exploitation attempts*, not confirming compromise. For confirmation you need application-layer telemetry (CSP reports, RUM) which most SOCs do not collect.

### References

- https://owasp.org/www-community/attacks/xss/
- https://attack.mitre.org/techniques/T1190/
- https://attack.mitre.org/techniques/T1189/

<a id="bt-detect-009"></a>

## bt-detect-009 - Command Injection Attack

*severity: critical | ATT&CK: T1059.004, T1059.003, T1190*

## Command Injection Attack

**MITRE ATT&CK:** T1059.004 - Unix Shell; T1059.003 - Windows Command Shell; T1190 - Exploit Public-Facing Application

### How the Attack Works

Inject OS commands through application input. Use shell metacharacters (; | & ` $()). Chain commands to execute arbitrary code. Target: web forms, API endpoints, file upload functions.

### How to Detect

Monitor for shell command patterns in HTTP requests. Watch for semicolons, pipes, backticks in input. Detect system commands (cat, ls, whoami, ping) in request parameters.

### Log Analysis

#### Web Logs

grep -iE '(;|\||`|\$\(|whoami|cat /etc|/bin/sh|cmd.exe|powershell)' access.log. Monitor for encoded command injection payloads.

#### WAF Logs

grep 'Command Injection' waf.log. Track blocked requests with shell metacharacters.

#### SIEM Query

```spl
index=web (uri=*;* OR uri=*|* OR uri=*`* OR uri=*whoami*) | stats count by src_ip, uri
```

### Detection Rules

**Sigma**

```yaml
title: Web Server Process Spawning A Shell
id: 7b3f9e21-0c58-4a7d-b6e4-9d0a1c5f8e44
status: stable
description: The web server or application server process created a command interpreter, which legitimate request handling almost never does.
references:
  - https://attack.mitre.org/techniques/T1059/004/
author: blue-team
date: 2026/11/30
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\w3wp.exe'
      - '\httpd.exe'
      - '\nginx.exe'
      - '\tomcat7.exe'
      - '\java.exe'
  selection_child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\certutil.exe'
      - '\curl.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Legacy CGI applications
  - Administrative plugins that shell out (some backup and reporting modules)
level: critical
tags:
  - attack.execution
  - attack.t1059.003
  - attack.t1190
```

**Splunk**

```kusto
index=linux sourcetype=linux:audit OR sourcetype=syslog
| eval cmd=coalesce(EXECVE, _raw)
| where match(cmd,"(?i)(;|\|\||`|\$\(|%3B|%7C).*(whoami|id|uname|cat\s+/etc/passwd|curl|wget|nc\s|bash\s+-i|/dev/tcp)")
| stats count min(_time) as first_seen values(cmd) as commands by host, user
| convert ctime(first_seen)
```

**Suricata**

```snort
alert http any any -> $HOME_NET any (msg:"OS command injection primitives in URI"; flow:established,to_server; http.uri; pcre:"/(;|\|\||`|\$\()\s*(whoami|id|uname|cat\s+\/etc\/passwd|curl|wget|nc|bash)/i"; classtype:web-application-attack; sid:1000005; rev:2;)
```


### Defense Steps

- Never pass user input to system commands
- Use language-specific APIs instead of shell commands
- Implement strict input validation and whitelisting
- Deploy WAF with command injection rules
- Use sandboxing for command execution
- Apply principle of least privilege to web application
- Disable unnecessary system utilities
- Regular security testing for command injection
- Implement application-level firewalls
- Use parameterized APIs for all system interactions

### Telemetry and Preconditions

The highest-signal evidence is not the payload, it is the **process ancestry**: `w3wp.exe`/`httpd`/`java` spawning `cmd.exe`, `sh`, `curl`, or `certutil`. That relationship should almost never exist in a healthy application, and it survives payload obfuscation.

Required telemetry:
- Windows: Sysmon 1 (or 4688 with command-line auditing) with `ParentImage`, `Image`, `CommandLine`, `User`. IIS app-pool identity is `IIS APPPOOL\<name>` - a shell running as that account is an immediate red flag.
- Linux: auditd `execve` with `ppid`/`auid`, or EDR process telemetry. Web server user (`www-data`, `apache`, `nginx`, `tomcat`) spawning a shell is the same signal.

Request logs add context (which URL, which parameter) but cannot confirm execution on their own.

### Tuning and False Positives

Expect a small, stable set of legitimate shell-outs: PDF/image converters, `wkhtmltopdf`, backup plugins, `sendmail`, and some legacy CGI. Enumerate them once, allowlist by exact command line and parent, and re-review quarterly - "the app always runs convert" is not true forever.

Do not rely on metacharacter matching in URLs: modern payloads are encoded (`%3B`, `%7C`, `${IFS}`), split across parameters, or blind (no output). The process-creation rule catches the execution regardless of encoding, which is why it belongs first.

### First-Hour Response

1. Isolate the host and preserve the process tree plus the full command lines; the shell history is often the only map of what the attacker did.
2. Determine whether a webshell exists: look for recently created files under the web root, and for requests that return 200 with unusual parameters. Compare the web root against the deployment artifact if available.
3. Check outbound connections from the web server user to the internet - reverse shells, downloads, and cloud metadata access (`169.254.169.254`) are common next steps.
4. Rotate application secrets and database credentials; the web user usually has them in config files.
5. Patch the injection point before restoring service, or the attacker returns within hours.

### Limitations

Containerised workloads may not log process creation at all; in that case only runtime security tooling or eBPF sees it. Some applications legitimately wrap commands so tightly that ancestry is meaningless (a Java app calling `sh -c` for every request), which makes the rule unusable without a per-command allowlist. Also note that command injection without a shell (`execve` with argument arrays) produces no metacharacters at all - only ancestry detection works.

### References

- https://attack.mitre.org/techniques/T1059/004/
- https://attack.mitre.org/techniques/T1190/
- https://owasp.org/www-community/attacks/Command_Injection

<a id="bt-detect-010"></a>

## bt-detect-010 - Network Scanning and Reconnaissance

*severity: medium | ATT&CK: T1046, T1595, T1018*

## Network Scanning and Reconnaissance

**MITRE ATT&CK:** T1046 - Network Service Discovery; T1595 - Active Scanning; T1018 - Remote System Discovery

### How the Attack Works

Use Nmap for port scanning (-sS, -sT, -sU). Service version detection (-sV). OS detection (-O). Script scanning (--script). Use slow scan to evade IDS. Target: identify open ports, services, vulnerabilities.

### How to Detect

Monitor for connection attempts to multiple ports from single IP. Watch for SYN scans (half-open connections). Detect service enumeration probes. Monitor for unusual ICMP traffic.

### Log Analysis

#### Firewall Logs

grep 'SYN' firewall.log | awk '{print $3}' | sort | uniq -c | sort -rn. Monitor for sequential port access. Watch for connections to unusual ports.

#### IDS Logs

grep 'SCAN' ids.log. Monitor for Nmap signatures. Watch for OS detection probes.

#### Network Logs

Monitor for connection rate per source IP. Watch for SYN without completion. Detect service banner requests.

#### SIEM Query

```spl
index=network action=blocked | stats dc(dest_port) as ports_scanned by src_ip | where ports_scanned > 50
```

### Detection Rules

**Splunk**

```kusto
index=zeek sourcetype=bro_conn
| bin _time span=10m
| stats dc(id.resp_p) as ports, dc(id.resp_h) as hosts, count as attempts by _time, id.orig_h
| where ports >= 50 AND hosts >= 5
| sort - ports
```

**Zeek**

```bash
global scan_tracker: table[addr] of set[port] &create_expire=10min;

event new_connection(c: connection)
    {
    if ( c$id$resp_p in scan_tracker[c$id$orig_h] )
        return;

    add scan_tracker[c$id$orig_h][c$id$resp_p];

    if ( |scan_tracker[c$id$orig_h]| == 50 )
        NOTICE([$note=Scan::Port_Scan,
                $msg=fmt("%s touched 50 distinct ports in 10 minutes", c$id$orig_h),
                $conn=c]);
    }
```

**Suricata**

```snort
alert tcp any any -> $HOME_NET any (msg:"Horizontal port scan (20 SYNs/10s from one source)"; flags:S; detection_filter: track by_src, count 20, seconds 10; metadata:attack_target Network; classtype:attempted-recon; sid:1000006; rev:2;)
```


### Defense Steps

- Deploy network intrusion detection system (IDS/IPS)
- Implement rate limiting on firewall
- Use port knocking for sensitive services
- Deploy honeypots to detect scanning
- Implement network segmentation
- Block unused ports and services
- Monitor for scanning patterns
- Use fail2ban for repeated connection attempts
- Implement geo-blocking for unexpected regions
- Regular review of firewall rules

### Telemetry and Preconditions

Scanning is a **rate-and-diversity** problem, so you need flow records with source, destination, port and TCP flags: Zeek `conn.log`, NetFlow/IPFIX, or firewall logs. Packet-level evidence (SYN without SYN-ACK, RST distribution) separates a scan from normal connection churn, but flow data is usually sufficient.

Three patterns to distinguish:
- **Vertical scan**: one host, many ports. Loud, caught by port-diversity rules.
- **Horizontal scan**: many hosts, one port. Needs host-diversity counting (the Suricata rule above).
- **Slow scan**: a handful of ports per hour. Defeats every fixed-window threshold; only long-horizon baselining or IDS signatures catch it.

Event 5156 (Windows Filtering Platform allowed connection) exists but is extremely noisy and lacks reliable port semantics in the message; do not build the primary detector on it.

### Tuning and False Positives

Authorised scanners (Nessus, Qualys, OpenVAS), monitoring probes, load-balancer health checks, and P2P clients all look like scans. Maintain a scanner inventory with source IPs, and put it in a lookup table rather than in a regex.

The more important triage question is **direction**. External-to-internal scanning is routine noise for any internet-facing estate. **Internal-to-internal scanning is the signal that matters** - it usually means a compromised host doing discovery. Weight internal sources far higher, and correlate with authentication attempts (4625 across many hosts) that typically follow.

### First-Hour Response

1. For an internal source, treat the host as compromised: isolate it and pull its process tree and network history. Scanning is discovery, so the intrusion started earlier.
2. Identify what the scan found - if the source later connected successfully to a discovered port, you have the next hop.
3. For an external source, confirm whether any target port responded with a banner or a 200, and block at the edge if the campaign is sustained.
4. Check the same source across the estate; scanners rarely touch one subnet only.

### Limitations

Flow sampling hides scans: at 1:1000 sampling a 100-port scan may produce zero records. Encrypted or application-layer discovery (HTTP path brute force, SMB share enumeration) is not a port scan and will not be caught here. Distributed scans from a botnet have no single source to threshold on - they only appear as a rise in failed connections across many sources, which requires baselining the aggregate, not the host.

### References

- https://attack.mitre.org/techniques/T1046/
- https://attack.mitre.org/techniques/T1595/
- https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html

---

# Threat hunting

<a id="bt-hunt-001"></a>

## bt-hunt-001 - Suspicious PowerShell Execution

*ATT&CK: T1059.001, T1027.010, T1105*

## Suspicious PowerShell Execution

### Hypothesis

Adversaries may use PowerShell for execution, lateral movement, and defense evasion.

### Hunt Queries

#### Splunk

```spl
index=windows EventCode=4104 (ScriptBlockText=*-enc* OR ScriptBlockText=*bypass* OR ScriptBlockText=*downloadstring* OR ScriptBlockText=*invoke-expression* OR ScriptBlockText=*IEX*) | stats count by ComputerName, ScriptBlockText, UserName
```

#### Sigma

```yaml
title: Suspicious PowerShell
detection:
  selection:
    EventID: 4104
    ScriptBlockText|contains:
      - '-enc'
      - 'bypass'
      - 'downloadstring'
      - 'IEX'
      - 'invoke-expression'
  condition: selection
```

#### Kusto

```kusto
DeviceProcessEvents
| where FileName == "powershell.exe"
| where ProcessCommandLine contains "-enc" or ProcessCommandLine contains "bypass"
| project Timestamp, DeviceName, ProcessCommandLine, AccountName
```

#### ELK

```kql
event.code:"4104" AND (winlog.event_data.ScriptBlockText:*-enc* OR winlog.event_data.ScriptBlockText:*bypass*)
```

### What to Look For

- Encoded PowerShell commands (-enc, -EncodedCommand)
- Execution policy bypass (-ep bypass, -ExecutionPolicy Bypass)
- Download cradles (DownloadString, DownloadFile, Net.WebClient)

```powershell
Invoke-Expression (IEX) usage
```

- Base64 encoded payloads
- PowerShell spawned by unusual parents (Word, Excel, Outlook)

### MITRE ATT&CK

- T1059.001 - PowerShell
- T1027.010 - Command Obfuscation
- T1105 - Ingress Tool Transfer

### Data Requirements

PowerShell hunting is only as good as the logging you enabled:
- **4104 Script Block Logging** - the actual code, including decoded `-EncodedCommand` payloads. Enable via GPO or `ScriptBlockLogging` registry; without it you see process command lines at best.
- **4103 Module Logging** - pipeline execution, very high volume; use for targeted windows, not continuous collection.
- **4688 + "Include command line in process creation events"** - the fallback when 4104 is off. It gives you the launcher, not the script body.
- **Transcription** - file-based, survives log clearing, but only if the transcript share is monitored.

The first question in any hunt is therefore "is 4104 actually on, and for which hosts?" Coverage is usually partial: servers yes, workstations no, or vice versa.

### Baseline and Thresholds

Do not hunt on keywords alone; hunt on **context**. Useful baselines:
- which parent processes normally spawn PowerShell (SCCM agent, monitoring, login scripts), and at what hours;
- how many distinct scripts each host runs per day;
- which hosts ever make outbound HTTP from PowerShell.

A single `DownloadString` from `svchost.exe` at 03:00 is far more interesting than a hundred `-ExecutionPolicy Bypass` hits from your deployment tool. Build the parent-process and hour-of-day baseline first, then subtract it.

### False Positives and Tuning

Heavy false-positive sources: SCCM/Intune scripts, monitoring and backup agents, Exchange management scripts, and administrators pasting one-liners. All of them have recognizable parents and signing.

Two practical filters: exclude script blocks whose hash has been seen more than N times in the estate (benign repetition), and require at least two indicators (encoded + hidden window, or cradle + unusual parent). Single-keyword alerts on `IEX` are almost pure noise.

### Pivots and Next Steps

When a script block looks malicious:
1. Decode it (`-EncodedCommand` is base64 UTF-16LE, not UTF-8 - a common analysis error).
2. Pivot to the parent process and to the network connection the script made (Sysmon 3/22, proxy logs).
3. Search the extracted URLs/hashes across the estate, not just the host.
4. Check 4103/4688 for what the script executed next - PowerShell is usually a loader, not the payload.

### References

- https://attack.mitre.org/techniques/T1059/001/
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- https://www.fireeye.com/blog/threat-research/2016/02/greater_visibilityt.html

<a id="bt-hunt-002"></a>

## bt-hunt-002 - Lateral Movement Detection

*ATT&CK: T1021.001, T1021.002, T1021.006, T1550.002*

## Lateral Movement Detection

### Hypothesis

Adversaries may move laterally using stolen credentials and remote access tools.

### Hunt Queries

#### Splunk

```spl
index=windows EventCode=4624 LogonType=3 | stats count by TargetUserName, IpAddress, ComputerName | where count > 10
```

#### Sigma

```yaml
title: Lateral Movement
detection:
  selection:
    EventID: 4624
    LogonType: 3
  condition: selection | count by TargetUserName, IpAddress > 10
```

#### Kusto

```kusto
SecurityEvent
| where EventID == 4624 and LogonType == 3
| summarize count() by TargetUserName, IpAddress, Computer
| where count_ > 10
```

#### ELK

```kql
event.code:"4624" AND winlog.event_data.LogonType:"3" | groupby user.name, source.ip | having count > 10
```

### What to Look For

- Network logons (Type 3) to multiple systems from single source
- PsExec service creation (Event ID 7045)
- WMI process creation (wmiprvse.exe spawning cmd.exe)
- RDP connections to servers from workstations
- SMB connections to admin shares (C$, ADMIN$)
- WinRM connections from unusual sources

### MITRE ATT&CK

- T1021.001 - Remote Desktop Protocol
- T1021.002 - SMB/Windows Admin Shares
- T1021.006 - Windows Remote Management
- T1550.002 - Pass the Hash

### Data Requirements

Lateral movement is visible in four places, and the hunt should combine them:
- **4624 type 3** (network logon) on the *destination*, with `IpAddress` and `AuthenticationPackage` (NTLM vs Kerberos). NTLM type 3 between servers in a Kerberos environment is itself a finding.
- **4648** (explicit credentials) on the source - runas, PsExec with alternate creds, scheduled tasks.
- **5140/5145** (share access) - needs "Audit File Share"; ADMIN$ and C$ access is the classic PsExec trail.
- **Sysmon 3** (network connect) or EDR - gives you the process that made the connection, which logs alone never do.

Without destination-side 4624 you can still see SMB sessions on the source (net use), but you will miss RDP and WinRM.

### Baseline and Thresholds

"One account, many servers, short window" must be calibrated against your admin model. If you have jump hosts, the baseline is: administrators log on to many servers *from* one or two jump hosts. The anomaly is a workstation or a user laptop as the source, or a service account appearing on hosts it never touches.

Useful derived metrics: distinct destination hosts per account per hour; first-seen (account, host) pairs; NTLM share of network logons; logon hour versus the account's normal hours.

### False Positives and Tuning

Backup, monitoring, patching and vulnerability scanners legitimately authenticate to hundreds of hosts, usually with a service account and a fixed schedule. Put those accounts in a lookup and suppress them explicitly - do not raise the threshold until the rule is silent, or you will also hide the attacker who moves slowly.

Second common FP: clustered applications and load balancers that authenticate on behalf of users. Those show up as machine accounts or a single service identity, which the `*$` filter and the lookup handle.

### Pivots and Next Steps

Once an account looks anomalous:
1. Reconstruct its timeline: 4624 (where), 4648 (with what), 4672 (what privileges), 5140 (what shares).
2. Check the *source* host for the tool that made the connection (Sysmon 1/3).
3. Look for the follow-on action on each destination: service creation, scheduled task, process execution under that account.
4. If NTLM was used, assume credential theft and plan rotation; a pass-the-hash session leaves no 4648 by design.

### References

- https://attack.mitre.org/techniques/T1021/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5140

<a id="bt-hunt-003"></a>

## bt-hunt-003 - Persistence Mechanism Detection

*ATT&CK: T1053.005, T1543.003, T1547.001*

## Persistence Mechanism Detection

### Hypothesis

Adversaries may establish persistence through scheduled tasks, services, or registry modifications.

### Hunt Queries

#### Splunk

```spl
index=windows (EventCode=7045 OR EventCode=4698 OR EventID=13) | stats count by ComputerName, TaskName, ServiceName
```

#### Sigma

```yaml
title: Persistence Detection
detection:
  selection1:
    EventID: 7045
  selection2:
    EventID: 4698
  selection3:
    EventID: 13
    TargetObject|contains: 'Run'
  condition: selection1 or selection2 or selection3
```

#### Kusto

```kusto
SecurityEvent
| where EventID in (7045, 4698, 13)
| project TimeGenerated, Computer, EventID, TaskName, ServiceName
```

#### ELK

```bash
event.code:("7045" OR "4698" OR "13") | groupby host.name, event.code
```

### What to Look For

- New service creation (Event ID 7045)
- Scheduled task creation (Event ID 4698)
- Registry Run key modifications (Event ID 13)
- Startup folder file creation
- WMI event subscriptions
- DLL side-loading in application directories

### MITRE ATT&CK

- T1053.005 - Scheduled Task
- T1543.003 - Windows Service
- T1547.001 - Registry Run Keys / Startup Folder

### Data Requirements

Persistence hunting needs **creation** events, not just execution:
- **4698** (task created) - subcategory *Audit Other Object Access Events*. Verify the policy on your build: a missing policy means silence, not absence of tasks.
- **TaskScheduler operational log, event 106** - registered task, with the action in the event data. Often the easiest source to collect.
- **7045/4697** - service creation (7045 in System, 4697 in Security under *Audit Security System Extension*).
- **Sysmon 12/13/14** - registry keys/values (Run keys, services), or `4657` when *Audit Registry* is enabled.

Note that `EventID 13` is a **Sysmon** id and does not exist in the Security log; queries that mix 7045 and 13 in one index are wrong (a common copy-paste error).

### Baseline and Thresholds

Baseline by *publisher and path*: a task pointing to `C:\Program Files\...` signed by a known vendor is normal; the same task pointing to `C:\Users\Public\` is not. Track first-seen task names per host, and the delta in task count per day.

Useful thresholds: a task whose trigger fires every minute or at logon of any user; a task created outside business hours by an account that normally does not create tasks; a task that runs `powershell -enc`.

### False Positives and Tuning

Browsers and collaboration tools create per-user updater tasks constantly (Chrome, Edge, Teams, Adobe). They are signed and live in the user profile - exclude by signer and by the exact task path under `\Microsoft\Windows\...`.

Do not filter by task name: attackers reuse `OneDrive Reporting Task` and similar names deliberately. Filter by action path and interpreter instead.

### Pivots and Next Steps

1. Extract the task XML and resolve the binary hash.
2. Find who created it (4698 `SubjectUserName`, 106 `UserContext`) and from where (4624 type 3/10).
3. Hunt the same task name and binary hash estate-wide.
4. Check the trigger: logon/every-minute tasks are persistence; one-shot tasks are usually staging.

### References

- https://attack.mitre.org/techniques/T1053/005/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698
- https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page

<a id="bt-hunt-004"></a>

## bt-hunt-004 - Credential Access Detection

*ATT&CK: T1003.001, T1558.003, T1110.002, T1555*

## Credential Access Detection

### Hypothesis

Adversaries may attempt to dump credentials from memory or crack password hashes.

### Hunt Queries

#### Splunk

```spl
index=sysmon EventCode=10 TargetImage=*lsass.exe | stats count by SourceImage, GrantedAccess | where GrantedAccess="0x1010" OR GrantedAccess="0x1038"
```

#### Sigma

```yaml
title: Credential Access
detection:
  selection:
    EventID: 10
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains: '0x10'
  condition: selection
```

#### Kusto

```kusto
DeviceProcessEvents
| where ActionType == 'OpenProcessApiCall'
| where TargetProcessFileName == 'lsass.exe'
| project Timestamp, DeviceName, InitiatingProcessFileName, TargetProcessFileName
```

#### ELK

```kql
event.code:"10" AND winlog.event_data.TargetImage:*lsass.exe
```

### What to Look For

- LSASS process access (Event ID 10)
- Mimikatz execution indicators
- SAM database access attempts
- Kerberoasting activity (TGS requests)
- AS-REP roasting attempts
- DCSync replication requests

### MITRE ATT&CK

- T1003.001 - LSASS Memory
- T1558.003 - Kerberoasting
- T1110.002 - Password Cracking
- T1555 - Credentials from Password Stores

### Data Requirements

Credential-access hunting spans three very different data sets, and you should hunt them separately:
- **Memory access**: Sysmon 10 with `TargetImage` lsass, EDR process-access telemetry.
- **Kerberos abuse**: 4769 (service ticket) with `TicketEncryptionType 0x17` (RC4) and `TicketOptions 0x40810000`, 4768 (TGT) with RC4, 4771 failures. 4769 logging requires "Audit Kerberos Service Ticket Operations" - frequently off.
- **Password stores**: 4656/4663 on `%APPDATA%\Microsoft\Protect`, browser credential files, and Sysmon 11/23 file reads by non-browser processes.

Hunting "credential access" with one generic query guarantees garbage; pick the mechanism.

### Baseline and Thresholds

For Kerberoasting, the discriminator is *volume and encryption downgrade*: normal users request a handful of service tickets per day, mostly AES; a roasting run requests many distinct SPNs in minutes, usually RC4 (attackers ask for RC4 because it cracks faster).

Establish which accounts and hosts still legitimately use RC4 in your domain. In a modern domain that set should be empty or tiny - which makes `0x17` an unusually clean signal.

### False Positives and Tuning

RC4 false positives come from legacy apps and from non-Windows Kerberos clients. Memory-access false positives come from the security stack itself (see the LSASS detection record for the allowlist approach).

Avoid hunting on file names (`mimikatz.exe`), tool strings, or `procdump` alone; every one of those is trivially renamed. Behaviour - who opened LSASS with what rights, who requested which tickets - survives renaming.

### Pivots and Next Steps

1. For 4769 bursts: identify the requesting account and host, and check whether that account then authenticated elsewhere (credential use follows theft).
2. For LSASS access: hash and sign the accessing binary; check its parent and network activity.
3. For password-store access: determine whether the process is the legitimate browser/credential manager.
4. Assume any account whose credential was accessible on the host is compromised, and rotate in privilege order.

### References

- https://attack.mitre.org/techniques/T1558/003/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768

<a id="bt-hunt-005"></a>

## bt-hunt-005 - Defense Evasion Detection

*ATT&CK: T1685.005, T1685, T1686, T1112*

## Defense Evasion Detection

### Hypothesis

Adversaries may attempt to disable security tools and clear event logs.

### Hunt Queries

#### Splunk

```spl
index=windows (EventCode=1100 OR EventCode=1102 OR (EventCode=4688 AND (CommandLine=*wevtutil* OR CommandLine=*Clear-EventLog*))) | stats count by ComputerName, CommandLine
```

#### Sigma

```yaml
title: Defense Evasion
detection:
  selection1:
    EventID: 1102
  selection2:
    EventID: 4688
    CommandLine|contains:
      - 'wevtutil'
      - 'Clear-EventLog'
      - 'Stop-Service WinDefend'
  condition: selection1 or selection2
```

#### Kusto

```kusto
SecurityEvent
| where EventID in (1100, 1102) or (EventID == 4688 and CommandLine has_any ('wevtutil', 'Clear-EventLog'))
| project TimeGenerated, Computer, EventID, CommandLine
```

#### ELK

```bash
event.code:("1100" OR "1102") OR (event.code:"4688" AND process.command_line:(*wevtutil* OR *Clear-EventLog*))
```

### What to Look For

- Event log clearing (Event ID 1100, 1102)
- Windows Defender service stop
- AMSI bypass attempts
- ETW patching
- Process hollowing indicators
- Timestomping of files

### MITRE ATT&CK

- T1685.005 - Clear Windows Event Logs
- T1685 - Disable or Modify Tools
- T1686 - Disable or Modify System Firewall
- T1112 - Modify Registry

### Data Requirements

Defence-evasion hunting requires logs that survive the evasion:
- **1102 / 104** - log cleared. If the attacker clears the log, the 1102 is written *after* the clear, so it survives; but everything before it is gone. Forwarding to a SIEM is the only real protection.
- **1100** - event logging service shut down (often the last event before a gap).
- **4719** - audit policy changed; "Audit: Force audit policy subcategory settings" must be enabled or this is bypassed via `auditpol`.
- **4688** with `wevtutil cl`, `auditpol /clear`, `sc stop eventlog`, `net stop winmgmt`.
- **Defender 5001/5010** (real-time protection disabled) and EDR tamper events.
- **4946/4947/4950** - firewall rule added/changed; requires "Audit Filtering Platform Policy Change".

### Baseline and Thresholds

Gaps in log continuity are themselves a detection: a host that normally emits thousands of events per hour and then emits zero for 20 minutes, followed by 1102, is a much stronger signal than the 1102 alone. Build a per-host event-rate baseline and alert on silence.

For policy changes, baseline which GPOs and scripts legitimately modify audit policy (usually none outside change windows) and which accounts run `auditpol`.

### False Positives and Tuning

Administrators clearing logs, log-rotation scripts restarting the eventlog service, and EDR updates that temporarily disable a Defender component all produce hits. Require a change ticket reference (host + time window) and suppress by process signer for the rotation scripts.

Do not suppress 1102 wholesale - it is one of the few high-fidelity, low-volume events Windows gives you.

### Pivots and Next Steps

1. Find the gap: what was the last event before the clear, and which account/process was active then?
2. Check EDR telemetry for the same window - endpoint agents usually retain what the event log lost.
3. Hunt the actor's other actions in the preceding hour (4624, 4688, service creation), which may still exist on *other* hosts.
4. Treat log clearing as an indicator of an active intruder, not as housekeeping.

### References

- https://attack.mitre.org/techniques/T1685/005/
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719

<a id="bt-hunt-006"></a>

## bt-hunt-006 - Exfiltration Detection

*ATT&CK: T1041, T1567.002, T1048.003, T1020*

## Exfiltration Detection

### Hypothesis

Adversaries may exfiltrate data through DNS tunneling, HTTP/HTTPS, or cloud services.

### Hunt Queries

#### Splunk

```spl
index=network bytes_out > 10000000 | stats sum(bytes_out) as total_out by dest_ip, dest_port | where total_out > 100000000 | sort -total_out
```

#### Sigma

```yaml
title: Data Exfiltration
detection:
  selection:
    EventID: 5145
    AccessMask: '0x2'
  timeframe: 1h
  condition: selection | count by ObjectName > 500
```

#### Kusto

```kusto
NetworkCommunicationEvents
| summarize TotalBytes = sum(BytesSent) by RemoteIp, RemotePort
| where TotalBytes > 100000000
| sort by TotalBytes desc
```

#### ELK

```bash
destination.bytes > 10000000 | groupby destination.ip, destination.port | having sum(destination.bytes) > 100000000
```

### What to Look For

- Large outbound data transfers (>100MB)
- DNS queries with long subdomains (tunneling)
- Data transfers to unusual destinations
- Cloud storage uploads (Mega, Dropbox, Google Drive)
- FTP transfers to external servers
- Unusual HTTPS traffic patterns

### MITRE ATT&CK

- T1041 - Exfiltration Over C2 Channel
- T1567.002 - Exfiltration to Cloud Storage
- T1048.003 - Exfiltration Over Unencrypted Non-C2 Protocol
- T1020 - Automated Exfiltration

### Data Requirements

Exfiltration needs **volume** data, not event data. Sources that matter:
- Proxy/secure web gateway logs with request and response bytes per destination.
- NetFlow/IPFIX or Zeek `conn.log` for egress volume and long-lived connections.
- Cloud audit: M365 Unified Audit (`FileDownloaded`, `FileSyncDownloadedFull`), CloudTrail (`GetObject`), Google Workspace.
- DLP alerts - they are late but they name the data class.
- Endpoint: Sysmon 3, EDR network events, archive creation (Sysmon 11 for `.zip`/`.7z` in temp).

Internal-to-internal volume is rarely exfiltration; the hunt should focus on **egress to rare destinations** (new ASN, new country, personal cloud storage).

### Baseline and Thresholds

Per-host egress baselines beat global thresholds: a build server legitimately uploads gigabytes, a reception PC does not. Compute daily outbound bytes per host and per destination ASN, then alert on:
- a host exceeding its own 99th percentile by 3x;
- first-ever connection to a cloud-storage ASN;
- sustained upload where download is near zero (one-way flow).

For cloud storage, the signal is usually *many small file reads* (the enumeration) followed by a burst of downloads, not one large transfer.

### False Positives and Tuning

Backups, OS/application updates, OneDrive/SharePoint sync, video calls, and developer uploads dominate egress volume. Exclude by destination category (known CDN, update endpoints, corporate cloud tenant) rather than by raw byte count.

Second FP source: security tools uploading samples to sandboxes. Those go to known vendor ranges and are often triggered by the same host you are investigating.

### Pivots and Next Steps

1. Confirm the destination: ASN, registration date, category. Personal cloud storage or a VPS is a finding; a CDN is not.
2. Identify the process that generated the traffic (EDR network events, proxy user-agent).
3. Check the data side: which files were read/archived in the hours before the upload.
4. Quantify bytes and file count - that number drives breach notification, so capture it before containment changes the picture.

### References

- https://attack.mitre.org/techniques/T1041/
- https://attack.mitre.org/techniques/T1567/002/
- https://learn.microsoft.com/en-us/purview/audit-log-activities

---

# Incident response

<a id="bt-ir-001"></a>

## bt-ir-001 - Ransomware Incident Response

*ATT&CK: T1486, T1490, T1489, T1078*

## Ransomware Incident Response

### Detection Signs

- Mass file encryption with new extensions (.encrypted, .locked, .crypto)
- Ransom note files (README_DECRYPT.txt, HOW_TO_DECRYPT.html)
- High CPU/disk usage on multiple systems
- Shadow copy deletion (vssadmin delete shadows)
- Windows Defender disabled
- Network shares becoming inaccessible

### Immediate Actions

- ISOLATE infected systems from network immediately (do NOT power off)
- Disable network connections (unplug cables, disable WiFi)
- Preserve evidence (memory dumps, disk images)
- Notify incident response team and management
- Identify ransomware variant (ID Ransomware, No More Ransom)
- Check if decryption tools exist for the variant
- Do NOT pay ransom without management and legal approval

### Investigation

- Collect memory dumps from affected systems (WinPmem)
- Image affected disks for forensic analysis
- Review Windows Event Logs for suspicious activity
- Check for lateral movement (PsExec, WMI, RDP)
- Identify initial infection vector (phishing email, RDP, exploit)
- Map the attack timeline using log analysis
- Check for data exfiltration indicators
- Identify all affected systems and data

### Containment

- Block attacker C2 domains and IPs at firewall
- Disable compromised accounts
- Implement network segmentation
- Block SMB ports between workstations
- Disable unnecessary services
- Reset passwords for all potentially compromised accounts

### Eradication

- Remove malware from all affected systems
- Patch vulnerabilities exploited in attack
- Remove persistence mechanisms
- Rebuild systems from clean backups
- Verify backup integrity before restoration
- Rotate all credentials (especially admin)

### Recovery

- Restore data from verified clean backups
- Rebuild affected systems from known-good images
- Implement additional security controls
- Monitor for reinfection
- Conduct post-incident review
- Update incident response plan based on lessons learned

### Log Sources

- Windows Event Logs (Security, System, PowerShell, Sysmon)
- Firewall logs (blocked connections, C2 traffic)
- Email gateway logs (phishing attachments)
- EDR logs (process creation, file modification)
- Network traffic captures (PCAP)
- Active Directory logs (authentication events)

### Detection Queries

**Splunk - encryption burst (requires object-access auditing with a SACL on the file server)**

```spl
index=windows sourcetype=WinEventLog:Security EventCode=4663 ObjectType=File
| bin _time span=1m
| stats dc(ObjectName) as files by _time, ComputerName, SubjectUserName
| where files > 100
| sort - files
```

**Sigma - recovery inhibition (the earlier, cleaner signal)**

```yaml
title: Recovery Inhibition Via Shadow Copy Deletion
id: 4a1e7c20-8d35-4b61-9f02-6c7d3a5e1b31
status: stable
description: Shadow copies, backup catalog or recovery environment disabled - the standard ransomware precursor.
references:
  - https://attack.mitre.org/techniques/T1490/
author: blue-team
date: 2026/11/30
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - 'vssadmin delete shadows'
      - 'wmic shadowcopy delete'
      - 'wbadmin delete catalog'
      - 'bcdedit /set {default} recoveryenabled no'
      - 'net stop vss'
  condition: selection
falsepositives:
  - Backup and storage-management software
  - Server decommissioning scripts
level: critical
tags:
  - attack.impact
  - attack.t1490
```

### Severity and Decision Criteria

Classify before you act, and re-classify every 30 minutes:
- **P1** - encryption is active, or a domain controller, hypervisor, backup server or the identity plane is affected. Assume the whole estate is in scope.
- **P2** - encryption stopped, scope limited to a few hosts, backups verified intact.
- **P3** - precursor only (shadow copies deleted, no encryption yet) - this is your chance to prevent P1.

The two questions that drive every other decision are: *is encryption still running?* and *are the backups reachable by the attacker?* A ransomware incident where backups are intact is a bad day; one where they are not is an existential event. Answer the backup question first.

### Evidence Handling

Follow order of volatility: memory, then network state, then disk.
- **Do not shut down or reboot** - memory holds the encryption keys, the injection point and often the only copy of the ransom note. Isolation is a network action, not a power action.
- Capture memory (`winpmem`, `avml`), then a forensic image of at least one encrypted host and one clean-but-suspected host.
- Preserve the ransom note verbatim (hash, full text) - it identifies the family and is needed for negotiation decisions.
- Export event logs and, critically, verify the SIEM copy: local logs are frequently cleared (1102) during ransomware execution.
- Keep an unbroken chain-of-custody record; if law enforcement or insurers are involved, this is evidence, not troubleshooting data.

### Containment Trade-offs

Isolation is not free, and blanket isolation has real costs:
- **Isolate by ACL/VLAN, not by disabling the NIC of a hypervisor host** - you will lose management access to the whole cluster.
- **Blocking the C2** stops encryption but also tells the actor they are detected; if encryption is already widespread, blocking costs you nothing. If it just started, consider 15-30 minutes of monitoring to find the operator's entry point - with management approval and a hard time limit.
- **Disabling the compromised account** is mandatory, but check what it breaks: service accounts often run backup, monitoring or SQL jobs.
- **Never delete the ransom note or attacker tooling** to "clean up" - it destroys the attribution and decryption path.

### Legal, Comms and Regulatory

These are not SOC decisions, but the SOC must trigger them fast:
- **Sanctions**: paying a ransom to a sanctioned entity can violate OFAC regulations; the payment decision requires legal and, in many jurisdictions, a licence. Document the demand, not just the amount.
- **Notification clocks**: GDPR Art. 33 requires notification within 72 hours of becoming aware (personal data); US public companies face SEC 8-K materiality reporting (four business days); sector rules (HIPAA, PCI DSS) and contracts add more. Awareness starts when you have reasonable certainty, not when the report is finished.
- **Law enforcement**: report early - decryption keys and intelligence sometimes follow, and insurers increasingly require it.
- **Comms discipline**: one spokesperson, pre-approved statements, no speculation about data exfiltration before forensics.

### Recovery Criteria

Restore only when all of these are true:
1. The initial access vector is closed (patched, credential rotated, exposed service removed).
2. Persistence is removed - rebuilt hosts, not cleaned ones, for anything that was interactive.
3. Backups are verified clean (restore to an isolated network and test before production).
4. Credentials are rotated in privilege order, including `krbtgt` twice if a DC was touched.
5. Detection coverage is restored and enhanced (EDR online, logging forwarding, canary files).
6. A 30-day heightened monitoring period is agreed, with an owner.

Record RTO/RPO actually achieved, and run a post-incident review within two weeks while memory is fresh.

### References

- https://www.cisa.gov/stopransomware
- https://www.cisa.gov/resources-tools/resources/ransomware-response-checklist
- https://ofac.treasury.gov/media/912951/download
- https://www.nist.gov/privacy-framework

<a id="bt-ir-002"></a>

## bt-ir-002 - Phishing Incident Response

*ATT&CK: T1566.001, T1566.002, T1114.003, T1528, T1078.004*

## Phishing Incident Response

### Detection Signs

- User reports suspicious email
- Email gateway flags malicious attachment or URL
- Credential harvesting page detected
- Unusual login activity after email receipt
- Malware execution from email attachment
- Multiple users reporting same email

### Immediate Actions

- Identify all recipients of the phishing email
- Delete email from all mailboxes (O365: New-ComplianceSearch)
- Block sender domain and IP at email gateway
- Block malicious URLs at web proxy
- Reset passwords for users who clicked links
- Scan endpoints of users who opened attachments

### Investigation

- Analyze email headers for true sender
- Sandbox suspicious attachments
- Check for credential harvesting (fake login pages)
- Review authentication logs for compromised accounts
- Check for lateral movement from compromised accounts
- Identify scope of data exposure
- Check for forwarded emails or rules created

### Containment

- Block sender at email gateway
- Quarantine similar emails
- Block malicious URLs and domains
- Disable compromised accounts temporarily
- Force password reset for affected users
- Revoke OAuth tokens if applicable

### Eradication

- Remove malware from affected endpoints
- Remove malicious email rules
- Block all identified IOCs
- Update email security rules
- Conduct user awareness training

### Recovery

- Restore any encrypted or deleted data
- Verify no persistence mechanisms
- Monitor for follow-up attacks
- Update phishing simulation campaigns
- Document lessons learned

### Log Sources

- Email gateway logs (Proofpoint, Mimecast, O365)
- Web proxy logs (URL access)
- Authentication logs (Azure AD, Active Directory)
- Endpoint detection logs (EDR)
- DNS logs (domain resolution)

### Detection Queries

**Splunk - mailbox rule creation (BEC persistence)**

```spl
index=o365 sourcetype=o365:audit Operation IN ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Add-MailboxPermission","Set-Mailbox","New-TransportRule")
| stats earliest(_time) as first_seen, values(Parameters) as params by UserId, ClientIP, Operation
| convert ctime(first_seen)
| sort - first_seen
```

**Sigma - suspicious mailbox rule**

```yaml
title: Suspicious Mailbox Rule Created
id: 6c9a2f14-7e03-4b82-8d51-3a6f1c9e2d07
status: stable
description: An inbox rule was created that forwards or deletes messages - the standard BEC persistence mechanism.
references:
  - https://attack.mitre.org/techniques/T1114/003/
author: blue-team
date: 2026/11/30
logsource:
  product: m365
  service: audit
detection:
  selection:
    Operation:
      - 'New-InboxRule'
      - 'Set-InboxRule'
  selection_actions:
    Parameters|contains:
      - 'ForwardTo'
      - 'RedirectTo'
      - 'DeleteMessage'
      - 'MarkAsRead'
  condition: selection and selection_actions
falsepositives:
  - Users creating legitimate auto-forwarding rules
  - Retention or archiving rules deployed by administrators
level: high
tags:
  - attack.collection
  - attack.defense_evasion
  - attack.t1114.003
```

**Kusto - campaign-shaped delivery (many recipients, delivered)**

```kusto
EmailEvents
| where Subject has_any ("invoice", "password", "voicemail", "payroll", "DocuSign")
| summarize Recipients = dcount(RecipientEmailAddress), Delivered = countif(DeliveryAction == "Delivered") by SenderFromAddress, Subject, bin(Timestamp, 1h)
| where Recipients >= 20 and Delivered > 0
| order by Recipients desc
```

### Severity and Decision Criteria

A reported phishing email is not an incident by itself. Escalate on **effect**, not on the report:
- **P3** - delivered and reported, nobody clicked. Purge and close.
- **P2** - credentials were entered on the phishing page, or MFA was approved. Assume session/token theft; the actor may already be in the mailbox.
- **P1** - mailbox rule, forwarding, OAuth consent grant, or any financial change request (BEC). This is an active intrusion with a fraud component.

Modern phishing (adversary-in-the-middle proxies such as Evilginx) steals the **session cookie**, so a password reset alone does not evict the actor - you must revoke sessions and tokens.

### Scope Determination

Determine four populations, in this order:
1. **Delivered** - message trace / `EmailEvents` by sender, subject, URL, attachment hash. Sender address alone is insufficient (display-name spoofing).
2. **Opened** - if the mail system records it (pixel tracking or link protection clicks).
3. **Clicked** - proxy or DNS logs for the phishing domain; the URL is often unique per recipient.
4. **Submitted** - authentication logs showing a successful sign-in *from the proxy IP* immediately after the click, followed by MFA success.

The fourth is the only one that matters for containment: a click with no credential submission rarely leads to compromise; a submission without a click (credential stuffing) is common.

### Containment and Eradication

1. **Purge** the message tenant-wide (soft delete, then hard delete after evidence capture) - do not rely on users deleting it.
2. **Revoke** all refresh tokens and sessions for affected accounts, then reset the password. Order matters: revoke first, or the attacker simply re-authenticates with the stolen token.
3. **Remove** inbox rules, forwarding, delegation and mail-flow rules; check for `Add-MailboxPermission` and OAuth consent grants.
4. **Block** the sender domain, URL and attachment hash at the gateway, and the domain at DNS/proxy.
5. **Hunt** the same lure estate-wide: same subject template, same URL pattern, same attachment hash.

### Legal, Comms and Regulatory

BEC has a financial clock and a privacy clock running in parallel:
- If a wire transfer is in flight, contact the bank's fraud team immediately - recall is time-critical and often succeeds within hours.
- Report to law enforcement (IC3 in the US, national CERT elsewhere) and preserve the full headers, including `Authentication-Results` (SPF/DKIM/DMARC), `Received` chain and the original MIME.
- If the mailbox contained personal data and the actor accessed it, a GDPR/state breach notification clock starts at *awareness*, not at the end of the investigation.
- Notify affected users with concrete guidance (what was requested, what to do if they entered credentials) - this is also your best future-reporting channel.

### Recovery Criteria

Do not restore access until:
1. Sessions and tokens are revoked and MFA is re-registered (not just reset).
2. Inbox rules and delegation are clean, verified by audit log rather than by GUI.
3. Mail flow is normal and the blocklist entries are in place.
4. The user has been briefed and confirms no further suspicious contact.
5. For BEC, the financial side is reconciled (bank, invoices, payment details) before the mailbox is declared clean.

### References

- https://attack.mitre.org/techniques/T1566/
- https://www.ic3.gov/
- https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-protection-about
- https://www.cisa.gov/eviction-strategies-tool

<a id="bt-ir-003"></a>

## bt-ir-003 - Data Breach Incident Response

*ATT&CK: T1567, T1041, T1530, T1078.004*

## Data Breach Incident Response

### Detection Signs

- Unusual database query patterns
- Large data exfiltration detected
- Unauthorized access to sensitive data
- DLP alerts triggered
- Dark web monitoring flags exposed data
- Third party notification of exposed data

### Immediate Actions

- Identify what data was accessed or exfiltrated
- Preserve all relevant logs and evidence
- Notify legal counsel and privacy officer
- Contain the breach (disable accounts, block IPs)
- Determine regulatory notification requirements
- Engage external forensics if needed

### Investigation

- Identify attack vector and timeline
- Determine scope of data accessed
- Review database audit logs
- Analyze network traffic for exfiltration
- Check for unauthorized account creation
- Review access control configurations
- Identify all affected data subjects

### Containment

- Disable compromised accounts
- Block attacker IP addresses
- Implement additional access controls
- Monitor for continued unauthorized access
- Rotate database credentials
- Review and tighten firewall rules

### Eradication

- Remove attacker access and persistence
- Patch exploited vulnerabilities
- Implement additional security controls
- Review and update access control policies
- Deploy additional monitoring

### Recovery

- Implement enhanced monitoring
- Conduct security awareness training
- Review and update security policies
- Prepare regulatory notifications
- Offer credit monitoring to affected individuals

### Log Sources

- Database audit logs
- Network traffic logs
- Authentication logs
- DLP logs
- Web application logs
- Cloud service logs

### Detection Queries

**Splunk - sensitive file access burst (object-access auditing required)**

```spl
index=windows sourcetype=WinEventLog:Security EventCode=4663 ObjectType=File
| eval sensitive=if(match(ObjectName,"(?i)(customer|payroll|hr|finance|legal|secret|pii|ssn)"),1,0)
| where sensitive=1
| bin _time span=1h
| stats dc(ObjectName) as files, sum(if(AccessMask=="0x1",1,0)) as reads by _time, ComputerName, SubjectUserName
| where files > 50
| sort - files
```

**Kusto - cloud storage bulk download**

```kusto
CloudAppEvents
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed")
| summarize Files = dcount(ObjectName), Bytes = sum(toint(RawDataSize)) by AccountId, IPAddress, bin(Timestamp, 1h)
| where Files > 500 or Bytes > 1000000000
| order by Files desc
```

### Severity and Decision Criteria

Data breach severity is a function of **data class, volume and legal exposure** - not of how the intrusion started:
- **P1** - special-category personal data (health, biometric, financial, credentials), regulated customer data, or trade secrets; or confirmed exfiltration outside the estate.
- **P2** - internal data with no regulatory hook, access confirmed but no exfiltration evidence.
- **P3** - suspicious access, no data confirmed.

"Exfiltration confirmed" requires network or cloud-side evidence. A database query alone proves access, not removal. Do not let anyone (including executives) turn "accessed" into "breached" without that evidence, or the notification decision becomes indefensible.

### Scope and Quantification

The output of this phase is a *number*: how many records, which fields, which subjects.
- **Database side**: audit logs (`SELECT`/`BULK`/`COPY`), query plans, row counts per statement, and whether the account had legitimate need.
- **File side**: 4663 reads, DLP, backup/index metadata; recover *deleted* files from snapshots to reconstruct what existed.
- **Cloud side**: M365 Unified Audit (`FileDownloaded`, `FileSyncDownloadedFull`), CloudTrail `GetObject`, Google Workspace `download`.
- **Network side**: egress volume per destination, pcap if available.

Reconcile the four sources. Attackers routinely delete local logs; the SIEM copy and cloud audit are usually the only complete record.

### Containment Trade-offs

The instinct to cut all access immediately can destroy your evidence and your ability to quantify the breach:
- **Preserve first, then contain**, unless exfiltration is still active - in that case block egress to the destination range, not the whole internet.
- **Keep the attacker's infrastructure logs** (cloud tenant, proxy, VPS) - they are often subpoena-worthy and disappear on a schedule.
- **Do not delete the compromised account** - disable it. Deletion removes the audit trail association and complicates legal hold.
- **Legal hold** must be applied to mailboxes, drives and logs *before* retention policies purge them (default retention is often 30-90 days).

### Legal, Comms and Regulatory

The SOC does not decide notification; it must supply the facts on time:
- **GDPR Art. 33**: 72 hours from awareness for personal-data breaches; Art. 34 for notifying data subjects when the risk is high.
- **US**: state breach laws (varying thresholds), SEC 8-K materiality (four business days), HIPAA (60 days), GLBA, and sector regulators.
- **Contracts**: customer notification clauses are often shorter than statutory deadlines - check the top 10 contracts first.
- **Privilege**: engage external counsel early so the forensic report can be structured under privilege where applicable.
- **Messaging**: one owner, factual, no speculation about attribution. Regulators and plaintiffs read public statements.

### Recovery Criteria

Close only when:
1. Attacker access is removed (accounts disabled, keys/tokens rotated, persistence eliminated, exposed service fixed).
2. Data is accounted for - volume and class documented, with the evidence behind both numbers.
3. Enhanced monitoring is in place for the exfiltration channels used (database, cloud storage, egress).
4. Legal hold and notification obligations are documented, with owners and dates.
5. A post-incident review has produced concrete control changes (DLP rules, least privilege on the DB account, egress filtering), tracked to completion.

### References

- https://attack.mitre.org/techniques/T1567/
- https://gdpr-info.eu/art-33-gdpr/
- https://www.sec.gov/rules/final/2023/33-11216.pdf
- https://www.nist.gov/privacy-framework

---

# Log analysis

<a id="bt-log-001"></a>

## bt-log-001 - Windows Security Event Log Analysis

## Windows Security Event Log Analysis

### Key Events

#### Authentication

- **4624** - Successful logon - Monitor for unusual logon types (Type 3=Network, Type 10=RemoteInteractive)
- **4625** - Failed logon - Brute force detection, count by source IP
- **4634** - Logoff - Session duration analysis
- **4648** - Explicit credential logon - runas, scheduled tasks and tools using stored creds; pass-the-hash usually appears as 4624 type 3 over NTLM, not as 4648
- **4672** - Special privileges assigned - the account holds admin-equivalent rights (fires on every admin logon, including service accounts)
- **4771** - Kerberos pre-auth failed - Kerberoasting detection
- **4776** - NTLM authentication - NTLM relay detection

#### Account Management

- **4720** - User account created - Unauthorized account detection
- **4722** - User account enabled - Dormant account activation
- **4724** - Password reset attempt - Account takeover detection
- **4728** - Member added to security group - Privilege escalation
- **4732** - Member added to local group - Local admin addition
- **4756** - Member added to universal group - Domain admin escalation

#### Policy Changes

- **4719** - Audit policy changed - Defense evasion detection
- **4739** - Domain policy changed - Security policy modification
- **4946** - Firewall rule changed - Network security modification

#### Process Execution

- **4688** - Process created - Suspicious process detection
- **4689** - Process exited - Process lifetime analysis

### Analysis Queries

**Brute Force Detection**

```spl
index=windows EventCode=4625 | stats count by IpAddress, TargetUserName | where count > 10 | sort -count
```

**Admin Logon Tracking**

```spl
index=windows EventCode=4672 | stats count by SubjectUserName, ComputerName | sort -count
```

**New Account Detection**

```spl
index=windows EventCode=4720 | table _time, ComputerName, SubjectUserName, TargetUserName
```

**Privilege Escalation**

```spl
index=windows (EventCode=4728 OR EventCode=4732 OR EventCode=4756) | table _time, ComputerName, MemberName, GroupName
```

**Policy Change Detection**

```spl
index=windows (EventCode=4719 OR EventCode=4739) | table _time, ComputerName, SubjectUserName
```

### Prerequisites and Configuration

These events exist only if auditing is enabled, and the defaults are far from sufficient:
- **Advanced Audit Policy** (not the legacy "Audit Policy"): enable *Logon/Logoff*, *Account Management*, *Policy Change*, *Privilege Use* (Success+Failure), *Detailed Tracking* (Process Creation), *Object Access* (only the subcategories you need - File System is expensive).
- **4688 with command line**: requires `Computer Configuration > Administrative Templates > System > Audit Process Creation > Include command line in process creation events`. Without it, 4688 tells you a process ran but not what it did.
- **PowerShell 4104** (Script Block) and 4103 (Module) are separate GPO settings under *Administrative Templates > Windows Components > Windows PowerShell*.
- **4672 caveat**: on modern Windows it fires for any token with admin-equivalent groups, which includes many service accounts - it is a "privileged logon" signal, not "domain admin logged in".

If you can, collect via Windows Event Forwarding (WEC) rather than per-host agents: it survives local log clearing and gives you a single subscription to maintain.

### Field Semantics and Pitfalls

The same concept has different field names depending on the collector: `IpAddress` (native), `IpAddress`/`SourceNetworkAddress` (varies by add-on), `src_ip` (CIM), `SourceIp` (Sentinel). Write queries against the field names your index actually has; copy-pasted SPL that silently returns nothing is the most common failure mode in this whole guide.

Event-specific traps:
- **4624 LogonType** drives meaning: 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 network-cleartext, 10 RDP, 11 cached. Type 3 from a workstation to a server is normal; type 3 *from* a server *to* another server with NTLM may not be.
- **4625 SubStatus**: `0xC000006A` bad password (account exists), `0xC0000064` no such user (enumeration), `0xC0000234` locked out, `0xC0000072` disabled. The distinction is free triage.
- **4634 vs 4647**: 4634 is logoff initiated by the system (session ended), 4647 is user-initiated logoff. Neither reliably pairs with 4624 without the `TargetLogonId`.
- **4672** on a domain controller is normal background; on a workstation it means a privileged logon just happened.
- **5140/5145** require *Audit File Share* / *Audit Detailed File Share*; both are high volume.

### Retention and Performance

Security log defaults (20 MB, overwrite) are far too small: a busy DC can wrap in minutes during an incident, which is exactly when the evidence disappears. Size for at least 7 days local, and forward to the SIEM for 90+ days hot and 1 year cold (many regulations require 1 year, some 6 months minimum).

Cost control: do not collect *Audit File System* 4663 estate-wide - it can exceed all other volume combined. Scope it to file servers with a SACL on the sensitive shares, and keep the SACL definition in configuration management, because it is invisible in the event itself.

### References

- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688
- https://learn.microsoft.com/en-us/windows/security/threat-protection/use-windows-event-forwarding-to-assist-in-intrusion-detection

<a id="bt-log-002"></a>

## bt-log-002 - Linux Authentication Log Analysis

## Linux Authentication Log Analysis

### Key Events

#### Authentication

- **Accepted publickey** - Successful SSH key authentication - Monitor source IPs
- **Accepted password** - Successful password authentication - Should be minimal
- **Failed password** - Failed password attempt - Brute force detection
- **Invalid user** - Invalid username attempt - Username enumeration
- **session opened** - User session started - Login tracking
- **session closed** - User session ended - Session duration

#### Sudo Activity

- **COMMAND** - Sudo command execution - Privileged command tracking
- **authentication failure** - Sudo auth failure - Unauthorized escalation
- **USER_START** - Sudo session started - Privilege use
- **USER_END** - Sudo session ended - Privilege use duration

### Analysis Queries

**Failed Logins**

```bash
grep 'Failed password' /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn | head -20
```

**Successful Logins**

```bash
grep 'Accepted' /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn
```

**Sudo Commands**

```bash
grep 'COMMAND' /var/log/auth.log | awk -F'COMMAND=' '{print $2}' | sort | uniq -c | sort -rn
```

**Invalid Users**

```bash
grep 'Invalid user' /var/log/auth.log | awk '{print $8}' | sort | uniq -c | sort -rn
```

**Root Logins**

```bash
grep 'Accepted.*root' /var/log/auth.log
```

**Login Timeline**

```bash
grep -E '(Accepted|Failed)' /var/log/auth.log | awk '{print $1,$2,$3}' | uniq -c
```

### Prerequisites and Configuration

Linux authentication evidence is split across several files and daemons, and which one has the answer depends on the distro:
- `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL/CentOS) - sshd, sudo, su, PAM.
- **journald** (`journalctl -u ssh`) - the source of truth on systemd distros; the text files may be a filtered subset.
- **auditd** - `execve`, `USER_AUTH`, `USER_LOGIN` records; the only place you get reliable `auid` (the *original* login user) across `su`/`sudo`.
- **wtmp/btmp** (`last`, `lastb`) - logins and failed logins; binary, easy to tamper with.
- **sshd_config `LogLevel VERBOSE`** - adds the key fingerprint to accepted publickey lines, which is how you tell "legit key" from "attacker key".

If you run containers, none of this covers them: you need the container runtime's audit or eBPF telemetry.

### Field Semantics and Pitfalls

The messages are free text, so parsing is fragile. Match on structure, not on exact phrasing:
- `Failed password for invalid user X` means the *username did not exist* (enumeration); `Failed password for X` means it did. Treat them differently.
- `Accepted publickey for X` with `LogLevel VERBOSE` gives `SHA256:...` - inventory those fingerprints; an unknown key is a finding even if the login "looked normal".
- **sudo** lines carry `COMMAND=/bin/...` - the command is what matters, not the fact that sudo was used. Also watch `user NOT in sudoers`, which is privilege-escalation probing.
- **root login**: `PermitRootLogin prohibit-password` still allows key-based root; `Accepted publickey for root` deserves a look regardless.
- **Timestamps**: rsyslog may write local time, journald UTC, auditd epoch. Mixing them silently corrupts every timeline you build - normalize on ingest.

### Retention and Performance

`logrotate` defaults (4 weeks, compressed) are usually enough for local forensics but not for compliance. Keep at least 90 days locally on servers that matter and ship everything to the SIEM; auth logs are small, so there is no reason to sample them.

The expensive part is `auditd`, not syslog: a broad `-a always,exit -F arch=b64 -S execve` rule generates enormous volume. Scope the rules to privileged users, sensitive paths and the syscalls you actually need, and test the volume before enabling estate-wide.

### References

- https://www.freedesktop.org/software/systemd/man/journalctl.html
- https://man7.org/linux/man-pages/man5/auditd.conf.5.html
- https://www.openbsd.org/faq/pf/logs.html
- https://www.sans.org/white-papers/36637/

<a id="bt-log-003"></a>

## bt-log-003 - Web Server Log Analysis

## Web Server Log Analysis

### Key Events

#### Access Patterns

- **200** - Successful request - Normal operation
- **301/302** - Redirect - May indicate path enumeration
- **400** - Bad request - Malformed input detection
- **401** - Unauthorized - Authentication failure
- **403** - Forbidden - Access attempt to restricted resource
- **404** - Not found - Directory/file enumeration
- **500** - Server error - Potential vulnerability exploitation

#### Attack Indicators

- **SQLi** - Look for: union, select, insert, update, delete, drop, --, '
- **XSS** - Look for: <script, onerror, onload, javascript:
- **Command Injection** - Look for: ;, |, &, `, $, whoami, cat, ls
- **Path Traversal** - Look for: ../, ..\, %2e%2e
- **Scanner** - Look for: nikto, sqlmap, nmap, burp in User-Agent

### Analysis Queries

**Top IPS**

```bash
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head -20
```

**Error 404**

```bash
awk '$9 == 404 {print $7}' access.log | sort | uniq -c | sort -rn | head -20
```

**SQL Injection**

```bash
grep -iE '(union|select|insert|update|delete|drop|--|)' access.log
```

**XSS Attempts**

```bash
grep -iE '(<script|onerror|onload|javascript:)' access.log
```

**Scanner Detection**

```bash
grep -iE '(nikto|sqlmap|nmap|burp)' access.log
```

**Large Responses**

```bash
awk '$10 > 1000000 {print $1,$7,$10}' access.log | sort -k3 -rn
```

### Prerequisites and Configuration

Default access-log formats throw away the two fields you need most: the **query string** and the **response size/time**. Configure them explicitly:
- nginx: `log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_time $upstream_response_time';` - `$request` includes the query string.
- Apache: `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D` - `%r` is the full request line.
- Always log a **request id** and propagate it to the application log, or you cannot correlate a 500 with the code path that produced it.

Behind a proxy/CDN, the client IP is in `X-Forwarded-For`, which is client-controlled and must be accepted only from trusted hops. Log both the socket IP and the header, and decide which one you trust.

### Field Semantics and Pitfalls

- **Status codes are ambiguous without context**: a 200 can be an injection success or a soft-404 page; a 500 can be an attack or a broken deploy. Baseline status by endpoint, not globally.
- **404 floods** are usually scanners, but a sudden 404 spike on one path can also be an application change. Correlate with deploy times.
- **URL-encoded payloads**: match after decoding, and decode exactly once (double-encoded payloads are a known evasion).
- **Log injection**: if you render user input into logs or the SIEM, an attacker can forge lines. Trust the structured fields, not the raw message.
- **PII in URLs**: query strings frequently contain tokens, emails and search terms. Treat web logs as personal data and set retention accordingly.
- **Bytes vs hits**: a small number of large responses (data export) and a large number of small ones (enumeration) are different incidents; collect `body_bytes_sent`.

### Retention and Performance

Web logs are the highest-volume source in most estates. Practical approach: 30-90 days hot for full logs, 1 year cold for aggregated (per-IP/per-path counts), and always keep the raw logs for the days around an incident - they are the only way to reconstruct a request.

Sampling is acceptable for volumetric analytics but never for security: a single malicious request in a 1:1000 sample is invisible. If volume forces a choice, aggregate instead of sample.

### References

- https://nginx.org/en/docs/http/ngx_http_log_module.html
- https://httpd.apache.org/docs/2.4/logs.html
- https://owasp.org/www-project-top-ten/
- https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

<a id="bt-log-004"></a>

## bt-log-004 - Firewall Log Analysis

## Firewall Log Analysis

### Key Events

#### Connection Events

- **ALLOW** - Permitted connection - Baseline for normal traffic
- **DENY** - Blocked connection - May indicate attack or misconfiguration
- **DROP** - Silently dropped - Stealth blocking

#### Attack Indicators

- **port_scan** - Multiple connection attempts to different ports from same IP
- **brute_force** - Repeated connections to same port (22, 3389, 80, 443)
- **ddos** - High volume connections from multiple IPs to same target
- **data_exfiltration** - Large outbound data transfers to unusual destinations
- **c2_communication** - Regular beaconing patterns to external IPs

### Analysis Queries

**Blocked IPS**

```bash
grep 'DENY' firewall.log | awk '{print $3}' | sort | uniq -c | sort -rn | head -20
```

**Top Blocked Ports**

```bash
grep 'DENY' firewall.log | awk '{print $5}' | sort | uniq -c | sort -rn | head -20
```

**Port Scan Detection**

```bash
grep 'DENY' firewall.log | awk '{print $3}' | sort | uniq -c | awk '$1 > 50' | sort -rn
```

**Large Transfers**

```bash
awk '$NF > 1000000 {print $0}' firewall.log
```

**Beaconing Detection**

```bash
grep 'ALLOW' firewall.log | awk '{print $3,$5}' | sort | uniq -c | sort -rn | head -20
```

### Prerequisites and Configuration

A firewall log is only useful if you know what it does *not* contain:
- **Allowed traffic** is often not logged at all (performance). "No deny events" then means "nothing was blocked", not "nothing happened".
- **NAT** rewrites addresses; decide whether you log pre- or post-NAT, and keep it consistent, or your internal/external correlation breaks.
- **Sampling**: many platforms sample NetFlow (1:1000 is common). Scans and single-packet events disappear entirely.
- **Syslog/UDP loss** is real under load - compare counters with the device's own export stats.
- **Time**: enforce NTP on every device; a 30-second skew destroys correlation with authentication logs.

Collect both flow data (NetFlow/IPFIX/Zeek) and policy logs where possible: flows give volume and topology, policy logs give verdict and rule id.

### Field Semantics and Pitfalls

- **`deny` counts are dominated by internet background noise** (SMB 445, RDP 3389, SSH 22). Volume thresholds on denies measure the internet, not your risk.
- **Asymmetry**: a connection with bytes in one direction only is a scan, a beacon, or a broken flow export - check `packets`/`bytes` per direction before concluding.
- **Beaconing** is a timing problem: look for low jitter in connection intervals to a rare destination, not for a specific port. Jitter-tolerant C2 (30-60s +/- 20%) defeats naive periodicity tests; use histogram/entropy over hours.
- **Port 53/123/443 to unusual destinations** is the highest-value subset: DNS, NTP and HTTPS are allowed almost everywhere, which is why they are used for tunnelling and C2.
- **Internal-to-internal flows** are usually invisible in perimeter logs. If you only have the edge firewall, you cannot see lateral movement at all.

### Retention and Performance

Flow data is compact enough for 90-180 days at full fidelity if you aggregate smartly: keep 5-tuple records for 30 days, then per-host/per-destination aggregates. Firewall policy logs are the opposite - huge and low-value; keep 30 days hot and aggregate the rest.

The single most useful derived dataset is a **daily per-host egress baseline** (bytes, destinations, ports). It is small, cheap to retain for a year, and it is what makes exfiltration and beaconing detection possible after the raw flows are gone.

### References

- https://www.nist.gov/publications/guide-incident-handling
- https://docs.zeek.org/en/master/logs/conn.html
- https://www.rfc-editor.org/rfc/rfc7011
- https://www.cisecurity.org/controls/network-monitoring-and-defense

---

# Hardening

<a id="bt-harden-001"></a>

## bt-harden-001 - Windows Server Hardening

## Windows Server Hardening

### Hardening Steps

#### Account Policies

- Set minimum password length to 14+ characters and enable a banned-password list (custom dictionary + Have I Been Pwned feed)
- Enforce password complexity requirements
- Set maximum password age to 0 (no forced expiry) and block breached passwords instead - forced rotation measurably produces weaker passwords (NIST SP 800-63B)
- Set account lockout threshold to 5 attempts
- Set account lockout duration to 30 minutes
- Enable password history (24 passwords remembered)
- Disable guest account
- Rename default administrator account

#### Audit Policies

- Enable audit: Logon/Logoff - Success and Failure
- Enable audit: Account Management - Success and Failure
- Enable audit: Policy Change - Success and Failure
- Enable audit: Privilege Use - Success and Failure
- Enable audit: Process Tracking - Success
- Enable audit: System - Success and Failure
- Enable PowerShell logging (Module, ScriptBlock, Transcription)
- Enable command line process auditing

#### Security Options

- Disable anonymous enumeration of shares
- Restrict anonymous access to named pipes
- Enable UAC (User Account Control)
- Disable remote registry service
- Disable unnecessary services
- Enable Windows Firewall
- Configure Windows Defender
- Enable Secure Boot

#### Network Security

- Disable SMBv1
- Enable SMB signing
- Disable LLMNR
- Disable NetBIOS over TCP/IP
- Enable LDAPS for Active Directory
- Configure IPSec for sensitive communications
- Disable unnecessary network protocols
- Enable DNSSEC

#### Powershell Security

- Set PowerShell execution policy to RemoteSigned
- Enable PowerShell logging (Module Logging)
- Enable PowerShell Script Block Logging
- Enable PowerShell Transcription
- Constrain PowerShell language mode for non-admins
- Remove PowerShell v2
- Implement AppLocker/WDAC rules
- Monitor PowerShell execution with Sysmon

### Verification Commands

**Check Password Policy**

```bash
net accounts
```

**Check Audit Policy**

```bash
auditpol /get /category:*
```

**Check Smbv1**

```powershell
Get-SmbServerConfiguration | Select EnableSMB1Protocol
```

**Check Firewall**

```powershell
Get-NetFirewallProfile | Select Name, Enabled
```

**Check Defender**

```powershell
Get-MpComputerStatus | Select AMServiceEnabled, RealTimeProtectionEnabled
```

**Check Services**

```powershell
Get-Service | Where-Object {$_.StartType -eq 'Disabled'}
```

### Compatibility and Rollback

Every control on this list has a blast radius, and the ones with the largest are the ones auditors ask for first:
- **SMB signing / disabling SMBv1** breaks old NAS appliances, printers, and some backup targets. Inventory SMBv1 clients before disabling, and expect a two-phase rollout.
- **Restricting NTLM** breaks legacy applications and appliances that authenticate over NTLM (older MFPs, some Java apps, some monitoring). Use *Audit NTLM* first (`Network security: Restrict NTLM: Audit`), collect for two weeks, then enforce with an exception list.
- **LAPS** requires a schema extension and a client-side extension on every host; deploying it half-way gives you a false sense of coverage.
- **AppLocker/WDAC** will block line-of-business software if the rule set is built from a default template without an audit phase.

Rollback is a GPO backup plus a tested restore path, not "we will revert the change". Back up the GPO object, export the registry baseline, and deploy to a pilot ring before the estate.

### Implementation at Scale

Do not hand-configure servers. Use one of:
- **GPO** for domain-joined Windows, with the CIS/Microsoft Security Baseline imported and then *differenced* against your needs - importing a baseline unedited guarantees a wave of breakage.
- **Intune/DSC/Ansible** for cloud and non-domain hosts, so the same control has the same value everywhere.

Drift is the real enemy: a control is only in place if it is re-verified continuously. Script the verification commands from this guide into a weekly job and alert on deviation; a spreadsheet snapshot from last quarter is not evidence.

### Exceptions and Risk Acceptance

Some controls cannot be applied to some systems, and pretending otherwise produces shadow IT. Record each exception with:
- the control and the affected host group;
- the compensating control actually in place (network segmentation, extra monitoring, jump host);
- an owner and an expiry date;
- the review cadence.

Audit findings are satisfied by *documented, approved* exceptions; they are not satisfied by a silent "we skipped that one". An exception register is also how you avoid re-litigating the same legacy app every audit cycle.

### References

- https://www.cisecurity.org/benchmark/microsoft_windows_server
- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview
- https://pages.nist.gov/800-63-4/sp800-63b.html
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/

<a id="bt-harden-002"></a>

## bt-harden-002 - Linux Server Hardening

## Linux Server Hardening

### Hardening Steps

#### Ssh Hardening

- Disable root login (PermitRootLogin no)
- Use SSH key-based authentication only
- Disable password authentication (PasswordAuthentication no)
- Change default SSH port
- Implement fail2ban for SSH
- Use SSH protocol 2 only
- Set login grace time to 60 seconds
- Limit MaxAuthTries to 3

#### File Permissions

- Set /etc/passwd to 644
- Set /etc/shadow to 640
- Set /etc/ssh/sshd_config to 600
- Set /boot/grub/grub.cfg to 600
- Disable SUID binaries where not needed
- Implement file integrity monitoring (AIDE)
- Configure umask to 027
- Set proper permissions on cron directories

#### Service Hardening

- Disable unnecessary services
- Enable automatic security updates
- Configure firewall (iptables/nftables)
- Disable USB storage if not needed
- Enable audit logging (auditd)
- Configure log rotation
- Implement resource limits
- Enable SELinux/AppArmor

#### Network Security

- Configure iptables/nftables firewall
- Disable IP forwarding if not needed
- Enable TCP SYN cookies
- Disable ICMP redirects
- Implement rate limiting
- Configure network segmentation
- Enable logging for dropped packets
- Implement fail2ban

#### User Management

- Implement password aging policies
- Set minimum password length to 14
- Configure account lockout
- Remove unnecessary user accounts
- Implement sudo with logging
- Use PAM for authentication
- Configure session timeouts
- Implement centralized authentication (LDAP/AD)

### Verification Commands

**Check Ssh Config**

```bash
sshd -T | grep -E 'permitrootlogin|passwordauthentication|protocol'
```

**Check Firewall**

```bash
iptables -L -n -v
```

**Check Services**

```bash
systemctl list-unit-files --state=enabled
```

**Check Open Ports**

```bash
ss -tlnp
```

**Check Failed Logins**

```bash
lastb | head -20
```

**Check Suid Files**

```bash
find / -perm -4000 -type f 2>/dev/null
```

### Compatibility and Rollback

- **Key-only SSH** (`PasswordAuthentication no`) breaks CI/CD runners, legacy automation and disaster-recovery console access unless keys are distributed first. Keep one break-glass account with a documented, monitored exception, or accept lockout risk.
- **SELinux/AppArmor enforcing** exposes application bugs that were hidden in permissive mode. Run permissive for a week, collect denials, write policy, then enforce - never flip it in production without that cycle.
- **sysctl hardening** (`rp_filter=1`, `accept_redirects=0`) breaks asymmetric routing and some load-balanced/VPN topologies. Check the network path before applying estate-wide.
- **Removing packages** breaks dependencies silently. Use `rpm -q --whatrequires` / `apt rdepends` before removal, and keep a snapshot.

Rollback: configuration management gives you the previous state; make sure it is a *tested* path (restore the VM snapshot or re-apply the previous playbook), not a hope.

### Implementation at Scale

- **Ansible/Chef/Puppet** for configuration; a shell script that "hardens" a host is unmaintainable and unauditable.
- **OpenSCAP / Lynis** for continuous verification against a benchmark; wire the results into the same alerting as the rest of the estate.
- **Immutable images** for servers: harden the base image once, rebuild rather than patch drift. This is the only approach that scales past a few hundred hosts.
- **sudoers via configuration management**, with `visudo -c` validation in CI - a syntax error in sudoers locks everyone out of privilege escalation, including you.

### Exceptions and Risk Acceptance

Typical legitimate exceptions: legacy applications requiring password SSH, vendor appliances with fixed accounts, and workloads that need raw sockets or unconfined SELinux. Each needs a compensating control (network ACL, jump host, extra audit rules) and an expiry.

Keep the exception list in the same repository as the hardening code, so a reviewer can see both the rule and its documented deviation in one diff.

### References

- https://www.cisecurity.org/benchmark/distribution_independent_linux
- https://www.open-scap.org/
- https://csrc.nist.gov/pubs/sp/800/123/final
- https://man7.org/linux/man-pages/man5/sudoers.5.html

<a id="bt-harden-003"></a>

## bt-harden-003 - Web Application Hardening

## Web Application Hardening

### Hardening Steps

#### Security Headers

- Implement Content-Security-Policy (CSP)
- Set X-Content-Type-Options: nosniff
- Set X-Frame-Options: DENY or SAMEORIGIN
- Set X-XSS-Protection: 0 - the legacy browser filter is deprecated, can itself introduce XSS, and is superseded by CSP
- Set Strict-Transport-Security (HSTS)
- Set Referrer-Policy: strict-origin-when-cross-origin
- Set Permissions-Policy for camera, microphone, geolocation
- Remove server version headers

#### Authentication

- Implement multi-factor authentication (MFA)
- Enforce strong password policies
- Implement account lockout after failed attempts
- Use bcrypt/scrypt/Argon2 for password hashing
- Implement session management (timeout, regeneration)
- Use secure cookie flags (HttpOnly, Secure, SameSite)
- Implement CAPTCHA for login forms
- Monitor for credential stuffing attacks

#### Input Validation

- Validate all user input on server side
- Implement parameterized queries for database
- Use output encoding for all dynamic content
- Implement file upload restrictions
- Validate Content-Type headers
- Implement request size limits
- Use allowlists instead of blocklists
- Implement CSRF tokens for all forms

#### API Security

- Implement API authentication (OAuth2, JWT)
- Use rate limiting on all endpoints
- Implement input validation for all parameters
- Use HTTPS for all API communications
- Implement API versioning
- Use CORS policies
- Implement request/response logging
- Use API gateway for centralized security

#### Error Handling

- Implement custom error pages
- Do not expose stack traces in production
- Log errors securely (no sensitive data)
- Implement centralized error logging
- Use generic error messages for users
- Monitor error rates for anomalies
- Implement health check endpoints
- Use structured logging format

### Verification Commands

**Header Check**

```bash
curl -I https://example.com
```

**SSL Check**

```bash
testssl.sh https://example.com
```

**Security Scanner**

```bash
nikto -h https://example.com
```

**WAF Test**

```bash
sqlmap -u 'https://example.com/search?q=test'
```

**XSS Test**

```bash
xsstrike -u 'https://example.com/search?q=test'
```

**CSRF Test**

```bash
Burp Suite: Engagement tools > Generate CSRF PoC
```

### Compatibility and Rollback

The controls that break applications are the ones that actually work:
- **CSP** breaks inline scripts, `eval`, and third-party widgets. Roll out with `Content-Security-Policy-Report-Only`, collect violations for two weeks, then enforce. A strict CSP without `unsafe-inline` is a project, not a header.
- **HSTS** with `preload` is effectively irreversible for the domain and every subdomain - do not submit to the preload list until all subdomains are HTTPS-only.
- **`SameSite=Strict`** breaks SSO redirects and cross-site flows; `Lax` is the usual compromise, with `None; Secure` only where genuinely required.
- **Restrictive CORS** breaks partner integrations that rely on wildcard origins. Allowlist explicitly and version the list.

Rollback for headers is trivial (remove the header); rollback for preload and for cookie scoping changes is not. Sequence accordingly.

### Implementation at Scale

- Set headers at the **edge** (reverse proxy/CDN/WAF) as well as in the app, and verify the effective response - the app can silently overwrite them.
- Put a **baseline scan in CI** (ZAP baseline, nuclei templates) so a missing header fails the build instead of being found in next year's pentest.
- Keep a **test suite for auth flows** (login, MFA, logout, session rotation) that runs on every deploy; session handling regressions are the most common way a hardened app becomes soft again.
- Treat the CSP as code: versioned, reviewed, with a violation-report sink that someone actually reads.

### Exceptions and Risk Acceptance

Legitimate exceptions exist for legacy pages that cannot run without `unsafe-inline`, partner embeds, and third-party scripts with no SRI. In each case:
- scope the exception to the specific path or origin, not the whole site;
- set an expiry and a migration ticket;
- compensate with output encoding and a WAF rule for the affected path.

A site-wide CSP exception is equivalent to having no CSP, and it is the first thing an attacker checks.

### References

- https://owasp.org/www-project-secure-headers/
- https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
- https://owasp.org/www-project-application-security-verification-standard/

---

# Worked scenarios

<a id="bt-scenario-001"></a>

## bt-scenario-001 - Microsoft Exchange Server Vulnerabilities - Detection and Response (2021)

## Exchange Vulnerability Detection and Response

### Vulnerability Summary
- **CVEs**: CVE-2021-26855, CVE-2021-26857, CVE-2021-26858, CVE-2021-27065
- **Impact**: Remote Code Execution
- **Date**: March 2021

### Detection Methods

#### 1. Microsoft Detection Script
```powershell
$logs = Get-Content "C:\Program Files\Microsoft\Exchange Server\V15\Logging\HttpProxy\Ecp\*.log"
$suspicious = $logs | Select-String "ServerInfo~"
```

#### 2. YARA Rule
```yara
rule Exchange_Webshell {
    strings:
        $s1 = "aspx"
        $s2 = "eval"
        $s3 = "Request"
    condition:
        $s1 and $s2 and $s3
}
```

#### 3. Sigma Rule
```yaml
title: Exchange Webshell Detection
detection:
    selection:
        EventID: 4688
        NewProcessName|contains: 'aspx'
    condition: selection
```

#### 4. Network Detection
```bash
alert tcp any any -> $HOME_NET 443 (msg:"Exchange SSRF"; content:"/ecp/"; sid:1000001;)
```

### Response Actions

#### Immediate (0-4 hours)
1. Apply Microsoft patches
2. Check for web shells
3. Isolate if compromised

#### Short-term (4-24 hours)
1. Review all logs
2. Rotate credentials
3. Check for lateral movement

#### Long-term (1-7 days)
1. Implement monitoring
2. Security assessment
3. Incident report

### IOCs
```
Web shells: aspnet_client.aspx
POST: /ecp/proxyLogon.ecp
Files: C:\inetpub\wwwroot\aspnet_client\*.aspx
```

### What a Strong Analyst Adds

The report in this record is a good skeleton; a senior analyst adds four things the skeleton cannot:
1. **A decision log with timestamps.** Every containment action (who approved isolating the DC, when, why) is recorded as it happens. After the incident, "we decided X at 10:42" is what legal, insurance and the board ask for.
2. **Evidence-backed scope.** "3 servers, 12,479 files" is an assertion; the defensible version cites the event source for each number (4663 counts, EDR file-modify rate, backup catalog). Without that, the number changes every time someone re-reads the logs.
3. **Order-of-operations reasoning.** Block the C2 before isolating, or after? Revoke sessions before resetting passwords, or after? Each has a cost, and the report should say which trade-off was taken and why.
4. **A verification step for every action.** "Isolated the fileserver" is only true if the host stopped talking to the DC and the backup target - verify, do not assume.

### Common Mistakes

- **Powering off** the encrypted host: destroys memory, the keys, and the ransom note. Isolate the network instead.
- **Resetting passwords before revoking sessions/tokens**: the attacker re-authenticates with the stolen session and you conclude "the reset did not work".
- **Blocking the C2 immediately** when encryption has just started: you lose the operator's entry point. A short, approved monitoring window is often worth more than 20 minutes of stopped encryption.
- **Trusting the backup catalog** without restoring a test file to an isolated network.
- **Treating "we have EDR" as coverage**: check which hosts actually had the agent running during the encryption.

### References

- https://www.cisa.gov/stopransomware
- https://www.nist.gov/privacy-framework
- https://attack.mitre.org/techniques/T1486/

<a id="bt-scenario-002"></a>

## bt-scenario-002 - SolarWinds Threat Hunting Campaign (2020-2021)

## SolarWinds Threat Hunting Campaign

### Hunting Objective
- **Target**: SUNBURST backdoor
- **Date**: December 2020
- **Scope**: Enterprise-wide

### Hunting Queries

#### 1. Splunk - DNS Queries
```splunk
index=dns query="*avsvmcloud.com"
| stats count by src_ip, query
| where count > 10
```

#### 2. Splunk - Network Connections
```splunk
index=network dest_port=443 dest_ip=18.214.0.0/16
| stats count by src_ip, dest_ip
```

#### 3. Microsoft Defender
```kusto
DeviceProcessEvents
| where FileName == "SolarWinds.Orion.Core.BusinessLayer.dll"
| project Timestamp, DeviceName, FileName
```

#### 4. CrowdStrike Falcon
```fql
#event_simpleName=ProcessRollup2 FileName="SolarWinds*"
| groupBy([aid, FileName], function=([count(aid)]))
```

### Detection Rules

#### Sigma Rule
```yaml
title: SolarWinds SUNBURST Detection
detection:
    selection:
        EventID: 1
        Image|contains: 'SolarWinds'
    condition: selection
```

#### YARA Rule
```yara
rule SUNBURST {
    strings:
        $s1 = "SolarWinds.Orion.Core.BusinessLayer"
        $s2 = "avsvmcloud.com"
    condition:
        $s1 or $s2
}
```

### Response Actions
1. Isolate SolarWinds servers
2. Rotate all credentials
3. Review all access logs
4. Implement monitoring
5. Threat intelligence integration

### What a Strong Analyst Adds

The example's detection content is illustrative and would not survive production: the YARA rule matches any `.aspx` file containing `eval` and `Request`, which is most of ASP.NET, and the Sigma rule keys on a filename substring that attackers control. A real ProxyLogon investigation does this instead:
1. **Confirm the SSRF path.** CVE-2021-26855 is an unauthenticated SSRF through `/ecp/`; the Exchange `HttpProxy\Ecp` logs contain `ServerInfo~` and the attacker-controlled `X-BEResource` cookie. Absence of that string in the logs of a patched-but-exploited server is common - the logs rotate fast, so capture them early.
2. **Hunt webshells by behaviour, not by name.** Files written under `C:\inetpub\wwwroot\aspnet_client\` after the patch date, `w3wp.exe` spawning `cmd.exe`/`powershell.exe`, and `cscript`/`powershell` writing to the web root are far better signals than a filename list.
3. **Check for the follow-on**: credential dumping (the exploit gives SYSTEM on the Exchange box), lateral movement to DCs, and mailbox export.
4. **Patch order matters**: patch, then hunt, then rotate credentials - rotating first can tip off the actor before you have found the webshell.

### Detection Rules That Actually Work

**Sigma - IIS worker spawning a shell (the durable signal)**

```yaml
title: IIS Worker Process Spawning Shell
id: 3e7a1c62-5b40-4f19-8d27-6a9c2e4b1f08
status: stable
description: w3wp.exe created cmd.exe or powershell.exe - webshell or Exchange exploitation follow-on.
references:
  - https://attack.mitre.org/techniques/T1505/003/
author: blue-team
date: 2026/11/30
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\w3wp.exe'
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\cscript.exe'
  condition: selection
falsepositives:
  - Legacy ASP applications that shell out
level: critical
tags:
  - attack.persistence
  - attack.t1505.003
```

**YARA - webshell in the Exchange web root (scoped, not keyword soup)**

```yara
rule Exchange_Webshell_Generic
{
    meta:
        description = "Server-side script under the Exchange web root with request-controlled execution"
        author = "blue-team"
        date = "2026-11-30"
    strings:
        $a1 = "Request[" ascii nocase
        $a2 = "Request.Form" ascii nocase
        $a3 = "Request.QueryString" ascii nocase
        $b1 = "ProcessStartInfo" ascii
        $b2 = "Assembly.Load" ascii
        $b3 = "eval(" ascii nocase
        $b4 = "Execute(" ascii nocase
    condition:
        filesize < 200KB and 1 of ($a*) and 1 of ($b*)
}
```

### References

- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-26855
- https://www.microsoft.com/security/blog/2021/03/02/hafnium-targeting-exchange-servers/
- https://attack.mitre.org/techniques/T1505/003/

<a id="bt-scenario-003"></a>

## bt-scenario-003 - A SOC analyst detects and responds to an active ransomware attack in progress.

*severity: critical | ATT&CK: T1110.001, T1021.002, T1486*

## Incident Response Report - Ransomware Attack

### Incident Summary
- **Type**: Ransomware Attack
- **Severity**: CRITICAL
- **Status**: Active
- **Affected Systems**: 3 servers, 12,479 files

### Attack Timeline
```
10:15:23 - Brute force attack begins
10:23:45 - Successful VPN login
10:24:00 - Internal reconnaissance
10:25:30 - Lateral movement to fileserver
10:26:45 - Domain controller compromise
10:30:00 - Ransomware execution
10:30:30 - File encryption begins
10:31:00 - Ransom note dropped
```

### Immediate Actions (First 15 Minutes)

#### 1. Isolate Affected Systems
```bash
# Network isolation
# Block compromised VPN account
# Isolate affected servers
```

#### 2. Preserve Evidence
```bash
# Memory dumps
winpmem.exe memory.dmp

# Network captures
tcpdump -i eth0 -w incident.pcap

# Log collection
wevtutil epl Security C:\evidence\security.evtx
```

#### 3. Notify Stakeholders
```
- CISO
- Legal team
- Executive management
- Law enforcement (if required)
```

### Containment Actions

#### 1. Block Attacker Infrastructure
```
Firewall rules:
- Block 203.0.113.66
- Block c2.example.com domain

VPN:
- Disable admin@company.com account
- Force disconnect all VPN sessions
```

#### 2. Isolate Affected Systems
```
- Disconnect fileserver from network
- Isolate domain controller
- Preserve forensic images
```

### Eradication
```
1. Reset all domain admin passwords
2. Reset krbtgt password (twice)
3. Remove persistence mechanisms
4. Patch vulnerabilities
5. Deploy endpoint protection
```

### Recovery
```
1. Restore from backups (verify clean)
2. Rebuild affected servers
3. Implement additional monitoring
4. Conduct lessons learned
```

### IOCs
```
Attacker IP: 203.0.113.66
Compromised account: admin@company.com
Ransomware extension: .encrypted
Bitcoin wallet: 1ExampleRansomWalletXXXXXXXXXXXXXXX
C2 domain: c2.example.com
```

### Lessons Learned
- Implement MFA on VPN
- Deploy EDR solution
- Improve monitoring coverage
- Conduct regular tabletop exercises

### What a Strong Analyst Adds

The SolarWinds hunt in this record is a good starting point but stops at the DLL name, which is exactly what the actor controlled. A complete hunt covers four layers:
1. **Supply chain integrity**: Orion platform version and the hash of `SolarWinds.Orion.Core.BusinessLayer.dll` against the vendor's published list; the backdoored DLL was signed, so signature checks are not enough.
2. **Network**: DNS queries to `avsvmcloud[.]com` and its DGA-like subdomains, plus HTTPS beaconing from `SolarWinds.BusinessLayerHost.exe`. The beacon used a long dormancy period (up to two weeks), so a 24-hour search window proves nothing.
3. **Identity follow-on**: SUNBURST led to SAML token forgery (Golden SAML) in some victims. Check for anomalous ADFS token signing, new federation trusts, and service principal changes.
4. **Scope by exposure, not by hope**: every host running the Orion platform, including the ones "not in production" and the ones in the DMZ, is in scope until proven otherwise.

### Common Mistakes

- Searching only for the DLL filename or `SolarWinds*` process names: renamed copies and in-memory execution defeat both.
- Concluding "we patched in December, so we are clean" - the backdoor had a dormancy period and the patch did not remove it.
- Ignoring the identity layer: the valuable follow-on was not the backdoor itself but the forged tokens it enabled.
- Treating DNS logs as optional: without them, the only remaining evidence is the DLL hash, which is a single point of failure.
- Rotating credentials before scoping the federation trust, which invalidates your ability to tell which tokens were forged.

### References

- https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-008a
- https://www.microsoft.com/security/blog/2020/12/18/using-microsoft-defender-to-investigate-and-respond-to-the-solarwinds-supply-chain-attack/
- https://attack.mitre.org/techniques/T1195/002/

<a id="bt-scenario-004"></a>

## bt-scenario-004 - How to set up a Security Operations Center (SOC)?

## SOC Setup Guide

### Infrastructure Components
```
1. SIEM (Security Information and Event Management)
   - Splunk, Elastic SIEM, IBM QRadar
   - Log collection and correlation
   - Alert management

2. EDR (Endpoint Detection and Response)
   - CrowdStrike, Carbon Black, SentinelOne
   - Endpoint monitoring
   - Threat detection

3. NDR (Network Detection and Response)
   - Darktrace, Vectra, Cisco Stealthwatch
   - Network traffic analysis
   - Anomaly detection

4. SOAR (Security Orchestration, Automation, and Response)
   - Phantom, Demisto, Swimlane
   - Playbook automation
   - Incident response
```

### Log Sources
```
- Firewall logs
- IDS/IPS logs
- Windows Event Logs
- Linux syslog
- Web server logs
- Database logs
- Application logs
- Cloud service logs
```

### Detection Rules
```yaml
# Example: Brute Force Detection
rule:
  name: Brute Force Login
  condition:
    event.type: "authentication"
    event.outcome: "failure"
  threshold:
    count: 5
    time_window: 5m
  severity: high

# Example: Lateral Movement
rule:
  name: Lateral Movement
  condition:
    event.type: "authentication"
    source.ip: "10.0.0.0/8"
    destination.ip: "10.0.0.0/8"
  threshold:
    count: 10
    time_window: 10m
  severity: critical
```

### Incident Response Playbooks
```
1. Phishing Response
   - Isolate affected mailbox
   - Block malicious URLs
   - Notify affected users
   - Scan endpoints

2. Malware Response
   - Isolate infected systems
   - Collect evidence
   - Remove malware
   - Restore from backup

3. Data Breach Response
   - Contain breach
   - Assess impact
   - Notify stakeholders
   - Remediate vulnerabilities
```

### Metrics and KPIs
```
- Mean Time to Detect (MTTD)
- Mean Time to Respond (MTTR)
- False positive rate
- Alert volume
- Incident closure rate
```

### Tools
- Splunk
- Elastic Stack
- CrowdStrike
- Darktrace
- Phantom
- TheHive

### What a Strong Analyst Adds

The SOC setup in this record lists the components; what separates a working SOC from a tool collection is measurement and process:
1. **Coverage is measured against telemetry, not against ATT&CK in the abstract.** For each technique, ask: do we have the log source, is it enabled on the assets that matter, and do we have a detection with a known false-positive rate? Techniques without telemetry are not "covered" by a rule that can never fire.
2. **Detections are code.** Version-controlled, reviewed, tested against sample events, with an owner and a last-tuned date. A detection that nobody owns decays into noise within a quarter.
3. **The alert pipeline has a budget.** Cap alerts per analyst per shift and treat overflow as a design defect, not as an analyst performance issue.
4. **Metrics that drive behaviour**: alert precision (true positives / total), time-to-detect per technique, percentage of alerts with a documented disposition, and coverage of the top 20 techniques for your threat model. MTTD/MTTR alone can be gamed by closing tickets faster.

### Common Mistakes

- **Buying the SIEM before the log pipeline.** Without reliable collection, normalization and time sync, every later step is built on sand.
- **Copying a detection pack wholesale.** Community rules are written for a generic estate; imported unedited they produce either silence or alert storms.
- **No asset inventory or identity context.** "Suspicious logon" is meaningless without knowing which hosts are Tier 0 and which accounts are service accounts.
- **Tiering by seniority instead of by task**, so tier 1 triages everything and tier 2 never sees raw evidence.
- **No feedback loop to engineering**: the same three alert types will dominate the queue forever if nobody fixes the root cause.

### References

- https://www.nist.gov/publications/incident-response-recommendations-federal-agencies-and-organizations
- https://attack.mitre.org/resources/assessment/
- https://github.com/rabobank-cdc/DeTTECT
- https://www.soc-cmm.com/

