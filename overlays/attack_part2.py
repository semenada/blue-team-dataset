"""Expert overlay, attack-detection part 2 (records 005-010)."""

OVERLAY = {
    "bt-detect-005": {
        "mitre": [("T1003.001", "LSASS Memory"), ("T1003", "OS Credential Dumping"), ("T1134", "Access Token Manipulation")],
        "severity": "critical",
        "rules": {
            "sigma": """title: Suspicious LSASS Process Access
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
    TargetImage|endswith: '\\lsass.exe'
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
      - '\\MsMpEng.exe'
      - '\\csrss.exe'
      - '\\wininit.exe'
      - '\\wmiprvse.exe'
  condition: selection_target and (selection_access or selection_calltrace) and not filter_known
falsepositives:
  - Endpoint protection and EDR sensor performing memory scanning
  - Backup and monitoring agents with credential-access features
  - Sysinternals ProcDump used by an administrator
level: critical
tags:
  - attack.credential_access
  - attack.t1003.001""",
            "splunk": """index=sysmon EventCode=10 TargetImage=*\\\\lsass.exe
| eval access=lower(GrantedAccess)
| where access IN ("0x1010","0x1410","0x1438","0x143a","0x1fffff") OR match(CallTrace,"dbg(core|help)\\.dll")
| stats count min(_time) as first_seen by Computer, SourceImage, GrantedAccess, CallTrace
| convert ctime(first_seen)
| sort - count""",
            "yara": """rule Credential_Dumping_Tool_Markers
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
}""",
        },
        "sections": [
            ("Telemetry and Preconditions", """Detection lives at the **process-access** layer: Sysmon 10 (or EDR equivalent) with `TargetImage` ending in `lsass.exe`, plus `GrantedAccess` and `CallTrace`. The classic masks are `0x1010` (query-limited info + VM read) and `0x1410`/`0x1438`/`0x143a`; `CallTrace` containing `dbgcore.dll`/`dbghelp.dll` indicates a debugger-style read of the process.

Security log 4656/4663 with `ObjectType: Process` and `ProcessName: lsass.exe` works only when object-access auditing with a SACL on LSASS is configured - it is off by default and produces heavy volume. 4673 ("privileged service called") is not a memory-read signal; do not use it as the primary detector.

Preconditions matter more than thresholds here: without Sysmon 10 or EDR, you are blind to the technique until credentials are already used elsewhere."""),
            ("Tuning and False Positives", """The permanent false-positive set is the security stack itself: Defender (`MsMpEng.exe`), EDR sensors, backup agents with credential features, and administrators running ProcDump. Maintain an explicit allowlist keyed by **signed binary + path**, not by name, and review it quarterly - attackers name binaries `MsMpEng.exe` precisely because analysts allowlist by name.

Everything else that opens LSASS with read rights deserves a look, but note the base rate: a workstation with a developer running a debugger will produce legitimate hits. Score by rarity (first time this binary touched LSASS on this host) rather than by access mask alone."""),
            ("First-Hour Response", """1. Isolate the host; do not reboot. LSASS may still hold the dumped material and the tool may still be in memory.
2. Preserve: Sysmon 10 over the last 24h, process tree, the source binary (hash + signature), and the network connections of that process.
3. Treat every credential that authenticated on the host since the access as compromised - local admin, service accounts, and domain accounts (interactive, RDP, scheduled tasks). Rotate them in order: domain admin, then service accounts, then user accounts.
4. If a domain controller is involved (or a DC credential was present), plan a krbtgt reset, twice, with the documented interval.
5. Harden while you are in the incident: enable LSASS protection (`RunAsPPL`), Credential Guard, and remove debug privilege from non-admin groups."""),
            ("Limitations", """Kernel-mode dump tools and signed vulnerable drivers can read LSASS without a user-mode handle, leaving no Sysmon 10 event. Conversely, EDR self-protection may block access before it is logged, so absence of events can mean "blocked", not "clean". The rule detects the *access*, not the exfiltration of secrets - proving credential theft requires the subsequent use (4624 type 3/10, 4648, Kerberos anomalies)."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1003/001/",
            "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection",
            "https://github.com/gentilkiwi/mimikatz",
        ],
    },
    "bt-detect-006": {
        "mitre": [("T1071.004", "DNS"), ("T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol")],
        "severity": "high",
        "rules": {
            "sigma": """title: Suspicious Long Or Encoded DNS Query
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
    QueryName|re: '^[A-Za-z0-9+/=_-]{52,}\\.'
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
  - attack.t1071.004""",
            "splunk": """index=dns sourcetype=stream:dns
| eval labels=split(query,"."), base=mvjoin(mvindex(labels, 1, mvcount(labels)-1), ".")
| eval qlen=len(query), sub=mvindex(labels,0)
| where qlen >= 52
| bin _time span=10m
| stats count as queries, dc(sub) as unique_subdomains, avg(qlen) as avg_len by _time, src_ip, base
| where unique_subdomains >= 50 AND avg_len >= 52
| sort - unique_subdomains""",
            "zeek": """event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
    {
    if ( |query| >= 52 && /[A-Za-z0-9+\\/=]{30,}/ in query )
        NOTICE([$note=DNS::Tunnel_Suspect,
                $msg=fmt("Long or encoded DNS query (%d bytes): %s", |query|, query),
                $sub=query, $conn=c]);
    }""",
            "suricata": """alert dns any any -> any any (msg:"Long base32/base64-like DNS query label"; dns.query; pcre:"/^[A-Za-z0-9+\\/=]{52,}\\./"; classtype:trojan-activity; sid:1000003; rev:2;)""",
        },
        "sections": [
            ("Telemetry and Preconditions", """DNS tunnelling is a **volumetric** behaviour, so detection needs full query logs with client IP, qname, qtype and answer, over a window long enough to see the pattern (10+ minutes). Zeek `dns.log`, Windows DNS Server debug/analytical logs, Infoblox/Umbrella, or Sysmon 22 on endpoints all work; firewall logs with only port 53 counts do not.

The signals, in order of reliability:
1. **Many unique subdomains under one parent domain** from one client - the tunnel needs a fresh label per chunk.
2. **Query length and label entropy** - base32/64 payloads are long and high-entropy.
3. **Record-type skew** - TXT, NULL, CNAME and AAAA are over-represented; some tools use TXT for upstream data.
4. **Answer size and timing** - regular beacon intervals with small responses.

None of these alone is decisive; the combination is."""),
            ("Tuning and False Positives", """Expect long, random-looking queries from legitimate sources: CDNs, AV reputation lookups (for example `*.avqs.mcafee.com`), telemetry endpoints embedding device IDs, and Kubernetes-generated names. Suppress by **parent domain allowlist** with an owner and review date, not by disabling the rule.

Entropy thresholds must be calibrated per environment. Compute the 99th percentile of query length and unique-subdomain count for your top 500 parent domains over a week, then alert above it. A fixed ">50 characters" rule will be either silent or deafening depending on your estate."""),
            ("First-Hour Response", """1. Capture packets from the client (`tcpdump`/`pktmon` on port 53) before blocking - the pcap is the only way to quantify what left.
2. Identify the parent domain and its registration date/ASN; newly registered domains carrying DNS traffic are almost always malicious.
3. Check the client for the tunnelling agent (iodine, dnscat2, Cobalt Strike DNS beacon) and for the initial access vector.
4. Block at the recursive resolver *and* at the egress firewall, then verify no other client queries the same parent domain.
5. Estimate exfiltrated volume from the pcap; this drives the breach-notification decision."""),
            ("Limitations", """DNS over HTTPS/TLS to an external resolver bypasses resolver logs entirely; on endpoints, only EDR network telemetry or TLS inspection sees it. Tunnels can also use port 53 UDP directly to an external server, which looks like a normal DNS flow to the firewall. Low-and-slow tunnels (a few queries per hour) stay under volumetric thresholds indefinitely - for those, the only durable signal is a never-before-seen parent domain that resolves to a rare ASN."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1071/004/",
            "https://attack.mitre.org/techniques/T1048/003/",
            "https://docs.zeek.org/en/master/scripts/base/protocols/dns/main.zeek.html",
        ],
    },
    "bt-detect-007": {
        "mitre": [("T1574.009", "Path Interception by Unquoted Path"), ("T1543.003", "Windows Service"), ("T1068", "Exploitation for Privilege Escalation")],
        "severity": "high",
        "rules": {
            "sigma": """title: Service Installed With Suspicious Image Path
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
      - '\\Users\\'
      - '\\ProgramData\\'
      - '\\Temp\\'
      - '\\AppData\\'
      - '\\Public\\'
  selection_unquoted:
    ImagePath|re: '^[A-Za-z]:\\\\[^"]*\\s[^"]*\\.exe'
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
  - attack.t1543.003""",
            "splunk": """index=windows (sourcetype=WinEventLog:System EventCode=7045) OR (sourcetype=WinEventLog:Security EventCode=4697)
| eval p=lower(ImagePath)
| where match(p,"\\\\users\\\\|\\\\programdata\\\\|\\\\temp\\\\|\\\\appdata\\\\|\\\\public\\\\") OR match(ImagePath,"^[A-Za-z]:\\\\\\\\[^\\"]*\\\\s[^\\"]*\\\\.exe")
| stats values(ImagePath) as paths, values(ServiceName) as services, earliest(_time) as first_seen by ComputerName
| convert ctime(first_seen)""",
            "yara": """rule Unquoted_Service_Path_Config
{
    meta:
        description = "Registry export or config blob describing a service with an unquoted path containing spaces"
        author = "blue-team"
        date = "2026-11-30"
    strings:
        $k1 = "SYSTEM\\\\CurrentControlSet\\\\Services\\\\" ascii wide nocase
        $v1 = "ImagePath" ascii wide
        $p1 = /ImagePath.{0,40}[A-Za-z]:\\\\[^"\\x00]{0,80}\\s[^"\\x00]{0,80}\\.exe/ nocase wide
    condition:
        $k1 and $v1 and $p1
}""",
        },
        "sections": [
            ("Telemetry and Preconditions", """Two different problems hide under "service exploitation", and they need different evidence:
- **Unquoted path with spaces** (`C:\\Program Files\\My App\\svc.exe`): Windows tries `C:\\Program.exe` first. Exploitation requires write permission to the parent directory, which is an ACL problem, not a log problem. Detect by inventorying unquoted paths and their directory ACLs, then watching for file creation next to them.
- **Weak service permissions**: the service binary or its directory is writable by a non-admin group. Detect by ACL scan (`accesschk -wuvc`) and by file-write events into the service directory.

For both, the runtime signal is the same: a service binary written by a non-installer process, or a service started immediately after its binary changed. 7045/4697 records the install; 7040 records start-type changes (attackers flip a disabled service to auto-start); Sysmon 11 records the binary landing."""),
            ("Tuning and False Positives", """Installers legitimately write services into ProgramData and AppData (Electron updaters, JetBrains, Chrome). The discriminator is the **parent process and timing**: a service binary written by `msiexec.exe`/`setup.exe` is normal; one written by `powershell.exe`, `cmd.exe`, or an Office process is not.

Filtering on service names starting with "Microsoft" or "Windows" is exactly what attackers abuse - they name services `Windows Update Service` and place them in `C:\\ProgramData`. Prefer path-based scoring plus a signed-binary check over name allowlists."""),
            ("First-Hour Response", """1. Hash and signature-check the service binary; if unsigned or signed by an unexpected publisher, treat as persistence.
2. Identify the writer: 4688/Sysmon 1 for the process that created the file, and 4624 type 3/10 for how the actor reached the host.
3. Enumerate services created or modified in the last 24h across the estate - this is usually a campaign, not one host.
4. Revert: stop and delete the service, remove the binary, fix the ACL (remove write for `Users`/`Authenticated Users`), and re-quote the path."""),
            ("Limitations", """7045/4697 are not recorded on all Windows versions/policies, and 7040 requires the service-control-manager audit to be enabled. Registry-based persistence that does not create a service is invisible to these rules. Finally, ACL weaknesses are invisible in logs until exploited - this is a configuration problem that must be found by scanning, not by detection."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1574/009/",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697",
            "https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk",
        ],
    },
    "bt-detect-008": {
        "mitre": [("T1190", "Exploit Public-Facing Application"), ("T1189", "Drive-by Compromise")],
        "severity": "medium",
        "rules": {
            "sigma": """title: XSS Payload In Web Request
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
  - attack.t1190""",
            "splunk": """index=waf sourcetype=waf:json
| eval payload=coalesce(urldecode(request_uri), request_uri)
| where match(payload,"(?i)(<script|<svg|onerror\\s*=|onload\\s*=|javascript:)")
| stats count as attempts, dc(client_ip) as sources, values(rule_id) as rules by host, uri_path
| where attempts > 5
| sort - attempts""",
            "suricata": """alert http any any -> $HOME_NET any (msg:"XSS primitive in URI (<script)"; flow:established,to_server; http.uri; content:"<script"; nocase; http.uri; content:"%3Cscript"; nocase; classtype:web-application-attack; sid:1000004; rev:2;)""",
        },
        "sections": [
            ("Telemetry and Preconditions", """XSS is not a single ATT&CK technique - keep the mapping honest: **T1190** covers server-side exploitation of the vulnerable application, **T1189** covers the client-side drive-by that XSS enables. The old mapping of XSS to T1189 alone describes the victim's view, not the attacker's action.

Server-side logs only see the *request*. That is enough for reflected XSS (payload in the query string, reflected in the response) and for WAF-blocked attempts. It is **not** enough for:
- **Stored XSS**: the payload arrives once, cleanly, and executes for other users days later. You need response-body inspection, a CSP `report-uri`, or database content scanning.
- **DOM XSS**: the payload never reaches the server; only browser telemetry or CSP reports see it.

So the useful telemetry set is: WAF logs with full request and response verdicts, access logs with query strings, CSP violation reports, and browser/EDR telemetry for the client side."""),
            ("Tuning and False Positives", """HTML in a request is normal for CMS editors, support-ticket systems, and API clients. Do not alert on a single `<script` string: require an executable context (`onerror=`, `javascript:` URI, an event handler with a call), and correlate with the response - reflected payload in a 200 is far stronger than a blocked request.

WAF signatures are tuned for known payloads and miss encoding tricks (`<img src=x onerror=alert(1)>` split across parameters, UTF-7, `svg/onload`). Treat WAF blocks as triage data and WAF misses as the actual detection gap."""),
            ("First-Hour Response", """1. Determine the class (reflected, stored, DOM) - the response decides the fix. Stored XSS is an active incident: every user who viewed the page is a potential victim.
2. Locate the injection point and the sink; check whether the payload executes in an authenticated context (session theft is the impact).
3. Rotate session cookies for affected users, invalidate sessions server-side, and review access logs for session reuse from new IPs.
4. Deploy CSP in report-only mode first; it gives you a detection channel that works for DOM XSS too."""),
            ("Limitations", """Access-log detection has low precision and low recall for XSS: it sees only the request, cannot tell whether the payload executed, and misses stored/DOM variants. Its real value is discovering *scanning and exploitation attempts*, not confirming compromise. For confirmation you need application-layer telemetry (CSP reports, RUM) which most SOCs do not collect."""),
        ],
        "references": [
            "https://owasp.org/www-community/attacks/xss/",
            "https://attack.mitre.org/techniques/T1190/",
            "https://attack.mitre.org/techniques/T1189/",
        ],
    },
    "bt-detect-009": {
        "mitre": [("T1059.004", "Unix Shell"), ("T1059.003", "Windows Command Shell"), ("T1190", "Exploit Public-Facing Application")],
        "severity": "critical",
        "rules": {
            "sigma": """title: Web Server Process Spawning A Shell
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
      - '\\w3wp.exe'
      - '\\httpd.exe'
      - '\\nginx.exe'
      - '\\tomcat7.exe'
      - '\\java.exe'
  selection_child:
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\pwsh.exe'
      - '\\certutil.exe'
      - '\\curl.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Legacy CGI applications
  - Administrative plugins that shell out (some backup and reporting modules)
level: critical
tags:
  - attack.execution
  - attack.t1059.003
  - attack.t1190""",
            "splunk": """index=linux sourcetype=linux:audit OR sourcetype=syslog
| eval cmd=coalesce(EXECVE, _raw)
| where match(cmd,"(?i)(;|\\|\\||`|\\$\\(|%3B|%7C).*(whoami|id|uname|cat\\s+/etc/passwd|curl|wget|nc\\s|bash\\s+-i|/dev/tcp)")
| stats count min(_time) as first_seen values(cmd) as commands by host, user
| convert ctime(first_seen)""",
            "suricata": """alert http any any -> $HOME_NET any (msg:"OS command injection primitives in URI"; flow:established,to_server; http.uri; pcre:"/(;|\\|\\||`|\\$\\()\\s*(whoami|id|uname|cat\\s+\\/etc\\/passwd|curl|wget|nc|bash)/i"; classtype:web-application-attack; sid:1000005; rev:2;)""",
        },
        "sections": [
            ("Telemetry and Preconditions", """The highest-signal evidence is not the payload, it is the **process ancestry**: `w3wp.exe`/`httpd`/`java` spawning `cmd.exe`, `sh`, `curl`, or `certutil`. That relationship should almost never exist in a healthy application, and it survives payload obfuscation.

Required telemetry:
- Windows: Sysmon 1 (or 4688 with command-line auditing) with `ParentImage`, `Image`, `CommandLine`, `User`. IIS app-pool identity is `IIS APPPOOL\\<name>` - a shell running as that account is an immediate red flag.
- Linux: auditd `execve` with `ppid`/`auid`, or EDR process telemetry. Web server user (`www-data`, `apache`, `nginx`, `tomcat`) spawning a shell is the same signal.

Request logs add context (which URL, which parameter) but cannot confirm execution on their own."""),
            ("Tuning and False Positives", """Expect a small, stable set of legitimate shell-outs: PDF/image converters, `wkhtmltopdf`, backup plugins, `sendmail`, and some legacy CGI. Enumerate them once, allowlist by exact command line and parent, and re-review quarterly - "the app always runs convert" is not true forever.

Do not rely on metacharacter matching in URLs: modern payloads are encoded (`%3B`, `%7C`, `${IFS}`), split across parameters, or blind (no output). The process-creation rule catches the execution regardless of encoding, which is why it belongs first."""),
            ("First-Hour Response", """1. Isolate the host and preserve the process tree plus the full command lines; the shell history is often the only map of what the attacker did.
2. Determine whether a webshell exists: look for recently created files under the web root, and for requests that return 200 with unusual parameters. Compare the web root against the deployment artifact if available.
3. Check outbound connections from the web server user to the internet - reverse shells, downloads, and cloud metadata access (`169.254.169.254`) are common next steps.
4. Rotate application secrets and database credentials; the web user usually has them in config files.
5. Patch the injection point before restoring service, or the attacker returns within hours."""),
            ("Limitations", """Containerised workloads may not log process creation at all; in that case only runtime security tooling or eBPF sees it. Some applications legitimately wrap commands so tightly that ancestry is meaningless (a Java app calling `sh -c` for every request), which makes the rule unusable without a per-command allowlist. Also note that command injection without a shell (`execve` with argument arrays) produces no metacharacters at all - only ancestry detection works."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1059/004/",
            "https://attack.mitre.org/techniques/T1190/",
            "https://owasp.org/www-community/attacks/Command_Injection",
        ],
    },
    "bt-detect-010": {
        "mitre": [("T1046", "Network Service Discovery"), ("T1595", "Active Scanning"), ("T1018", "Remote System Discovery")],
        "severity": "medium",
        "rules": {
            "splunk": """index=zeek sourcetype=bro_conn
| bin _time span=10m
| stats dc(id.resp_p) as ports, dc(id.resp_h) as hosts, count as attempts by _time, id.orig_h
| where ports >= 50 AND hosts >= 5
| sort - ports""",
            "zeek": """global scan_tracker: table[addr] of set[port] &create_expire=10min;

event new_connection(c: connection)
    {
    if ( c$id$resp_p in scan_tracker[c$id$orig_h] )
        return;

    add scan_tracker[c$id$orig_h][c$id$resp_p];

    if ( |scan_tracker[c$id$orig_h]| == 50 )
        NOTICE([$note=Scan::Port_Scan,
                $msg=fmt("%s touched 50 distinct ports in 10 minutes", c$id$orig_h),
                $conn=c]);
    }""",
            "suricata": """alert tcp any any -> $HOME_NET any (msg:"Horizontal port scan (20 SYNs/10s from one source)"; flags:S; detection_filter: track by_src, count 20, seconds 10; metadata:attack_target Network; classtype:attempted-recon; sid:1000006; rev:2;)""",
        },
        "sections": [
            ("Telemetry and Preconditions", """Scanning is a **rate-and-diversity** problem, so you need flow records with source, destination, port and TCP flags: Zeek `conn.log`, NetFlow/IPFIX, or firewall logs. Packet-level evidence (SYN without SYN-ACK, RST distribution) separates a scan from normal connection churn, but flow data is usually sufficient.

Three patterns to distinguish:
- **Vertical scan**: one host, many ports. Loud, caught by port-diversity rules.
- **Horizontal scan**: many hosts, one port. Needs host-diversity counting (the Suricata rule above).
- **Slow scan**: a handful of ports per hour. Defeats every fixed-window threshold; only long-horizon baselining or IDS signatures catch it.

Event 5156 (Windows Filtering Platform allowed connection) exists but is extremely noisy and lacks reliable port semantics in the message; do not build the primary detector on it."""),
            ("Tuning and False Positives", """Authorised scanners (Nessus, Qualys, OpenVAS), monitoring probes, load-balancer health checks, and P2P clients all look like scans. Maintain a scanner inventory with source IPs, and put it in a lookup table rather than in a regex.

The more important triage question is **direction**. External-to-internal scanning is routine noise for any internet-facing estate. **Internal-to-internal scanning is the signal that matters** - it usually means a compromised host doing discovery. Weight internal sources far higher, and correlate with authentication attempts (4625 across many hosts) that typically follow."""),
            ("First-Hour Response", """1. For an internal source, treat the host as compromised: isolate it and pull its process tree and network history. Scanning is discovery, so the intrusion started earlier.
2. Identify what the scan found - if the source later connected successfully to a discovered port, you have the next hop.
3. For an external source, confirm whether any target port responded with a banner or a 200, and block at the edge if the campaign is sustained.
4. Check the same source across the estate; scanners rarely touch one subnet only."""),
            ("Limitations", """Flow sampling hides scans: at 1:1000 sampling a 100-port scan may produce zero records. Encrypted or application-layer discovery (HTTP path brute force, SMB share enumeration) is not a port scan and will not be caught here. Distributed scans from a botnet have no single source to threshold on - they only appear as a rise in failed connections across many sources, which requires baselining the aggregate, not the host."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1046/",
            "https://attack.mitre.org/techniques/T1595/",
            "https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html",
        ],
    },
}