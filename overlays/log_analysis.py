"""Expert overlay for the log-analysis guides."""

OVERLAY = {
    "bt-log-001": {
        "patches": [
            ("Explicit credential logon - Pass-the-hash detection",
             "Explicit credential logon - runas, scheduled tasks and tools using stored creds; pass-the-hash usually appears as 4624 type 3 over NTLM, not as 4648"),
            ("Special privileges assigned - Admin logon detection",
             "Special privileges assigned - the account holds admin-equivalent rights (fires on every admin logon, including service accounts)"),
        ],
        "sections": [
            ("Prerequisites and Configuration", """These events exist only if auditing is enabled, and the defaults are far from sufficient:
- **Advanced Audit Policy** (not the legacy "Audit Policy"): enable *Logon/Logoff*, *Account Management*, *Policy Change*, *Privilege Use* (Success+Failure), *Detailed Tracking* (Process Creation), *Object Access* (only the subcategories you need - File System is expensive).
- **4688 with command line**: requires `Computer Configuration > Administrative Templates > System > Audit Process Creation > Include command line in process creation events`. Without it, 4688 tells you a process ran but not what it did.
- **PowerShell 4104** (Script Block) and 4103 (Module) are separate GPO settings under *Administrative Templates > Windows Components > Windows PowerShell*.
- **4672 caveat**: on modern Windows it fires for any token with admin-equivalent groups, which includes many service accounts - it is a "privileged logon" signal, not "domain admin logged in".

If you can, collect via Windows Event Forwarding (WEC) rather than per-host agents: it survives local log clearing and gives you a single subscription to maintain."""),
            ("Field Semantics and Pitfalls", """The same concept has different field names depending on the collector: `IpAddress` (native), `IpAddress`/`SourceNetworkAddress` (varies by add-on), `src_ip` (CIM), `SourceIp` (Sentinel). Write queries against the field names your index actually has; copy-pasted SPL that silently returns nothing is the most common failure mode in this whole guide.

Event-specific traps:
- **4624 LogonType** drives meaning: 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 network-cleartext, 10 RDP, 11 cached. Type 3 from a workstation to a server is normal; type 3 *from* a server *to* another server with NTLM may not be.
- **4625 SubStatus**: `0xC000006A` bad password (account exists), `0xC0000064` no such user (enumeration), `0xC0000234` locked out, `0xC0000072` disabled. The distinction is free triage.
- **4634 vs 4647**: 4634 is logoff initiated by the system (session ended), 4647 is user-initiated logoff. Neither reliably pairs with 4624 without the `TargetLogonId`.
- **4672** on a domain controller is normal background; on a workstation it means a privileged logon just happened.
- **5140/5145** require *Audit File Share* / *Audit Detailed File Share*; both are high volume."""),
            ("Retention and Performance", """Security log defaults (20 MB, overwrite) are far too small: a busy DC can wrap in minutes during an incident, which is exactly when the evidence disappears. Size for at least 7 days local, and forward to the SIEM for 90+ days hot and 1 year cold (many regulations require 1 year, some 6 months minimum).

Cost control: do not collect *Audit File System* 4663 estate-wide - it can exceed all other volume combined. Scope it to file servers with a SACL on the sensitive shares, and keep the SACL definition in configuration management, because it is invisible in the event itself."""),
        ],
        "references": [
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688",
            "https://learn.microsoft.com/en-us/windows/security/threat-protection/use-windows-event-forwarding-to-assist-in-intrusion-detection",
        ],
    },
    "bt-log-002": {
        "sections": [
            ("Prerequisites and Configuration", """Linux authentication evidence is split across several files and daemons, and which one has the answer depends on the distro:
- `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL/CentOS) - sshd, sudo, su, PAM.
- **journald** (`journalctl -u ssh`) - the source of truth on systemd distros; the text files may be a filtered subset.
- **auditd** - `execve`, `USER_AUTH`, `USER_LOGIN` records; the only place you get reliable `auid` (the *original* login user) across `su`/`sudo`.
- **wtmp/btmp** (`last`, `lastb`) - logins and failed logins; binary, easy to tamper with.
- **sshd_config `LogLevel VERBOSE`** - adds the key fingerprint to accepted publickey lines, which is how you tell "legit key" from "attacker key".

If you run containers, none of this covers them: you need the container runtime's audit or eBPF telemetry."""),
            ("Field Semantics and Pitfalls", """The messages are free text, so parsing is fragile. Match on structure, not on exact phrasing:
- `Failed password for invalid user X` means the *username did not exist* (enumeration); `Failed password for X` means it did. Treat them differently.
- `Accepted publickey for X` with `LogLevel VERBOSE` gives `SHA256:...` - inventory those fingerprints; an unknown key is a finding even if the login "looked normal".
- **sudo** lines carry `COMMAND=/bin/...` - the command is what matters, not the fact that sudo was used. Also watch `user NOT in sudoers`, which is privilege-escalation probing.
- **root login**: `PermitRootLogin prohibit-password` still allows key-based root; `Accepted publickey for root` deserves a look regardless.
- **Timestamps**: rsyslog may write local time, journald UTC, auditd epoch. Mixing them silently corrupts every timeline you build - normalize on ingest."""),
            ("Retention and Performance", """`logrotate` defaults (4 weeks, compressed) are usually enough for local forensics but not for compliance. Keep at least 90 days locally on servers that matter and ship everything to the SIEM; auth logs are small, so there is no reason to sample them.

The expensive part is `auditd`, not syslog: a broad `-a always,exit -F arch=b64 -S execve` rule generates enormous volume. Scope the rules to privileged users, sensitive paths and the syscalls you actually need, and test the volume before enabling estate-wide."""),
        ],
        "references": [
            "https://www.freedesktop.org/software/systemd/man/journalctl.html",
            "https://man7.org/linux/man-pages/man5/auditd.conf.5.html",
            "https://www.openbsd.org/faq/pf/logs.html",
            "https://www.sans.org/white-papers/36637/",
        ],
    },
    "bt-log-003": {
        "sections": [
            ("Prerequisites and Configuration", """Default access-log formats throw away the two fields you need most: the **query string** and the **response size/time**. Configure them explicitly:
- nginx: `log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_time $upstream_response_time';` - `$request` includes the query string.
- Apache: `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D` - `%r` is the full request line.
- Always log a **request id** and propagate it to the application log, or you cannot correlate a 500 with the code path that produced it.

Behind a proxy/CDN, the client IP is in `X-Forwarded-For`, which is client-controlled and must be accepted only from trusted hops. Log both the socket IP and the header, and decide which one you trust."""),
            ("Field Semantics and Pitfalls", """- **Status codes are ambiguous without context**: a 200 can be an injection success or a soft-404 page; a 500 can be an attack or a broken deploy. Baseline status by endpoint, not globally.
- **404 floods** are usually scanners, but a sudden 404 spike on one path can also be an application change. Correlate with deploy times.
- **URL-encoded payloads**: match after decoding, and decode exactly once (double-encoded payloads are a known evasion).
- **Log injection**: if you render user input into logs or the SIEM, an attacker can forge lines. Trust the structured fields, not the raw message.
- **PII in URLs**: query strings frequently contain tokens, emails and search terms. Treat web logs as personal data and set retention accordingly.
- **Bytes vs hits**: a small number of large responses (data export) and a large number of small ones (enumeration) are different incidents; collect `body_bytes_sent`."""),
            ("Retention and Performance", """Web logs are the highest-volume source in most estates. Practical approach: 30-90 days hot for full logs, 1 year cold for aggregated (per-IP/per-path counts), and always keep the raw logs for the days around an incident - they are the only way to reconstruct a request.

Sampling is acceptable for volumetric analytics but never for security: a single malicious request in a 1:1000 sample is invisible. If volume forces a choice, aggregate instead of sample."""),
        ],
        "references": [
            "https://nginx.org/en/docs/http/ngx_http_log_module.html",
            "https://httpd.apache.org/docs/2.4/logs.html",
            "https://owasp.org/www-project-top-ten/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
        ],
    },
    "bt-log-004": {
        "sections": [
            ("Prerequisites and Configuration", """A firewall log is only useful if you know what it does *not* contain:
- **Allowed traffic** is often not logged at all (performance). "No deny events" then means "nothing was blocked", not "nothing happened".
- **NAT** rewrites addresses; decide whether you log pre- or post-NAT, and keep it consistent, or your internal/external correlation breaks.
- **Sampling**: many platforms sample NetFlow (1:1000 is common). Scans and single-packet events disappear entirely.
- **Syslog/UDP loss** is real under load - compare counters with the device's own export stats.
- **Time**: enforce NTP on every device; a 30-second skew destroys correlation with authentication logs.

Collect both flow data (NetFlow/IPFIX/Zeek) and policy logs where possible: flows give volume and topology, policy logs give verdict and rule id."""),
            ("Field Semantics and Pitfalls", """- **`deny` counts are dominated by internet background noise** (SMB 445, RDP 3389, SSH 22). Volume thresholds on denies measure the internet, not your risk.
- **Asymmetry**: a connection with bytes in one direction only is a scan, a beacon, or a broken flow export - check `packets`/`bytes` per direction before concluding.
- **Beaconing** is a timing problem: look for low jitter in connection intervals to a rare destination, not for a specific port. Jitter-tolerant C2 (30-60s +/- 20%) defeats naive periodicity tests; use histogram/entropy over hours.
- **Port 53/123/443 to unusual destinations** is the highest-value subset: DNS, NTP and HTTPS are allowed almost everywhere, which is why they are used for tunnelling and C2.
- **Internal-to-internal flows** are usually invisible in perimeter logs. If you only have the edge firewall, you cannot see lateral movement at all."""),
            ("Retention and Performance", """Flow data is compact enough for 90-180 days at full fidelity if you aggregate smartly: keep 5-tuple records for 30 days, then per-host/per-destination aggregates. Firewall policy logs are the opposite - huge and low-value; keep 30 days hot and aggregate the rest.

The single most useful derived dataset is a **daily per-host egress baseline** (bytes, destinations, ports). It is small, cheap to retain for a year, and it is what makes exfiltration and beaconing detection possible after the raw flows are gone."""),
        ],
        "references": [
            "https://www.nist.gov/publications/guide-incident-handling",
            "https://docs.zeek.org/en/master/logs/conn.html",
            "https://www.rfc-editor.org/rfc/rfc7011",
            "https://www.cisecurity.org/controls/network-monitoring-and-defense",
        ],
    },
}