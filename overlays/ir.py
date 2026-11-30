"""Expert overlay for the incident-response playbooks."""

OVERLAY = {
    "bt-ir-001": {
        "mitre": [("T1486", "Data Encrypted for Impact"), ("T1490", "Inhibit System Recovery"), ("T1489", "Service Stop"), ("T1078", "Valid Accounts")],
        "queries": {
            "splunk": """index=windows sourcetype=WinEventLog:Security EventCode=4663 ObjectType=File
| bin _time span=1m
| stats dc(ObjectName) as files by _time, ComputerName, SubjectUserName
| where files > 100
| sort - files""",
            "sigma": """title: Recovery Inhibition Via Shadow Copy Deletion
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
  - attack.t1490""",
        },
        "replace_sections": {
            "Detection Queries": """**Splunk - encryption burst (requires object-access auditing with a SACL on the file server)**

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
```""",
        },
        "sections": [
            ("Severity and Decision Criteria", """Classify before you act, and re-classify every 30 minutes:
- **P1** - encryption is active, or a domain controller, hypervisor, backup server or the identity plane is affected. Assume the whole estate is in scope.
- **P2** - encryption stopped, scope limited to a few hosts, backups verified intact.
- **P3** - precursor only (shadow copies deleted, no encryption yet) - this is your chance to prevent P1.

The two questions that drive every other decision are: *is encryption still running?* and *are the backups reachable by the attacker?* A ransomware incident where backups are intact is a bad day; one where they are not is an existential event. Answer the backup question first."""),
            ("Evidence Handling", """Follow order of volatility: memory, then network state, then disk.
- **Do not shut down or reboot** - memory holds the encryption keys, the injection point and often the only copy of the ransom note. Isolation is a network action, not a power action.
- Capture memory (`winpmem`, `avml`), then a forensic image of at least one encrypted host and one clean-but-suspected host.
- Preserve the ransom note verbatim (hash, full text) - it identifies the family and is needed for negotiation decisions.
- Export event logs and, critically, verify the SIEM copy: local logs are frequently cleared (1102) during ransomware execution.
- Keep an unbroken chain-of-custody record; if law enforcement or insurers are involved, this is evidence, not troubleshooting data."""),
            ("Containment Trade-offs", """Isolation is not free, and blanket isolation has real costs:
- **Isolate by ACL/VLAN, not by disabling the NIC of a hypervisor host** - you will lose management access to the whole cluster.
- **Blocking the C2** stops encryption but also tells the actor they are detected; if encryption is already widespread, blocking costs you nothing. If it just started, consider 15-30 minutes of monitoring to find the operator's entry point - with management approval and a hard time limit.
- **Disabling the compromised account** is mandatory, but check what it breaks: service accounts often run backup, monitoring or SQL jobs.
- **Never delete the ransom note or attacker tooling** to "clean up" - it destroys the attribution and decryption path."""),
            ("Legal, Comms and Regulatory", """These are not SOC decisions, but the SOC must trigger them fast:
- **Sanctions**: paying a ransom to a sanctioned entity can violate OFAC regulations; the payment decision requires legal and, in many jurisdictions, a licence. Document the demand, not just the amount.
- **Notification clocks**: GDPR Art. 33 requires notification within 72 hours of becoming aware (personal data); US public companies face SEC 8-K materiality reporting (four business days); sector rules (HIPAA, PCI DSS) and contracts add more. Awareness starts when you have reasonable certainty, not when the report is finished.
- **Law enforcement**: report early - decryption keys and intelligence sometimes follow, and insurers increasingly require it.
- **Comms discipline**: one spokesperson, pre-approved statements, no speculation about data exfiltration before forensics."""),
            ("Recovery Criteria", """Restore only when all of these are true:
1. The initial access vector is closed (patched, credential rotated, exposed service removed).
2. Persistence is removed - rebuilt hosts, not cleaned ones, for anything that was interactive.
3. Backups are verified clean (restore to an isolated network and test before production).
4. Credentials are rotated in privilege order, including `krbtgt` twice if a DC was touched.
5. Detection coverage is restored and enhanced (EDR online, logging forwarding, canary files).
6. A 30-day heightened monitoring period is agreed, with an owner.

Record RTO/RPO actually achieved, and run a post-incident review within two weeks while memory is fresh."""),
        ],
        "references": [
            "https://www.cisa.gov/stopransomware",
            "https://www.cisa.gov/resources-tools/resources/ransomware-response-checklist",
            "https://ofac.treasury.gov/media/912951/download",
            "https://www.nist.gov/privacy-framework",
        ],
    },
    "bt-ir-002": {
        "mitre": [("T1566.001", "Spearphishing Attachment"), ("T1566.002", "Spearphishing Link"), ("T1114.003", "Email Forwarding Rule"), ("T1528", "Steal Application Access Token"), ("T1078.004", "Cloud Accounts")],
        "queries": {
            "splunk": """index=o365 sourcetype=o365:audit Operation IN ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Add-MailboxPermission","Set-Mailbox","New-TransportRule")
| stats earliest(_time) as first_seen, values(Parameters) as params by UserId, ClientIP, Operation
| convert ctime(first_seen)
| sort - first_seen""",
            "sigma": """title: Suspicious Mailbox Rule Created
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
  - attack.t1114.003""",
            "kusto": """EmailEvents
| where Subject has_any ("invoice", "password", "voicemail", "payroll", "DocuSign")
| summarize Recipients = dcount(RecipientEmailAddress), Delivered = countif(DeliveryAction == "Delivered") by SenderFromAddress, Subject, bin(Timestamp, 1h)
| where Recipients >= 20 and Delivered > 0
| order by Recipients desc""",
        },
        "replace_sections": {
            "Detection Queries": """**Splunk - mailbox rule creation (BEC persistence)**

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
```""",
        },
        "sections": [
            ("Severity and Decision Criteria", """A reported phishing email is not an incident by itself. Escalate on **effect**, not on the report:
- **P3** - delivered and reported, nobody clicked. Purge and close.
- **P2** - credentials were entered on the phishing page, or MFA was approved. Assume session/token theft; the actor may already be in the mailbox.
- **P1** - mailbox rule, forwarding, OAuth consent grant, or any financial change request (BEC). This is an active intrusion with a fraud component.

Modern phishing (adversary-in-the-middle proxies such as Evilginx) steals the **session cookie**, so a password reset alone does not evict the actor - you must revoke sessions and tokens."""),
            ("Scope Determination", """Determine four populations, in this order:
1. **Delivered** - message trace / `EmailEvents` by sender, subject, URL, attachment hash. Sender address alone is insufficient (display-name spoofing).
2. **Opened** - if the mail system records it (pixel tracking or link protection clicks).
3. **Clicked** - proxy or DNS logs for the phishing domain; the URL is often unique per recipient.
4. **Submitted** - authentication logs showing a successful sign-in *from the proxy IP* immediately after the click, followed by MFA success.

The fourth is the only one that matters for containment: a click with no credential submission rarely leads to compromise; a submission without a click (credential stuffing) is common."""),
            ("Containment and Eradication", """1. **Purge** the message tenant-wide (soft delete, then hard delete after evidence capture) - do not rely on users deleting it.
2. **Revoke** all refresh tokens and sessions for affected accounts, then reset the password. Order matters: revoke first, or the attacker simply re-authenticates with the stolen token.
3. **Remove** inbox rules, forwarding, delegation and mail-flow rules; check for `Add-MailboxPermission` and OAuth consent grants.
4. **Block** the sender domain, URL and attachment hash at the gateway, and the domain at DNS/proxy.
5. **Hunt** the same lure estate-wide: same subject template, same URL pattern, same attachment hash."""),
            ("Legal, Comms and Regulatory", """BEC has a financial clock and a privacy clock running in parallel:
- If a wire transfer is in flight, contact the bank's fraud team immediately - recall is time-critical and often succeeds within hours.
- Report to law enforcement (IC3 in the US, national CERT elsewhere) and preserve the full headers, including `Authentication-Results` (SPF/DKIM/DMARC), `Received` chain and the original MIME.
- If the mailbox contained personal data and the actor accessed it, a GDPR/state breach notification clock starts at *awareness*, not at the end of the investigation.
- Notify affected users with concrete guidance (what was requested, what to do if they entered credentials) - this is also your best future-reporting channel."""),
            ("Recovery Criteria", """Do not restore access until:
1. Sessions and tokens are revoked and MFA is re-registered (not just reset).
2. Inbox rules and delegation are clean, verified by audit log rather than by GUI.
3. Mail flow is normal and the blocklist entries are in place.
4. The user has been briefed and confirms no further suspicious contact.
5. For BEC, the financial side is reconciled (bank, invoices, payment details) before the mailbox is declared clean."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1566/",
            "https://www.ic3.gov/",
            "https://learn.microsoft.com/en-us/defender-office-365/anti-phishing-protection-about",
            "https://www.cisa.gov/eviction-strategies-tool",
        ],
    },
    "bt-ir-003": {
        "mitre": [("T1567", "Exfiltration Over Web Service"), ("T1041", "Exfiltration Over C2 Channel"), ("T1530", "Data from Cloud Storage"), ("T1078.004", "Cloud Accounts")],
        "queries": {
            "splunk": """index=windows sourcetype=WinEventLog:Security EventCode=4663 ObjectType=File
| eval sensitive=if(match(ObjectName,"(?i)(customer|payroll|hr|finance|legal|secret|pii|ssn)"),1,0)
| where sensitive=1
| bin _time span=1h
| stats dc(ObjectName) as files, sum(if(AccessMask=="0x1",1,0)) as reads by _time, ComputerName, SubjectUserName
| where files > 50
| sort - files""",
            "kusto": """CloudAppEvents
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed")
| summarize Files = dcount(ObjectName), Bytes = sum(toint(RawDataSize)) by AccountId, IPAddress, bin(Timestamp, 1h)
| where Files > 500 or Bytes > 1000000000
| order by Files desc""",
        },
        "replace_sections": {
            "Detection Queries": """**Splunk - sensitive file access burst (object-access auditing required)**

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
```""",
        },
        "sections": [
            ("Severity and Decision Criteria", """Data breach severity is a function of **data class, volume and legal exposure** - not of how the intrusion started:
- **P1** - special-category personal data (health, biometric, financial, credentials), regulated customer data, or trade secrets; or confirmed exfiltration outside the estate.
- **P2** - internal data with no regulatory hook, access confirmed but no exfiltration evidence.
- **P3** - suspicious access, no data confirmed.

"Exfiltration confirmed" requires network or cloud-side evidence. A database query alone proves access, not removal. Do not let anyone (including executives) turn "accessed" into "breached" without that evidence, or the notification decision becomes indefensible."""),
            ("Scope and Quantification", """The output of this phase is a *number*: how many records, which fields, which subjects.
- **Database side**: audit logs (`SELECT`/`BULK`/`COPY`), query plans, row counts per statement, and whether the account had legitimate need.
- **File side**: 4663 reads, DLP, backup/index metadata; recover *deleted* files from snapshots to reconstruct what existed.
- **Cloud side**: M365 Unified Audit (`FileDownloaded`, `FileSyncDownloadedFull`), CloudTrail `GetObject`, Google Workspace `download`.
- **Network side**: egress volume per destination, pcap if available.

Reconcile the four sources. Attackers routinely delete local logs; the SIEM copy and cloud audit are usually the only complete record."""),
            ("Containment Trade-offs", """The instinct to cut all access immediately can destroy your evidence and your ability to quantify the breach:
- **Preserve first, then contain**, unless exfiltration is still active - in that case block egress to the destination range, not the whole internet.
- **Keep the attacker's infrastructure logs** (cloud tenant, proxy, VPS) - they are often subpoena-worthy and disappear on a schedule.
- **Do not delete the compromised account** - disable it. Deletion removes the audit trail association and complicates legal hold.
- **Legal hold** must be applied to mailboxes, drives and logs *before* retention policies purge them (default retention is often 30-90 days)."""),
            ("Legal, Comms and Regulatory", """The SOC does not decide notification; it must supply the facts on time:
- **GDPR Art. 33**: 72 hours from awareness for personal-data breaches; Art. 34 for notifying data subjects when the risk is high.
- **US**: state breach laws (varying thresholds), SEC 8-K materiality (four business days), HIPAA (60 days), GLBA, and sector regulators.
- **Contracts**: customer notification clauses are often shorter than statutory deadlines - check the top 10 contracts first.
- **Privilege**: engage external counsel early so the forensic report can be structured under privilege where applicable.
- **Messaging**: one owner, factual, no speculation about attribution. Regulators and plaintiffs read public statements."""),
            ("Recovery Criteria", """Close only when:
1. Attacker access is removed (accounts disabled, keys/tokens rotated, persistence eliminated, exposed service fixed).
2. Data is accounted for - volume and class documented, with the evidence behind both numbers.
3. Enhanced monitoring is in place for the exfiltration channels used (database, cloud storage, egress).
4. Legal hold and notification obligations are documented, with owners and dates.
5. A post-incident review has produced concrete control changes (DLP rules, least privilege on the DB account, egress filtering), tracked to completion."""),
        ],
        "references": [
            "https://attack.mitre.org/techniques/T1567/",
            "https://gdpr-info.eu/art-33-gdpr/",
            "https://www.sec.gov/rules/final/2023/33-11216.pdf",
            "https://www.nist.gov/privacy-framework",
        ],
    },
}