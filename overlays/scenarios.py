"""Expert overlay for the worked scenarios (chat-style records)."""

OVERLAY = {
    "bt-scenario-001": {
        "sections": [
            ("What a Strong Analyst Adds", """The report in this record is a good skeleton; a senior analyst adds four things the skeleton cannot:
1. **A decision log with timestamps.** Every containment action (who approved isolating the DC, when, why) is recorded as it happens. After the incident, "we decided X at 10:42" is what legal, insurance and the board ask for.
2. **Evidence-backed scope.** "3 servers, 12,479 files" is an assertion; the defensible version cites the event source for each number (4663 counts, EDR file-modify rate, backup catalog). Without that, the number changes every time someone re-reads the logs.
3. **Order-of-operations reasoning.** Block the C2 before isolating, or after? Revoke sessions before resetting passwords, or after? Each has a cost, and the report should say which trade-off was taken and why.
4. **A verification step for every action.** "Isolated the fileserver" is only true if the host stopped talking to the DC and the backup target - verify, do not assume."""),
            ("Common Mistakes", """- **Powering off** the encrypted host: destroys memory, the keys, and the ransom note. Isolate the network instead.
- **Resetting passwords before revoking sessions/tokens**: the attacker re-authenticates with the stolen session and you conclude "the reset did not work".
- **Blocking the C2 immediately** when encryption has just started: you lose the operator's entry point. A short, approved monitoring window is often worth more than 20 minutes of stopped encryption.
- **Trusting the backup catalog** without restoring a test file to an isolated network.
- **Treating "we have EDR" as coverage**: check which hosts actually had the agent running during the encryption."""),
        ],
        "references": [
            "https://www.cisa.gov/stopransomware",
            "https://www.nist.gov/privacy-framework",
            "https://attack.mitre.org/techniques/T1486/",
        ],
    },
    "bt-scenario-002": {
        "sections": [
            ("What a Strong Analyst Adds", """The example's detection content is illustrative and would not survive production: the YARA rule matches any `.aspx` file containing `eval` and `Request`, which is most of ASP.NET, and the Sigma rule keys on a filename substring that attackers control. A real ProxyLogon investigation does this instead:
1. **Confirm the SSRF path.** CVE-2021-26855 is an unauthenticated SSRF through `/ecp/`; the Exchange `HttpProxy\\Ecp` logs contain `ServerInfo~` and the attacker-controlled `X-BEResource` cookie. Absence of that string in the logs of a patched-but-exploited server is common - the logs rotate fast, so capture them early.
2. **Hunt webshells by behaviour, not by name.** Files written under `C:\\inetpub\\wwwroot\\aspnet_client\\` after the patch date, `w3wp.exe` spawning `cmd.exe`/`powershell.exe`, and `cscript`/`powershell` writing to the web root are far better signals than a filename list.
3. **Check for the follow-on**: credential dumping (the exploit gives SYSTEM on the Exchange box), lateral movement to DCs, and mailbox export.
4. **Patch order matters**: patch, then hunt, then rotate credentials - rotating first can tip off the actor before you have found the webshell."""),
            ("Detection Rules That Actually Work", """**Sigma - IIS worker spawning a shell (the durable signal)**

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
    ParentImage|endswith: '\\w3wp.exe'
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\cscript.exe'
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
```"""),
        ],
        "references": [
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-26855",
            "https://www.microsoft.com/security/blog/2021/03/02/hafnium-targeting-exchange-servers/",
            "https://attack.mitre.org/techniques/T1505/003/",
        ],
    },
    "bt-scenario-003": {
        "patches": [
            # Sanitise the sample IOCs for publication: RFC 5737 documentation range,
            # example domain, and a clearly fake wallet placeholder.
            ("185.220.101.100", "203.0.113.66"),
            ("evil.com", "c2.example.com"),
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1ExampleRansomWalletXXXXXXXXXXXXXXX"),
        ],
        "sections": [
            ("What a Strong Analyst Adds", """The SolarWinds hunt in this record is a good starting point but stops at the DLL name, which is exactly what the actor controlled. A complete hunt covers four layers:
1. **Supply chain integrity**: Orion platform version and the hash of `SolarWinds.Orion.Core.BusinessLayer.dll` against the vendor's published list; the backdoored DLL was signed, so signature checks are not enough.
2. **Network**: DNS queries to `avsvmcloud[.]com` and its DGA-like subdomains, plus HTTPS beaconing from `SolarWinds.BusinessLayerHost.exe`. The beacon used a long dormancy period (up to two weeks), so a 24-hour search window proves nothing.
3. **Identity follow-on**: SUNBURST led to SAML token forgery (Golden SAML) in some victims. Check for anomalous ADFS token signing, new federation trusts, and service principal changes.
4. **Scope by exposure, not by hope**: every host running the Orion platform, including the ones "not in production" and the ones in the DMZ, is in scope until proven otherwise."""),
            ("Common Mistakes", """- Searching only for the DLL filename or `SolarWinds*` process names: renamed copies and in-memory execution defeat both.
- Concluding "we patched in December, so we are clean" - the backdoor had a dormancy period and the patch did not remove it.
- Ignoring the identity layer: the valuable follow-on was not the backdoor itself but the forged tokens it enabled.
- Treating DNS logs as optional: without them, the only remaining evidence is the DLL hash, which is a single point of failure.
- Rotating credentials before scoping the federation trust, which invalidates your ability to tell which tokens were forged."""),
        ],
        "references": [
            "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-008a",
            "https://www.microsoft.com/security/blog/2020/12/18/using-microsoft-defender-to-investigate-and-respond-to-the-solarwinds-supply-chain-attack/",
            "https://attack.mitre.org/techniques/T1195/002/",
        ],
    },
    "bt-scenario-004": {
        "sections": [
            ("What a Strong Analyst Adds", """The SOC setup in this record lists the components; what separates a working SOC from a tool collection is measurement and process:
1. **Coverage is measured against telemetry, not against ATT&CK in the abstract.** For each technique, ask: do we have the log source, is it enabled on the assets that matter, and do we have a detection with a known false-positive rate? Techniques without telemetry are not "covered" by a rule that can never fire.
2. **Detections are code.** Version-controlled, reviewed, tested against sample events, with an owner and a last-tuned date. A detection that nobody owns decays into noise within a quarter.
3. **The alert pipeline has a budget.** Cap alerts per analyst per shift and treat overflow as a design defect, not as an analyst performance issue.
4. **Metrics that drive behaviour**: alert precision (true positives / total), time-to-detect per technique, percentage of alerts with a documented disposition, and coverage of the top 20 techniques for your threat model. MTTD/MTTR alone can be gamed by closing tickets faster."""),
            ("Common Mistakes", """- **Buying the SIEM before the log pipeline.** Without reliable collection, normalization and time sync, every later step is built on sand.
- **Copying a detection pack wholesale.** Community rules are written for a generic estate; imported unedited they produce either silence or alert storms.
- **No asset inventory or identity context.** "Suspicious logon" is meaningless without knowing which hosts are Tier 0 and which accounts are service accounts.
- **Tiering by seniority instead of by task**, so tier 1 triages everything and tier 2 never sees raw evidence.
- **No feedback loop to engineering**: the same three alert types will dominate the queue forever if nobody fixes the root cause."""),
        ],
        "references": [
            "https://www.nist.gov/publications/incident-response-recommendations-federal-agencies-and-organizations",
            "https://attack.mitre.org/resources/assessment/",
            "https://github.com/rabobank-cdc/DeTTECT",
            "https://www.soc-cmm.com/",
        ],
    },
}