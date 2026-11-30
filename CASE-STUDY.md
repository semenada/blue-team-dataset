# Case studies

The rules in this repository are structurally valid, but a valid rule is not a tested rule.
This file records how a detection behaves on real telemetry: what it catches, what it misses,
and what had to be tuned.

Copy the template for every rule you validate. Keep the result even when the rule fails —
a documented false positive or a gap is more useful than an unverified rule.

Do not publish invented observations. If a test was not run, say `planned`, not `passed`.

## Template

### `<record id>` — `<rule title>`

- **Status:** planned | passed | tuned | rejected
- **Rule:** `rules/<language>/<file>`
- **ATT&CK:** `T....`
- **Question:** what should this rule catch, and what must it ignore?

#### Lab

| Component | Version / configuration |
|---|---|
| SIEM | |
| Log source | |
| Endpoint | |
| Test data | |

#### Telemetry

Fields used by the rule, with one sanitized sample event:

```json
{}
```

#### Test plan

| # | Scenario | Expected | Observed | Verdict |
|---|---|---|---|---|
| 1 | Benign baseline | no alert | | |
| 2 | True positive | alert | | |
| 3 | Known false positive | no alert after tuning | | |

#### Result

- Alerts before tuning:
- Alerts after tuning:
- False positives:
- False negatives:

#### Tuning

What changed and why: threshold, allowlist, field normalization, correlation window.

#### Lessons

What the rule cannot see, which log source is missing, what to add next.

---

## Worked example: `bt-detect-001` — brute force / password spraying

**Status:** planned. This is a test plan, not a claim that the rule was executed in a live lab.

- **Record:** `bt-detect-001`
- **Sigma:** `rules/sigma/bt-detect-001-brute-force-authentication-attack-76152be9.yml`
- **Splunk:** `rules/splunk/bt-detect-001-brute-force-authentication-attack-a899a4ab.spl`
- **ATT&CK:** `T1110.001`, `T1110.003`
- **Question:** does the detection catch failed network logons from one source against many
  accounts, while ignoring machine accounts and ordinary user typos?

### Lab

| Component | Suggested setup |
|---|---|
| SIEM | Splunk Free, Elastic Security or Wazuh |
| Log source | Windows Security, events 4625 and 4624 |
| Endpoint | one Windows VM in an isolated lab domain |
| Test data | 12 disposable domain accounts, one source address |

Enable logon auditing on the target:

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

Generate failed network logons against a lab host:

```powershell
1..12 | ForEach-Object {
    net use \\dc01\IPC$ /user:LAB\lab-user$_ "WrongPassword!" | Out-Null
}
```

### Telemetry

A failed logon that the Sigma rule should match:

```json
{
  "EventID": 4625,
  "LogonType": 3,
  "TargetUserName": "lab-user-07",
  "IpAddress": "192.0.2.10",
  "Status": "0xc000006d",
  "SubStatus": "0xc000006a"
}
```

A successful logon used by the SPL correlation:

```json
{
  "EventID": 4624,
  "LogonType": 3,
  "TargetUserName": "lab-user-07",
  "IpAddress": "192.0.2.10"
}
```

### Test plan

| # | Scenario | Expected | Observed | Verdict |
|---|---|---|---|---|
| 1 | One user mistypes a password once | no alert | | |
| 2 | One source fails against 12 distinct users within an hour | alert | | |
| 3 | The same failures come from a machine account (`PC01$`) | no alert | | |
| 4 | Failures are followed by a successful network logon | alert | | |
| 5 | 12 users fail from one NAT/proxy address, all benign | alert, then tune | | |

### Known gap

The Sigma file is a building block, not a complete spray detection: its condition is
`selection_failed and not filter_machine_accounts`, so a direct conversion alerts on every
4625. The threshold (at least 10 distinct users per source per hour) lives in the SPL query.
When converting to a SIEM, add a correlation or aggregation rule; otherwise the detection
will be buried in noise. Record this in the case study instead of hiding it.

### Result

- Alerts before tuning:
- Alerts after tuning:
- False positives:
- False negatives:

### Tuning

Record the final threshold, the machine-account filter and any proxy/NAT allowlist.

### Lessons

Record what the rule cannot see: missing source IP on local logons, Kerberos-only paths,
or accounts that do not exist in the domain.
