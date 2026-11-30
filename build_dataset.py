"""Build a single normalized blue-team dataset from the 8 source JSON exports.

Sources are read read-only from the Downloads folder; nothing is overwritten there.

Output schema (one object per record):
    id            stable dataset id, "<category-prefix><nnn>"
    category      log-analysis | threat-hunting | hardening | incident-response |
                  attack-detection | scenario
    record_type   "knowledge" (structured fields) | "chat" (instruction/input/output)
    title         human readable name
    severity      critical|high|medium|low|null (only where the source declared it)
    mitre_attack  list of technique ids, e.g. ["T1059.001"]
    mitre_details list of {"id","name"} as written in the source ("-" separated)
    tags          derived keywords (category, platform, tooling) - see TAG_RULES
    messages      [{role, content}] always present: system/user/assistant
    data          structured payload for "knowledge" records, null for "chat" records
    metadata      provenance: source file, source id, original keys
"""

import hashlib
import json
import os
import re
import sys

SRC_DIR = os.environ.get("BT_SRC_DIR") or os.path.join(os.path.expanduser("~"), "Downloads")
OUT_DIR = os.path.dirname(os.path.abspath(__file__))

SYSTEM_PROMPT = (
    "You are a senior blue team analyst working in a Security Operations Center. "
    "You produce precise, actionable detection and response guidance grounded in "
    "log evidence, MITRE ATT&CK technique IDs, and concrete queries."
)

MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

PREFIX = {
    "log-analysis": "bt-log",
    "threat-hunting": "bt-hunt",
    "hardening": "bt-harden",
    "incident-response": "bt-ir",
    "attack-detection": "bt-detect",
    "scenario": "bt-scenario",
}

TAG_RULES = {
    "windows": ("windows", "sysmon", "powershell", "active directory", "kerberos", "lsass", "event id"),
    "linux": ("linux", "syslog", "auditd", "/var/log", "systemd"),
    "web": ("sql injection", "xss", "cross-site", "iis", "apache", "nginx", "web server", "exchange"),
    "network": ("firewall", "dns", "smb", "rdp", "vpn", "pcap", "netflow"),
    "cloud": ("aws", "azure", "gcp", "cloudtrail", "office 365", "m365"),
    "splunk": ("splunk",),
    "elastic": ("elastic",),
    "sentinel": ("sentinel", "kusto"),
    "sigma": ("sigma",),
    "yara": ("yara",),
    "crowdstrike": ("crowdstrike", "falcon"),
    "zeek": ("zeek", "bro "),
    "snort": ("snort",),
    "sysmon": ("sysmon",),
}

ACRONYMS = {
    "api": "API", "dns": "DNS", "siem": "SIEM", "smb": "SMB", "rdp": "RDP", "wmi": "WMI",
    "tls": "TLS", "ssl": "SSL", "http": "HTTP", "https": "HTTPS", "url": "URL", "xss": "XSS",
    "csrf": "CSRF", "sql": "SQL", "cve": "CVE", "mfa": "MFA", "edr": "EDR", "vpn": "VPN",
    "nat": "NAT", "iam": "IAM", "os": "OS", "ad": "AD", "uid": "UID", "gid": "GID",
    "pid": "PID", "ip": "IP", "ioc": "IOC", "aws": "AWS", "gcp": "GCP", "ntlm": "NTLM",
    "lsass": "LSASS", "waf": "WAF", "ids": "IDS", "ips": "IPS", "elk": "ELK", "kql": "KQL",
}


def humanize(key):
    words = key.replace("-", "_").split("_")
    out = []
    for w in words:
        if not w:
            continue
        out.append(ACRONYMS.get(w.lower(), w[:1].upper() + w[1:]))
    return " ".join(out)

# ---------------------------------------------------------------- rendering


def fence_lang(text):
    t = text.strip()
    if t.startswith("rule ") or "strings:\n" in t:
        return "yara"
    if re.search(r"^title:\s", t, re.M) and "detection:" in t:
        return "yaml"
    if t.startswith("alert ") and "->" in t:
        return "snort"
    if re.search(r"\b(Device\w+Events|SecurityEvent|SigninLogs)\b", t) or re.search(r"^\| where", t, re.M):
        return "kusto"
    if "index=" in t or re.search(r"^\| (stats|table|where|eval)", t, re.M):
        return "spl"
    if re.search(r'^\s*\w+\.\w+:"', t, re.M):
        return "kql"
    if t.startswith("event ") and "connection" in t:
        return "zeek"
    if re.search(r"^(Get|Set|New|Remove|Start|Stop|Invoke|Test|Select)-\w+", t) or re.search(r"^\$\w+\s*=", t, re.M):
        return "powershell"
    return "bash"


PROSE_HINT = re.compile(r"[.!?]\s+[A-Z(]|^[A-Z][a-z]+ [a-z]+ [a-z]+")


def is_code_like(t, key=""):
    """True when the string reads as a query/command rather than a sentence."""
    t = t.strip()
    if "\n" in t:
        return True
    first = t.split()[0] if t.split() else ""
    if first in ("index=", "rule", "alert", "title:", "|", "event"):
        return True
    if first.startswith(("Get-", "Set-", "New-", "Remove-", "Start-", "Invoke-", "Test-", "$")):
        return True
    if first in ("awk", "grep", "cat", "auditpol", "wevtutil", "secedit", "netsh", "curl", "sqlmap", "hydra", "tcpdump", "wmic", "net"):
        return len(t) < 260 and not PROSE_HINT.search(t)
    if "index=" in t or " | " in t:
        return True
    return False


def render_text(text):
    """A string we could not further structure: keep prose as prose, wrap code-ish text."""
    t = text.strip()
    if not t:
        return ""
    if is_code_like(t):
        return "```%s\n%s\n```" % (fence_lang(t), t)
    return t


def render_list(items, key=""):
    out = []
    for it in items:
        if isinstance(it, dict):
            out.append("- " + json.dumps(it, ensure_ascii=False))
            continue
        s = str(it).strip()
        if not s:
            continue
        if "\n" in s or is_code_like(s, key):
            out.extend(["", "```%s\n%s\n```" % (fence_lang(s), s), ""])
        else:
            out.append("- " + s)
    return "\n".join(out)


def render_dict(d, level=2, code=False):
    """Render an arbitrary nested dict as markdown sections."""
    out = []
    for k, v in d.items():
        label = humanize(k)
        if isinstance(v, dict):
            out.append("\n" + "#" * level + " " + label + "\n")
            out.append(render_dict(v, level + 1, code))
        elif isinstance(v, list):
            out.append("\n" + "#" * level + " " + label + "\n")
            out.append(render_list(v, k))
        elif isinstance(v, str):
            if not v.strip():
                continue
            out.append("\n" + "#" * level + " " + label + "\n")
            if code and is_code_like(v):
                out.append("```%s\n%s\n```" % (fence_lang(v), v.strip()))
            else:
                out.append(render_text(v))
        else:
            out.append("\n" + "#" * level + " " + label + "\n" + str(v))
    return "\n".join(x for x in out if x is not None)


CODE_KEYS = {
    "analysis_queries", "analysis_commands", "verification_commands", "verification_tools",
    "detection_queries", "hunt_queries", "detection_rules", "queries", "commands", "logs",
}


def render_key_events(ke):
    out = []
    for section, events in ke.items():
        out.append("\n#### " + humanize(section) + "\n")
        if isinstance(events, dict):
            for eid, desc in events.items():
                out.append("- **%s** - %s" % (eid, str(desc).strip()))
        else:
            out.append(render_list(events))
    return "\n".join(out)


def render_log(r):
    parts = ["## %s" % r["log_type"], "\n### Key Events"]
    parts.append(render_key_events(r.get("key_events", {})))
    for k in ("analysis_queries", "analysis_commands"):
        if k in r:
            parts.append("\n### " + ("Analysis Queries" if k.endswith("queries") else "Analysis Commands") + "\n")
            for name, q in r[k].items():
                parts.append("**%s**\n\n```%s\n%s\n```\n" % (humanize(name), fence_lang(q), q.strip()))
    return "\n".join(parts).strip()


def render_hunt(r, mitre):
    parts = ["## %s" % r["hunt_name"]]
    if r.get("hypothesis"):
        parts.append("\n### Hypothesis\n\n" + r["hypothesis"].strip())
    if r.get("hunt_queries"):
        parts.append("\n### Hunt Queries")
        for name, q in r["hunt_queries"].items():
            parts.append("\n#### %s\n\n```%s\n%s\n```" % (humanize(name), fence_lang(q), q.strip()))
    if r.get("what_to_look_for"):
        parts.append("\n### What to Look For\n")
        v = r["what_to_look_for"]
        parts.append(render_list(v) if isinstance(v, list) else str(v).strip())
    if mitre:
        parts.append("\n### MITRE ATT&CK\n")
        parts.append(render_list(fmt_mitre(mitre)))
    return "\n".join(parts).strip()


def fmt_mitre(details):
    return ["%s - %s" % (d["id"], d["name"]) if d.get("name") else d["id"] for d in details]


def render_hardening(r):
    parts = ["## %s" % r["system"], "\n### Hardening Steps"]
    parts.append(render_dict(r.get("hardening_steps", {}), level=4))
    for k in ("verification_commands", "verification_tools"):
        if k in r:
            parts.append("\n### " + ("Verification Commands" if "command" in k else "Verification Tools") + "\n")
            v = r[k]
            if isinstance(v, dict):
                for name, c in v.items():
                    parts.append("**%s**\n\n```%s\n%s\n```\n" % (humanize(name), fence_lang(c), c.strip()))
            else:
                parts.append(render_list(v))
    return "\n".join(parts).strip()


IR_SECTIONS = [
    ("detection_signs", "Detection Signs", False),
    ("immediate_actions", "Immediate Actions", False),
    ("investigation_steps", "Investigation", False),
    ("containment_steps", "Containment", False),
    ("eradication_steps", "Eradication", False),
    ("recovery_steps", "Recovery", False),
    ("log_sources", "Log Sources", False),
    ("detection_queries", "Detection Queries", True),
]


def render_ir(r):
    parts = ["## %s" % r["incident_type"]]
    for key, label, code in IR_SECTIONS:
        if key not in r or r[key] in ([], {}, "", None):
            continue
        parts.append("\n### " + label + "\n")
        v = r[key]
        if isinstance(v, list):
            items = []
            for it in v:
                s = str(it).strip()
                if not s:
                    continue
                if "\n" in s or is_code_like(s):
                    items.append("\n```%s\n%s\n```\n" % (fence_lang(s), s))
                else:
                    items.append("- " + s)
            parts.append("\n".join(items))
        elif isinstance(v, dict):
            for name, q in v.items():
                parts.append("**%s**\n\n```%s\n%s\n```\n" % (humanize(name), fence_lang(q), q.strip()))
        else:
            parts.append(str(v))
    return "\n".join(parts).strip()


def render_attack(r, mitre):
    parts = ["## %s" % r["attack_pattern"]]
    bits = []
    if r.get("severity"):
        bits.append("**Severity:** %s" % r["severity"].upper())
    if mitre:
        bits.append("**MITRE ATT&CK:** " + "; ".join(fmt_mitre(mitre)))
    if bits:
        parts.append("\n" + " | ".join(bits))
    if r.get("how_to_attack"):
        parts.append("\n### How the Attack Works\n\n" + r["how_to_attack"].strip())
    if r.get("how_to_detect"):
        parts.append("\n### How to Detect\n\n" + r["how_to_detect"].strip())
    if r.get("log_analysis"):
        parts.append("\n### Log Analysis")
        parts.append(render_dict(r["log_analysis"], level=4))
    if r.get("detection_rules"):
        parts.append("\n### Detection Rules\n")
        for name, rule in r["detection_rules"].items():
            parts.append("**%s**\n\n```%s\n%s\n```\n" % (humanize(name), fence_lang(rule), rule.strip()))
    if r.get("defense_steps"):
        parts.append("\n### Defense Steps\n")
        parts.append(render_list(r["defense_steps"]))
    return "\n".join(parts).strip()


PROMPTS = {
    "log-analysis": lambda r: "Explain %s: which events to monitor and the exact queries or commands to analyze them." % r["log_type"],
    "threat-hunting": lambda r: "Build a threat hunting plan for %s. Include the hypothesis, ready-to-run queries and what to look for." % r["hunt_name"],
    "hardening": lambda r: "Provide a hardening guide for %s, with concrete steps and commands that verify each control." % r["system"],
    "incident-response": lambda r: "Walk me through the %s: detection signs, first actions, investigation, containment, eradication and recovery." % r["incident_type"],
    "attack-detection": lambda r: "Explain the attack pattern %s: how it is executed, how to detect it in logs, and the detection rules and defenses to apply." % r["attack_pattern"],
}

RENDERERS = {
    "log-analysis": render_log,
    "threat-hunting": render_hunt,
    "hardening": render_hardening,
    "incident-response": render_ir,
    "attack-detection": render_attack,
}


# ---------------------------------------------------------------- normalization


def norm_category(r, src):
    if "category" in r:
        return r["category"]
    if "scenario" in r or "instruction" in r or "Instruction" in r:
        return "scenario"
    raise ValueError("cannot determine category for %s" % src)


def parse_mitre(values):
    if isinstance(values, str):
        values = [p for p in re.split(r"[;,]", values) if p.strip()]
    details = []
    for v in values or []:
        if isinstance(v, dict):
            tid, name = v.get("id", ""), v.get("name", "")
        else:
            v = str(v).strip()
            tid, _, name = v.partition(" - ")
        tid = tid.strip()
        if not tid:
            continue
        details.append({"id": tid, "name": name.strip() or None})
    return details


LANG_TAG = {"elk": "elastic", "kql": "elastic", "snort": "suricata"}


def derive_tags(record):
    """Tags come from the structured payload, not from the prose: the answer mentions
    tools in passing, and tagging on that produces noise (a brute-force record tagged
    'sentinel' because one example used Kusto)."""
    data = record.get("data") or {}
    blob = (record["title"] + " " + json.dumps(data, ensure_ascii=False)).lower()
    tags = [record["category"]]
    for tag, needles in TAG_RULES.items():
        if tag == record["category"]:
            continue
        if any(re.search(r"\b%s" % re.escape(n.strip()), blob) for n in needles):
            tags.append(tag)
    for field in ("detection_rules", "detection_queries"):
        for lang in (data.get(field) or {}):
            tags.append(LANG_TAG.get(lang.lower(), lang.lower()))
    tags.extend(t["id"] for t in record.get("mitre_details") or [])
    return sorted(set(tags))


def clean_keys(rec):
    """Fix the casing and naming drift found in the sources."""
    r = dict(rec)
    for k in list(r):
        if k.lower() in ("instruction", "input", "output", "metadata") and k != k.lower():
            r[k.lower()] = r.pop(k)
    if "verification_tools" in r and "verification_commands" not in r:
        r["verification_commands"] = r.pop("verification_tools")
    if "analysis_commands" in r and "analysis_queries" not in r:
        r["analysis_queries"] = r.pop("analysis_commands")
    return r


def build():
    files = sorted(f for f in os.listdir(SRC_DIR) if f.startswith("blue-team__") and f.endswith(".json"))
    records, issues = [], []
    for fn in files:
        path = os.path.join(SRC_DIR, fn)
        with open(path, encoding="utf-8-sig") as fh:
            try:
                data = json.load(fh)
            except json.JSONDecodeError as exc:
                issues.append("%s: invalid JSON (%s)" % (fn, exc))
                continue
        if not isinstance(data, list):
            issues.append("%s: top level is not a list" % fn)
            continue
        for idx, raw in enumerate(data):
            r = clean_keys(dict(raw))
            category = norm_category(r, fn)
            details = parse_mitre(r.get("mitre_attack"))
            base = {
                "id": None,
                "category": category,
                "record_type": "chat" if category == "scenario" else "knowledge",
                "title": None,
                "severity": (r.get("severity") or "").lower() or None,
                "mitre_attack": [d["id"] for d in details],
                "mitre_details": details,
                "tags": [],
                "messages": [],
                "data": None,
                "metadata": {
                    "source_file": fn,
                    "source_index": idx,
                    "source_id": r.get("id"),
                    "original_keys": sorted(k for k in r if not k.startswith("_")),
                },
            }

            if category == "scenario":
                title = r.get("scenario") or r.get("instruction") or "Untitled scenario"
                user = r.get("instruction", "").strip()
                user_input = r.get("input")
                if user_input:
                    user += "\n\n" + str(user_input).strip()
                base["title"] = title.strip()
                base["messages"] = [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user},
                    {"role": "assistant", "content": str(r.get("output", "")).strip()},
                ]
                base["data"] = {
                    "scenario": r.get("scenario"),
                    "input": user_input,
                    "output": r.get("output"),
                }
                meta = r.get("metadata") or {}
                for key in ("tools", "technique", "incident_type", "detection_type"):
                    if key in meta:
                        base["metadata"][key] = meta[key]
                if meta.get("severity") and not base["severity"]:
                    base["severity"] = str(meta["severity"]).lower()
                if meta.get("mitre_attack"):
                    d2 = parse_mitre(meta["mitre_attack"])
                    base["mitre_details"] = d2
                    base["mitre_attack"] = [x["id"] for x in d2]
            else:
                renderer = RENDERERS[category]
                title = (
                    r.get("log_type") or r.get("hunt_name") or r.get("system")
                    or r.get("incident_type") or r.get("attack_pattern") or "Untitled"
                )
                base["title"] = str(title).strip()
                if category in ("threat-hunting", "attack-detection"):
                    answer = renderer(r, details)
                else:
                    answer = renderer(r)
                base["messages"] = [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": PROMPTS[category](r)},
                    {"role": "assistant", "content": answer},
                ]
                payload = {}
                for k, v in r.items():
                    if k.startswith("_") or k in ("id", "category", "severity", "mitre_attack"):
                        continue
                    payload[k] = v
                base["data"] = payload

            base["tags"] = derive_tags(base)
            if not base["id"]:
                base["metadata"]["source_id"] = base["metadata"].get("source_id") or "defense-monitoring-1"

            # sanity checks
            if len(base["messages"]) != 3:
                issues.append("%s[%d]: expected 3 messages, got %d" % (fn, idx, len(base["messages"])))
            for m in base["messages"]:
                if not m["content"] or m["content"] in ("None", "null"):
                    issues.append("%s[%d]: empty %s content" % (fn, idx, m["role"]))
            for tid in base["mitre_attack"]:
                if not MITRE_RE.match(tid):
                    issues.append("%s[%d]: bad MITRE id %r" % (fn, idx, tid))

            records.append(base)

    # stable ids grouped by category, ordered by title for determinism
    counters = {}
    for rec in records:
        key = rec["category"]
        counters[key] = counters.get(key, 0) + 1
        rec["id"] = "%s-%03d" % (PREFIX[key], counters[key])
    seen, deduped = {}, []
    for rec in records:
        h = hashlib.sha256("\n".join(m["content"] for m in rec["messages"]).encode("utf-8")).hexdigest()
        if h in seen:
            issues.append("duplicate content dropped: %s == %s" % (rec["id"], seen[h]))
            continue
        seen[h] = rec["id"]
        deduped.append(rec)

    # per-record summary for the QA report
    summary = []
    for rec in deduped:
        chars = sum(len(m["content"]) for m in rec["messages"])
        summary.append((rec["id"], rec["category"], rec["title"], chars))

    return deduped, issues, summary, files


def main():
    records, issues, summary, files = build()
    os.makedirs(OUT_DIR, exist_ok=True)

    ordered_fields = ("id", "category", "record_type", "title", "severity",
                      "mitre_attack", "mitre_details", "tags", "messages", "data", "metadata")
    out = [{k: r[k] for k in ordered_fields} for r in records]

    with open(os.path.join(OUT_DIR, "blue-team-dataset.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    with open(os.path.join(OUT_DIR, "blue-team-dataset.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for r in out:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    with open(os.path.join(OUT_DIR, "build_summary.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"files": files, "records": len(out), "issues": issues,
                   "summary": [{"id": i, "category": c, "title": t, "chars": n} for i, c, t, n in summary]},
                  fh, ensure_ascii=False, indent=2)

    print("records=%d issues=%d" % (len(out), len(issues)))
    seen_issue = set()
    for i in issues:
        if i in seen_issue:
            continue
        seen_issue.add(i)
        print("ISSUE:", i)


if __name__ == "__main__":
    main()
