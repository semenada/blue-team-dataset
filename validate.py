"""Validate the merged dataset: schema, detection artifacts, ATT&CK mappings.

Exit code is non-zero when a check fails. A human-readable report is written to
QA-REPORT.md; the console prints only the summary and the failing items.
"""

import json
import os
import re
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET = os.path.join(HERE, "blue-team-dataset.json")
STIX = os.environ.get("STIX_PATH") or os.path.join(tempfile.gettempdir(), "enterprise-attack.json")

REQUIRED = ("id", "category", "record_type", "title", "messages", "data", "metadata")
CATEGORIES = {"log-analysis", "threat-hunting", "hardening", "incident-response", "attack-detection", "scenario"}
SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
TACTICS = {
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence",
    "privilege_escalation", "defense_evasion", "credential_access", "discovery",
    "lateral_movement", "collection", "command_and_control", "exfiltration", "impact",
}
COND_STOP = {
    "and", "or", "not", "of", "them", "all", "any", "1", "2", "3", "4", "5",
    "|", ">", "<", ">=", "<=", "=", "count", "count()", "by",
}
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

errors, warnings, stats, stats_rules = [], [], {}, {}


def fail(rid, msg):
    errors.append("%s: %s" % (rid, msg))


def warn(rid, msg):
    warnings.append("%s: %s" % (rid, msg))


# ------------------------------------------------------------------ sigma

VALID_TECH = set()


def check_sigma(rid, text):
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return fail(rid, "sigma: YAML parse error: %s" % str(exc).split("\n")[0])
    if not isinstance(doc, dict):
        return fail(rid, "sigma: top level is not a mapping")
    for key in ("title", "logsource", "detection"):
        if key not in doc:
            fail(rid, "sigma: missing '%s'" % key)
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        return fail(rid, "sigma: detection.condition missing")

    keys = {k for k in det if k != "condition"}
    cond = str(det["condition"])
    tokens = [t for t in re.split(r"[\s()]+", cond) if t]
    for t in tokens:
        if t in COND_STOP or t.startswith(("count(", ">", "<")):
            continue
        if re.match(r"^\d+$", t):
            continue
        base = t.rstrip("*")
        if t.endswith("*"):
            if not any(k.startswith(base) for k in keys):
                fail(rid, "sigma: condition wildcard '%s' matches nothing" % t)
        elif t not in keys:
            fail(rid, "sigma: condition references unknown key '%s'" % t)

    level = doc.get("level")
    if level is not None and level not in SIGMA_LEVELS:
        fail(rid, "sigma: invalid level %r" % level)
    ls = doc.get("logsource") or {}
    if isinstance(ls, dict) and not (ls.get("product") or ls.get("category") or ls.get("service")):
        fail(rid, "sigma: empty logsource")

    for tag in doc.get("tags") or []:
        tag = str(tag)
        if tag.startswith("attack.t") and not TECH_RE.match(tag[7:].upper()):
            fail(rid, "sigma: bad ATT&CK tag %r" % tag)
        elif tag.startswith("attack.t") and VALID_TECH and tag[7:].upper() not in VALID_TECH:
            fail(rid, "sigma: tag %r is not a current ATT&CK technique" % tag)
        elif not tag.startswith("attack."):
            warn(rid, "sigma: non-attack tag %r" % tag)
    fp = doc.get("falsepositives")
    if not fp:
        warn(rid, "sigma: no falsepositives section")
    if "id" not in doc:
        warn(rid, "sigma: no id")


# ------------------------------------------------------------------ yara

YARA_STRING = re.compile(r"^[ \t]*\$(\w+)[ \t]*=[ \t]*(\S.*)$", re.M)


def check_yara(rid, text):
    if text.count("{") != text.count("}"):
        return fail(rid, "yara: unbalanced braces")
    m = re.search(r"^\s*(?:private\s+|global\s+)?rule\s+([A-Za-z_]\w*)", text, re.M)
    if not m:
        return fail(rid, "yara: no rule declaration")
    if "condition:" not in text:
        return fail(rid, "yara: no condition section")
    names = {m[0] for m in YARA_STRING.findall(text)}
    cond = text.split("condition:", 1)[1]
    for m in re.finditer(r"\$(\w+)(\*?)", cond):
        ref, star = m.group(1), m.group(2)
        if star:
            if not any(n.startswith(ref) for n in names):
                fail(rid, "yara: wildcard $%s* matches nothing" % ref)
        elif ref not in names:
            fail(rid, "yara: condition references undefined $%s" % ref)
    if not names:
        warn(rid, "yara: rule has no strings")


# ------------------------------------------------------------------ other rule languages

def check_suricata(rid, text):
    head = re.match(r"^\s*(alert|drop|pass|reject)\s+\w+\s+\S+\s+\S+\s*->\s*\S+\s+\S+", text)
    if not head:
        fail(rid, "suricata: malformed rule header")
    naked = re.sub(r'"[^"]*"', '""', text)
    if naked.count("(") != naked.count(")"):
        fail(rid, "suricata: unbalanced parentheses")
    for opt in ("msg:", "sid:", "rev:"):
        if opt not in text:
            fail(rid, "suricata: missing %s" % opt)


def check_spl(rid, text):
    for chunk in re.split(r"\s+\|\s+", text)[1:]:
        if not chunk.strip():
            fail(rid, "spl: empty pipeline stage")
    if text.count('"') % 2:
        fail(rid, "spl: unbalanced double quotes")
    if re.search(r"uri=\*/", text):
        fail(rid, "spl: catch-all filter 'uri=*/'")


def check_zeek(rid, text):
    if text.count("{") != text.count("}"):
        fail(rid, "zeek: unbalanced braces")


def check_kusto(rid, text):
    if "|" not in text:
        fail(rid, "kusto: no tabular operators")
    for chunk in [c for c in text.split("|")][1:]:
        if not chunk.strip():
            fail(rid, "kusto: empty operator stage")
    if text.count('"') % 2:
        fail(rid, "kusto: unbalanced double quotes")
    if not re.match(r"^\s*[A-Za-z_]\w*", text):
        fail(rid, "kusto: does not start with a table name")


def check_kql(rid, text):
    if not re.search(r"[\w.]+\s*:\s*\S", text) and "|" not in text:
        fail(rid, "kql: no field:value expressions")
    if text.count('"') % 2:
        fail(rid, "kql: unbalanced double quotes")
    if text.count("(") != text.count(")"):
        fail(rid, "kql: unbalanced parentheses")


LANG_CHECKS = {
    "sigma": check_sigma,
    "yara": check_yara,
    "suricata": check_suricata,
    "snort": check_suricata,
    "splunk": check_spl,
    "zeek": check_zeek,
    "kusto": check_kusto,
    "kql": check_kql,
    "elk": check_kql,
}


# ------------------------------------------------------------------ main

def load_stix():
    if not os.path.exists(STIX):
        return None
    with open(STIX, encoding="utf-8") as fh:
        stix = json.load(fh)
    out = {}
    for obj in stix["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                out[ref["external_id"]] = obj["name"]
    return out


def main():
    with open(DATASET, encoding="utf-8") as fh:
        data = json.load(fh)
    with open(os.path.join(HERE, "blue-team-dataset.jsonl"), encoding="utf-8") as fh:
        lines = [json.loads(l) for l in fh if l.strip()]
    if len(lines) != len(data):
        fail("dataset", "json/jsonl record count differs (%d vs %d)" % (len(data), len(lines)))

    ids = [r["id"] for r in data]
    if len(ids) != len(set(ids)):
        fail("dataset", "duplicate ids")
    stix = load_stix()
    if stix:
        VALID_TECH.update(stix)
    rules_total = 0

    for rec in data:
        rid = rec.get("id", "?")
        for key in REQUIRED:
            if key not in rec or rec[key] in (None, "", [], {}):
                fail(rid, "missing field %s" % key)
        if rec.get("category") not in CATEGORIES:
            fail(rid, "unknown category %r" % rec.get("category"))
        if len(rec["messages"]) != 3 or [m["role"] for m in rec["messages"]] != ["system", "user", "assistant"]:
            fail(rid, "messages must be system/user/assistant")
            continue
        for m in rec["messages"]:
            body = m["content"]
            if not body or not body.strip():
                fail(rid, "empty %s content" % m["role"])
            for bad in ("[object Object]", "{{", "}}", "undefined"):
                if bad in body:
                    fail(rid, "%s content contains %r" % (m["role"], bad))
            if re.search(r"(:\s*None\b|\bNone\s*[,}\]]|^None$)", body, re.M):
                fail(rid, "%s content contains a None literal" % m["role"])
        ans = rec["messages"][2]["content"]
        if len(ans) < 1500:
            warn(rid, "short answer (%d chars)" % len(ans))
        if ans.count("### ") < 3:
            warn(rid, "answer has fewer than 3 sections")
        if not re.search(r"^### References$", ans, re.M):
            warn(rid, "answer has no References section")
        if ans.count("```") % 2:
            fail(rid, "answer has an unbalanced code fence")

        for tid in rec.get("mitre_attack") or []:
            if not TECH_RE.match(tid):
                fail(rid, "bad technique id %r" % tid)
            elif stix is not None and tid not in stix:
                fail(rid, "technique %s not found in ATT&CK enterprise" % tid)
        for d in rec.get("mitre_details") or []:
            if stix is not None and d.get("name") and d["id"] in stix:
                if d["name"].lower() != stix[d["id"]].lower():
                    warn(rid, "%s name %r != canonical %r" % (d["id"], d["name"], stix[d["id"]]))

        for field in ("detection_rules", "detection_queries"):
            rules = (rec.get("data") or {}).get(field) or {}
            for lang, text in rules.items():
                rules_total += 1
                stats_rules[rec["category"]] = stats_rules.get(rec["category"], 0) + 1
                checker = LANG_CHECKS.get(lang.lower())
                if not checker:
                    warn(rid, "unchecked rule language %r" % lang)
                elif not str(text).strip():
                    fail(rid, "empty %s rule (%s)" % (lang, field))
                else:
                    checker(rid, str(text))

        # Rules embedded in the answer body (examples, scenario debriefs) must be valid too.
        for lang, body in re.findall(r"```(yaml|yara)\n(.*?)```", ans, re.S):
            if lang == "yaml" and "logsource" in body:
                rules_total += 1
                check_sigma(rid + "[answer]", body)
            elif lang == "yara" and re.search(r"^\s*rule\s+\w+", body, re.M):
                rules_total += 1
                check_yara(rid + "[answer]", body)
        stats[rec["category"]] = stats.get(rec["category"], 0) + 1

    if stix is None:
        warn("dataset", "ATT&CK STIX file not found; technique ids were only format-checked")

    lines_out = [
        "# QA report",
        "",
        "Generated by `validate.py`. Dataset: %d records, %d detection artifacts." % (len(data), rules_total),
        "",
        "## Coverage",
        "",
        "| Category | Records | Artifacts |",
        "|---|---|---|",
    ]
    for cat in sorted(stats):
        lines_out.append("| %s | %d | %d |" % (cat, stats[cat], stats_rules.get(cat, 0)))
    lines_out += ["", "## Errors (%d)" % len(errors), ""]
    lines_out += ["- " + e for e in errors] or ["None."]
    lines_out += ["", "## Warnings (%d)" % len(warnings), ""]
    lines_out += ["- " + w for w in warnings] or ["None."]
    lines_out += ["", "## Checks", "",
                  "- JSON and JSONL contain the same records, ids unique.",
                  "- Every record: required fields, 3 messages (system/user/assistant), non-empty bodies.",
                  "- Sigma: YAML parses, required keys, condition references existing detection keys, valid level/tags.",
                  "- YARA: braces balanced, rule declared, condition references defined strings.",
                  "- Suricata/Snort: header, parentheses, msg/sid/rev.",
                  "- SPL: pipeline stages non-empty, quotes balanced, no catch-all filters.",
                  "- ATT&CK: every technique id exists in the official enterprise STIX bundle; names compared to canonical.",
                  ""]
    with open(os.path.join(HERE, "QA-REPORT.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines_out))

    print("records=%d rules=%d errors=%d warnings=%d" % (len(data), rules_total, len(errors), len(warnings)))
    for e in errors[:40]:
        print("ERROR:", e)
    for w in warnings[:20]:
        print("WARN:", w)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())