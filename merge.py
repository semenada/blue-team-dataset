"""Apply expert overlays to the normalized dataset and re-render the answers.

Overlays live in ./overlays/*.py and expose a module-level ``OVERLAY`` dict:

    OVERLAY = {
        "bt-detect-001": {
            "mitre": [("T1110.001", "Password Guessing"), ...],
            "severity": "medium",
            "rules": {"sigma": "...", "splunk": "...", ...},   # replaces data.detection_rules
            "sections": [("Heading", "markdown body"), ...],    # appended to the answer
            "references": ["https://..."],
        },
    }

Run order: build_dataset.py (base) -> merge.py (overlay) -> validate.py (checks).
"""

import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATASET = os.path.join(HERE, "blue-team-dataset.json")
OVERLAYS = os.path.join(HERE, "overlays")

sys.path.insert(0, HERE)
import build_dataset as bd  # noqa: E402


def load_overlays():
    merged = {}
    for fn in sorted(os.listdir(OVERLAYS)):
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        path = os.path.join(OVERLAYS, fn)
        spec = importlib.util.spec_from_file_location("ov_" + fn[:-3], path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for rid, ov in getattr(mod, "OVERLAY", {}).items():
            if rid in merged:
                raise SystemExit("duplicate overlay for %s in %s" % (rid, fn))
            merged[rid] = ov
    return merged


def strip_tail(md, heading):
    idx = md.find("\n### " + heading)
    return md[:idx].rstrip() if idx != -1 else md.rstrip()


def walk_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from walk_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_strings(v)


def apply_patches(rec, patches, problems):
    """Replace exact strings in data and in message bodies; fail loudly if absent."""
    def sub(obj):
        if isinstance(obj, str):
            for old, new in patches:
                obj = obj.replace(old, new)
            return obj
        if isinstance(obj, dict):
            return {k: sub(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [sub(v) for v in obj]
        return obj

    before = "\n".join(walk_strings(rec["data"])) + "\n".join(m["content"] for m in rec["messages"])
    rec["data"] = sub(rec["data"])
    for m in rec["messages"]:
        m["content"] = sub(m["content"])
    for old, _ in patches:
        if old not in before:
            problems.append("%s: patch target not found: %r" % (rec["id"], old[:60]))


def apply(records, overlays):
    problems = []
    for rec in records:
        ov = overlays.pop(rec["id"], None)
        if not ov:
            continue
        data = rec["data"] or {}

        if ov.get("patches"):
            apply_patches(rec, ov["patches"], problems)
            data = rec["data"]

        if "rules" in ov:
            old = data.get("detection_rules")
            data["detection_rules"] = dict(ov["rules"])
            if old is not None and not ov["rules"]:
                problems.append("%s: rules removed" % rec["id"])

        if "severity" in ov:
            rec["severity"] = ov["severity"]

        if "mitre" in ov:
            rec["mitre_details"] = [{"id": i, "name": n} for i, n in ov["mitre"]]
            rec["mitre_attack"] = [i for i, _ in ov["mitre"]]

        answer = strip_tail(rec["messages"][2]["content"], "References")

        if "queries" in ov:
            data["detection_queries"] = dict(ov["queries"])

        # Re-render knowledge answers from `data` so text and rules cannot drift:
        # replacing a rule dict without re-rendering leaves the old artifact in the answer.
        if rec["record_type"] == "knowledge":
            renderer = bd.RENDERERS[rec["category"]]
            if rec["category"] in ("threat-hunting", "attack-detection"):
                rec["messages"][2]["content"] = renderer(data, rec["mitre_details"])
            else:
                rec["messages"][2]["content"] = renderer(data)
            answer = strip_tail(rec["messages"][2]["content"], "References")

        for heading, body in (ov.get("replace_sections") or {}).items():
            marker = "\n### " + heading + "\n"
            start = answer.find(marker)
            if start == -1:
                problems.append("%s: section %r not found for replacement" % (rec["id"], heading))
                continue
            end = answer.find("\n### ", start + len(marker))
            end = len(answer) if end == -1 else end
            answer = answer[:start] + marker + "\n" + body.strip() + "\n" + answer[end:]

        extra = []
        for title, body in ov.get("sections", []):
            extra.append("### %s\n\n%s" % (title, body.strip()))
        if ov.get("references"):
            extra.append("### References\n\n" + "\n".join("- " + r for r in ov["references"]))
        if extra:
            answer = answer.rstrip() + "\n\n" + "\n\n".join(extra)
        rec["messages"][2]["content"] = answer
        rec["tags"] = bd.derive_tags(rec)

    if overlays:
        problems.append("overlays without a record: %s" % sorted(overlays))
    return problems


def main():
    with open(DATASET, encoding="utf-8") as fh:
        records = json.load(fh)
    overlays = load_overlays()
    problems = apply(records, overlays)

    with open(DATASET, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(records, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    with open(os.path.join(HERE, "blue-team-dataset.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    print("applied overlays to %d records, %d problems" % (len(load_overlays()), len(problems)))
    for p in problems:
        print("PROBLEM:", p)


if __name__ == "__main__":
    main()
