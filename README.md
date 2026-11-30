# Blue Team Dataset (expert edition)

[![Validate](https://github.com/semenada/blue-team-dataset/actions/workflows/validate.yml/badge.svg)](https://github.com/semenada/blue-team-dataset/actions/workflows/validate.yml)

A single dataset of 30 records, built from 8 source JSON exports and lifted to a
usable engineering standard: verified ATT&CK mappings, valid detection rules and
concrete operational detail instead of generic advice.

## Files

| File | Purpose |
|---|---|
| `blue-team-dataset.json` | final array, 30 records (290 KB) |
| `blue-team-dataset.jsonl` | same records, one per line (271 KB) |
| `build_dataset.py` | step 1: normalize the 8 sources into one schema |
| `merge.py` | step 2: apply the expert overlay from `overlays/` |
| `validate.py` | step 3: checks, non-zero exit on failure |
| `export.py` | step 4: split rules into files, build the handbook and RAG chunks |
| `rules/` | 86 rule files + `INDEX.md` (record → language → file) |
| `BLUE-TEAM-REFERENCE.md` | one readable handbook, 155 KB, with a table of contents |
| `rag/chunks.jsonl` | 302 chunks (one `###` section = one chunk) with metadata |
| `overlays/*.py` | the expert layer itself: rules, sections, references, targeted fixes |
| `CASE-STUDY.md` | lab validation log and template, starting with `bt-detect-001` |
| `.github/workflows/validate.yml` | CI: runs validation and checks exported files are in sync |

Rebuild from scratch:

```powershell
cd datasets\blue-team
python build_dataset.py; python merge.py; python validate.py; python export.py
```

## How to use it

**Read it.** `BLUE-TEAM-REFERENCE.md` - table of contents, then the section you need.
Or grep the dataset: `rg "4769" datasets/blue-team`.

**Feed it to an assistant.** 290 KB fits in a context window as-is; `rag/chunks.jsonl`
matters only if you are building retrieval: one chunk per section, with `record_id`,
`section`, `mitre_attack`, `tags` and `text` already populated.

**Deploy the detections.** Convert `rules/sigma/*.yml` for your SIEM
(`sigma-cli convert -t splunk`), point `rules/yara/*.yar` at a scanner, adapt the rest
to your field schema. Before enabling anything: run it against historical logs,
calibrate thresholds and add allowlists. The rules are structurally valid but have
not been tested in a live environment.

## Releases

- [`v1.0`](https://github.com/semenada/blue-team-dataset/releases/tag/v1.0) - first tagged
  snapshot: dataset, 86 rules, handbook, RAG chunks and licenses in one zip archive.

## Record schema

```json
{
  "id": "bt-detect-001",
  "category": "attack-detection",
  "record_type": "knowledge | chat",
  "title": "Brute Force Authentication Attack",
  "severity": "medium",
  "mitre_attack": ["T1110.001", "T1110.003", "T1078"],
  "mitre_details": [{"id": "T1110.001", "name": "Password Guessing"}],
  "tags": ["attack-detection", "network", "splunk", "T1110.001"],
  "messages": [
    {"role": "system", "content": "..."},
    {"role": "user", "content": "..."},
    {"role": "assistant", "content": "..."}
  ],
  "data": {"detection_rules": {"sigma": "...", "splunk": "...", "suricata": "..."}},
  "metadata": {"source_file": "...", "source_index": 0, "source_id": "detect-001", "original_keys": []}
}
```

`messages` is populated in all 30 records, so the file works for fine-tuning and for
RAG (the structured fields are preserved in `data`).

## What was added on top of the sources

The original exports were notes: generic wording, pseudo-Sigma, YARA rules that match
almost anything, and ATT&CK mappings nobody had checked. Added:

- **108 expert sections**, 3-5 per record: telemetry and preconditions, baselines and
  thresholds, false positives and tuning, first-hour actions, containment trade-offs,
  legal/regulatory deadlines, recovery criteria, limitations.
- **50 rewritten detection artifacts** in `data` plus 19 inside answer bodies (Sigma,
  YARA, Splunk, Kusto, Suricata, Zeek) instead of pseudocode: Sigma rules carry
  `logsource`, `detection`, `condition`, `falsepositives`, `level`, `tags`; YARA rules
  reference only declared strings.
- **7 targeted factual fixes** in the text, for example:
  - `4648` is no longer presented as a pass-the-hash detection (PtH is 4624 type 3
    over NTLM);
  - `X-XSS-Protection: 1; mode=block` becomes `0`, because the legacy filter is
    deprecated and can itself introduce XSS;
  - mandatory 90-day password rotation is replaced with a banned-password list
    (NIST SP 800-63B).
- **101 references** to primary sources (Microsoft Learn, MITRE ATT&CK, OWASP, CISA, NIST).
- **Current ATT&CK numbering**: revoked ids (`T1070.001`, `T1562.001`, `T1562.004`) are
  replaced with the v18 equivalents (`T1685.005`, `T1685`, `T1686`).
- **Scenario debriefs**: what a strong analyst adds and which mistakes are common; for
  Exchange and SolarWinds, working rules instead of demonstration-only content.

Result: 152,547 characters of answers against 54,593 before the overlay; minimum
3,199 characters per record, average 5,084.

## How it is verified

`validate.py` (69 artifacts, 0 errors, 0 warnings):

- JSON and JSONL have the same records, ids are unique; every record has 3 messages,
  non-empty bodies, no `None`/`undefined` literals, balanced code fences.
- **Sigma**: YAML parses, `title`/`logsource`/`detection` present, `condition` references
  only existing keys, `level` is valid, tags are current ATT&CK techniques (checked
  against the official STIX bundle).
- **YARA**: braces balanced, rule declared, `condition` references only declared
  strings and wildcards.
- **Suricata/Snort**: header shape, balanced parentheses, `msg`/`sid`/`rev`.
- **SPL/Kusto**: non-empty pipeline stages, balanced quotes, no catch-all filters.
- **ATT&CK**: every id exists in `enterprise-attack.json` and is not revoked; names are
  compared with the canonical ones.
- Rules are checked both in `data` (`detection_rules` + `detection_queries`) and inside
  answer bodies: 69 artifacts.
- `export.py` re-validates every exported rule file (86 files, 0 errors) and chunk
  integrity (302 chunks, none empty).
- The same checks run in GitHub Actions on every push; `export.py` must not leave the
  committed rules, handbook or chunks out of sync.

## Verification limits

- Sigma/YARA are checked structurally but **not compiled** by a backend: `pySigma` and
  `yara-python` do not build on Python 3.15 without MSVC. Syntax and referential
  integrity are covered; backend conversion is not.
- SPL, Kusto, Zeek and Suricata are checked structurally; nothing was executed against
  a live stack.
- Facts were cross-checked with Microsoft Learn and STIX for the key events
  (4698, 4769, 4625, 4648, 1102), but not every statement in all 30 records was verified.
- Thresholds (`> 10`, `> 100`, `3x baseline`) are starting points. The text says
  explicitly that they must be calibrated per environment rather than enabled as-is.

## Composition

| Category | Records | Artifacts in `data` |
|---|---|---|
| attack-detection | 10 | 31 |
| threat-hunting | 6 | 12 |
| incident-response | 3 | 7 |
| log-analysis | 4 | - |
| hardening | 3 | - |
| scenario | 4 | - (+2 in body text) |
| **Total** | **30** | **50** (plus 19 in answer bodies) |

## License and publishing

- **Code** (`build_dataset.py`, `merge.py`, `validate.py`, `export.py`, `overlays/`) is
  MIT licensed, see `LICENSE`.
- **Data** (`blue-team-dataset.*`, `rules/`, `rag/`, `BLUE-TEAM-REFERENCE.md`) is
  CC BY 4.0, see `LICENSE-DATA`.
- `NOTICE.md` covers attribution to MITRE ATT&CK, Microsoft Learn, OWASP, Sigma and
  CISA/NIST, records that all indicators in the examples are sanitized (RFC 5737/1918,
  `example.com`, placeholders), and states the defensive intent.

Detections are structurally valid but untested in a live environment: run them against
your own logs and calibrate the thresholds before deployment.