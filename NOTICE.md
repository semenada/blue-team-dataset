# Notice and attribution

This repository contains original analysis text and detection rules written for
this dataset. It references, but does not reproduce, third-party material.

## Third-party references

- **MITRE ATT&CK** - technique IDs and names are used to map detections.
  ATT&CK is maintained by The MITRE Corporation and licensed under
  CC BY 4.0. https://attack.mitre.org/
- **Microsoft Learn** - event IDs, audit-policy requirements and product
  behaviour are cited with links to the relevant documentation pages.
  https://learn.microsoft.com/
- **OWASP** - web application security guidance is cited by link; OWASP
  content is licensed under CC BY-SA 4.0. https://owasp.org/
- **Sigma** - the rule format follows the Sigma specification. The Sigma
  project is at https://github.com/SigmaHQ/sigma; the rules in `rules/sigma/`
  here are original and are not copies of community rules.
- **CISA / NIST** - incident-response and hardening references are cited by link.

No affiliation with, or endorsement by, any of the above is implied.

## Sample indicators

All IP addresses, domains, hashes and wallet addresses in the examples are
sanitized: they use documentation ranges (RFC 5737, RFC 1918), example domains
(`example.com`), or explicit placeholders. Any resemblance to real
infrastructure is coincidental.

## Intended use

The material is intended for defensive security work: detection engineering,
SOC training, tabletop exercises, and blue-team education. The `how_to_attack`
sections describe adversary behaviour so that it can be detected; they are
summaries of publicly documented ATT&CK techniques, not operational tooling.

Detection content here has been structurally validated but not tested against a
live environment. Review and tune before deploying.
