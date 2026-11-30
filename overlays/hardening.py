"""Expert overlay for the hardening guides."""

OVERLAY = {
    "bt-harden-001": {
        "patches": [
            ("Set maximum password age to 90 days",
             "Set maximum password age to 0 (no forced expiry) and block breached passwords instead - forced rotation measurably produces weaker passwords (NIST SP 800-63B)"),
            ("Set minimum password length to 14+ characters",
             "Set minimum password length to 14+ characters and enable a banned-password list (custom dictionary + Have I Been Pwned feed)"),
        ],
        "sections": [
            ("Compatibility and Rollback", """Every control on this list has a blast radius, and the ones with the largest are the ones auditors ask for first:
- **SMB signing / disabling SMBv1** breaks old NAS appliances, printers, and some backup targets. Inventory SMBv1 clients before disabling, and expect a two-phase rollout.
- **Restricting NTLM** breaks legacy applications and appliances that authenticate over NTLM (older MFPs, some Java apps, some monitoring). Use *Audit NTLM* first (`Network security: Restrict NTLM: Audit`), collect for two weeks, then enforce with an exception list.
- **LAPS** requires a schema extension and a client-side extension on every host; deploying it half-way gives you a false sense of coverage.
- **AppLocker/WDAC** will block line-of-business software if the rule set is built from a default template without an audit phase.

Rollback is a GPO backup plus a tested restore path, not "we will revert the change". Back up the GPO object, export the registry baseline, and deploy to a pilot ring before the estate."""),
            ("Implementation at Scale", """Do not hand-configure servers. Use one of:
- **GPO** for domain-joined Windows, with the CIS/Microsoft Security Baseline imported and then *differenced* against your needs - importing a baseline unedited guarantees a wave of breakage.
- **Intune/DSC/Ansible** for cloud and non-domain hosts, so the same control has the same value everywhere.

Drift is the real enemy: a control is only in place if it is re-verified continuously. Script the verification commands from this guide into a weekly job and alert on deviation; a spreadsheet snapshot from last quarter is not evidence."""),
            ("Exceptions and Risk Acceptance", """Some controls cannot be applied to some systems, and pretending otherwise produces shadow IT. Record each exception with:
- the control and the affected host group;
- the compensating control actually in place (network segmentation, extra monitoring, jump host);
- an owner and an expiry date;
- the review cadence.

Audit findings are satisfied by *documented, approved* exceptions; they are not satisfied by a silent "we skipped that one". An exception register is also how you avoid re-litigating the same legacy app every audit cycle."""),
        ],
        "references": [
            "https://www.cisecurity.org/benchmark/microsoft_windows_server",
            "https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview",
            "https://pages.nist.gov/800-63-4/sp800-63b.html",
            "https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/",
        ],
    },
    "bt-harden-002": {
        "sections": [
            ("Compatibility and Rollback", """- **Key-only SSH** (`PasswordAuthentication no`) breaks CI/CD runners, legacy automation and disaster-recovery console access unless keys are distributed first. Keep one break-glass account with a documented, monitored exception, or accept lockout risk.
- **SELinux/AppArmor enforcing** exposes application bugs that were hidden in permissive mode. Run permissive for a week, collect denials, write policy, then enforce - never flip it in production without that cycle.
- **sysctl hardening** (`rp_filter=1`, `accept_redirects=0`) breaks asymmetric routing and some load-balanced/VPN topologies. Check the network path before applying estate-wide.
- **Removing packages** breaks dependencies silently. Use `rpm -q --whatrequires` / `apt rdepends` before removal, and keep a snapshot.

Rollback: configuration management gives you the previous state; make sure it is a *tested* path (restore the VM snapshot or re-apply the previous playbook), not a hope."""),
            ("Implementation at Scale", """- **Ansible/Chef/Puppet** for configuration; a shell script that "hardens" a host is unmaintainable and unauditable.
- **OpenSCAP / Lynis** for continuous verification against a benchmark; wire the results into the same alerting as the rest of the estate.
- **Immutable images** for servers: harden the base image once, rebuild rather than patch drift. This is the only approach that scales past a few hundred hosts.
- **sudoers via configuration management**, with `visudo -c` validation in CI - a syntax error in sudoers locks everyone out of privilege escalation, including you."""),
            ("Exceptions and Risk Acceptance", """Typical legitimate exceptions: legacy applications requiring password SSH, vendor appliances with fixed accounts, and workloads that need raw sockets or unconfined SELinux. Each needs a compensating control (network ACL, jump host, extra audit rules) and an expiry.

Keep the exception list in the same repository as the hardening code, so a reviewer can see both the rule and its documented deviation in one diff."""),
        ],
        "references": [
            "https://www.cisecurity.org/benchmark/distribution_independent_linux",
            "https://www.open-scap.org/",
            "https://csrc.nist.gov/pubs/sp/800/123/final",
            "https://man7.org/linux/man-pages/man5/sudoers.5.html",
        ],
    },
    "bt-harden-003": {
        "patches": [
            ("Set X-XSS-Protection: 1; mode=block",
             "Set X-XSS-Protection: 0 - the legacy browser filter is deprecated, can itself introduce XSS, and is superseded by CSP"),
            ("xssstrike -u 'https://example.com/search?q=test'",
             "xsstrike -u 'https://example.com/search?q=test'"),
            ("burpsuite -> CSRF PoC generator",
             "Burp Suite: Engagement tools > Generate CSRF PoC"),
        ],
        "sections": [
            ("Compatibility and Rollback", """The controls that break applications are the ones that actually work:
- **CSP** breaks inline scripts, `eval`, and third-party widgets. Roll out with `Content-Security-Policy-Report-Only`, collect violations for two weeks, then enforce. A strict CSP without `unsafe-inline` is a project, not a header.
- **HSTS** with `preload` is effectively irreversible for the domain and every subdomain - do not submit to the preload list until all subdomains are HTTPS-only.
- **`SameSite=Strict`** breaks SSO redirects and cross-site flows; `Lax` is the usual compromise, with `None; Secure` only where genuinely required.
- **Restrictive CORS** breaks partner integrations that rely on wildcard origins. Allowlist explicitly and version the list.

Rollback for headers is trivial (remove the header); rollback for preload and for cookie scoping changes is not. Sequence accordingly."""),
            ("Implementation at Scale", """- Set headers at the **edge** (reverse proxy/CDN/WAF) as well as in the app, and verify the effective response - the app can silently overwrite them.
- Put a **baseline scan in CI** (ZAP baseline, nuclei templates) so a missing header fails the build instead of being found in next year's pentest.
- Keep a **test suite for auth flows** (login, MFA, logout, session rotation) that runs on every deploy; session handling regressions are the most common way a hardened app becomes soft again.
- Treat the CSP as code: versioned, reviewed, with a violation-report sink that someone actually reads."""),
            ("Exceptions and Risk Acceptance", """Legitimate exceptions exist for legacy pages that cannot run without `unsafe-inline`, partner embeds, and third-party scripts with no SRI. In each case:
- scope the exception to the specific path or origin, not the whole site;
- set an expiry and a migration ticket;
- compensate with output encoding and a WAF rule for the affected path.

A site-wide CSP exception is equivalent to having no CSP, and it is the first thing an attacker checks."""),
        ],
        "references": [
            "https://owasp.org/www-project-secure-headers/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
            "https://owasp.org/www-project-application-security-verification-standard/",
        ],
    },
}