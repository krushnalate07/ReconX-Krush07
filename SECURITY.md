
# Security Policy

## Project Information

- Project: ReconX
- Current Version: 2.3.0
- Developer: Krushna Rameshwar Late (Krush07)
- License: MIT
- Language: Python
- Platform: Kali Linux

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.3.x   | Yes       |
| 2.2.x   | No        |
| 2.1.x   | No        |
| < 2.1   | No        |

## Authorized Usage

ReconX is designed for:

- Cybersecurity education.
- Authorized security research.
- Local laboratory testing.
- Web application security assessment.
- Defensive security learning.
- Academic demonstrations.

Users must obtain explicit authorization before
performing security assessments on systems they
do not own.

## Assessment Scope

The current implementation is designed around
an authorized local laboratory environment.

Configured laboratory endpoints include:

- HTTP Lab: 127.0.0.1:8000
- HTTPS Lab: 127.0.0.1:8443
- WAF Lab: 127.0.0.1:8080
- Local DNS laboratory.
- Local network laboratory.
- Simulated load balancer laboratory.

## Assessment Limitations

- Passive OSINT uses offline sample datasets.
- WAF detection includes simulated results.
- Load balancer analysis uses simulated backend
  identities.
- Module execution does not guarantee successful
  security assessment.
- Findings require independent verification.
- ReconX is not a replacement for professional
  penetration testing or security auditing.

## Reporting a Vulnerability

If you discover a security vulnerability in ReconX,
please report it responsibly.

A vulnerability report should include:

1. Affected ReconX version.
2. Description of the vulnerability.
3. Affected module or file.
4. Steps to reproduce in a local laboratory.
5. Expected and observed behavior.
6. Potential security impact.
7. Suggested remediation, if available.

Use GitHub Private Vulnerability Reporting when
available.

Do not publicly disclose sensitive vulnerability
details before the maintainer has had a reasonable
opportunity to investigate.

## Responsible Disclosure

Security researchers are encouraged to:

- Respect authorization boundaries.
- Avoid accessing sensitive information.
- Avoid disrupting systems or services.
- Protect confidential information.
- Report findings responsibly.
- Perform testing in controlled environments.

## Data Protection

Generated reports may contain technical information
about assessed systems.

Users should:

- Store reports securely.
- Avoid publishing sensitive assessment results.
- Never commit API keys or credentials.
- Protect private keys and environment files.
- Review files before uploading to public repositories.

## Dependency Security

Users should regularly review installed Python
dependencies and apply appropriate security updates.

Dependency compatibility can be checked using:

    python -m pip check

A successful dependency check does not guarantee
that dependencies are free from vulnerabilities.

## Disclaimer

ReconX is provided under the MIT License without
warranty.

Users are responsible for ensuring that their
activities comply with applicable laws and
authorization requirements.

## Maintainer

Krushna Rameshwar Late (Krush07)

## Policy Version

Security Policy: 1.0
ReconX Version: 2.3.0
Last Updated: 2026-11-28
