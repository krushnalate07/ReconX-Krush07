# Changelog

## [2.3.0] - 2026-11-29

### Added

- HTML, JSON and TXT report generation.
- Automatic laboratory startup and shutdown.
- Automatic local SSL certificate generation.
- Persistent HTTPS laboratory server source.
- PIDFD-based process management.
- Startup failure rollback.
- Append-mode logging.
- Non-root execution support.
- 42 automated tests.

### Security

- Centralized local target validation.
- Secure HTTP session management.
- Disabled automatic redirects and environment proxies.
- HTTPS certificate verification.
- Restricted runtime and private key permissions.
- Process identity verification.
- Symbolic link and hard link checks.

### Validation

- 42 tests passed as root.
- 42 tests passed as normal user.
- Five laboratory services healthy.
- Controlled rollback test passed.
- Non-root startup verified.
- Non-root report generation verified.
- Python compilation passed.
- Dependency check passed.

## [2.2.0]

- Integrated Full Reconnaissance workflow.
- Ten reconnaissance and assessment modules.
- Execution duration and exception tracking.

## [2.1.0]

- Passive and active reconnaissance.
- DNS and subdomain analysis.
- Technology fingerprinting.
- Security headers and SSL/TLS assessment.
- WAF and load balancer simulations.
- Local network connectivity analysis.
- Interactive Rich terminal interface.

## Known Limitations

- Offline and simulated findings are not verified
  production security findings.
- Complete outbound network isolation is not verified.
- Abrupt startup interruption requires further testing.

## Release Status

Version 2.3.0
Working Educational Local Lab Release.
