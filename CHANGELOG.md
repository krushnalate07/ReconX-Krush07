# ReconX v3.0.2

## Improved

- Domain-based live report filenames.
- Consistent HTML, JSON and TXT naming.
- Sanitized hostname and unique timestamps.
- Existing reports remain unchanged.
- No additional dependencies.

---

# ReconX v3.0.1

## Fixed

- Explicit HTTP connection failure classification.
- Security headers marked Not Assessed when analysis fails.
- Clear distinction between missing and unavailable evidence.
- Improved HTTP and TLS assessment coverage reporting.
- Clarified limitations of zero confirmed vulnerabilities.

## Testing

- Added four HTTP failure handling tests.
- Total automated tests: 98.
- No additional dependencies.

---

# ReconX v3.0.0

## Added

- Integrated live reconnaissance through option 01.
- HTTP and HTTPS standard-port support.
- Public DNS and IP discovery.
- Verified TLS certificate assessment.
- Certificate-derived subdomain DNS verification.
- Security configuration and cookie assessment.
- HTTP redirect evidence.
- Structured JSON, HTML and TXT live reports.
- Expanded automated test coverage.

## Changed

- Updated menu to 13 options.
- Separated live and laboratory assessment scopes.
- Improved evidence classification.
- Updated documentation and release branding.

## Removed

- Experimental application security lab modules.
- Experimental authentication and browser security modules.
- Unused browser automation dependencies.

## Limitations

Live WAF verification, complete subdomain discovery,
live port scanning and backend topology verification
remain outside this release scope.

---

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
