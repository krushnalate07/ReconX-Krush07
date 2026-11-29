# ReconX

## Automated Web Application Reconnaissance Framework

Version: 2.3.0
Platform: Kali Linux
Language: Python
License: MIT
Scope: Authorized Local Lab Only

ReconX is a modular Python-based reconnaissance
framework designed for cybersecurity education
and authorized local laboratory testing.

## Features

- Interactive Rich terminal interface
- 12 integrated menu modules
- Offline OSINT analysis
- Local DNS and subdomain discovery
- HTTP and HTTPS reconnaissance
- Technology fingerprinting
- Security headers assessment
- SSL/TLS assessment
- Simulated WAF detection
- Local TCP connectivity analysis
- Simulated load balancer analysis
- Automated full reconnaissance
- HTML, JSON and TXT reports
- Automatic lab startup and shutdown
- Automatic SSL certificate generation
- Secure HTTP client
- PIDFD process management
- Startup failure rollback
- Append-mode logging
- Non-root execution support
- 42 automated tests

## Requirements

- Kali Linux or compatible Linux
- Python with Linux PIDFD support
- Python virtual environment
- OpenSSL, curl, dig, ss, flock and ping

Tested with Python 3.14.7.

## Installation

Run as a normal user in a user-owned project directory.

    python3 -m venv venv
    source venv/bin/activate
    python -m pip install -r requirements.txt
    chmod +x start_lab.sh stop_lab.sh

## Usage

Start the laboratory:

    ./start_lab.sh

Launch ReconX:

    source venv/bin/activate
    python reconx.py

Stop the laboratory:

    ./stop_lab.sh

Use the same normal user for all three operations.

## Modules

| Option | Module |
|--------|--------|
| 01 | Passive Reconnaissance |
| 02 | Active Reconnaissance |
| 03 | DNS Enumeration |
| 04 | Subdomain Discovery |
| 05 | Technology Fingerprinting |
| 06 | Security Headers |
| 07 | SSL/TLS Assessment |
| 08 | WAF Simulation |
| 09 | Network and Port Analysis |
| 10 | Full Reconnaissance |
| 11 | Report Generation |
| 12 | Load Balancer Simulation |
| 00 | Exit |

## Local Laboratory

| Service | Address | Port |
|---------|---------|------|
| HTTP | 127.0.0.1 | 8000 |
| HTTPS | 127.0.0.1 | 8443 |
| DNS | 127.0.0.1 | 5353 |
| WAF | 127.0.0.1 | 8080 |
| Load Balancer | 127.0.0.1 | 8081 |
| Closed Port Control | 127.0.0.1 | 9999 |

Local test domain: reconx.test

Runtime directory: /tmp/reconx-lab

## Project Structure

    ReconX/
        data/
        lab/
        modules/
        reports/
        templates/
        tests/
        utils/
        start_lab.sh
        stop_lab.sh
        reconx.py
        requirements.txt
        README.md
        CHANGELOG.md
        SECURITY.md
        LICENSE
        .gitignore

## Automated Testing

    python -m unittest discover -s tests -v

| Test Suite | Passed |
|------------|--------|
| Target Validator | 15/15 |
| Secure HTTP Client | 15/15 |
| Process Manager | 12/12 |
| Total | 42/42 |

All 42 tests passed under both root and normal user.

## Report Generation

Select option 11 to generate HTML, JSON and TXT reports.

Reports are stored in the reports directory.

JSON reports contain metadata and captured output,
rather than fully structured per-module findings.

## Security Design

- Local target validation
- Loopback-only lab service bindings
- Disabled automatic HTTP redirects
- Disabled environment-derived HTTP proxies
- HTTPS certificate verification
- Restricted runtime permissions
- PID identity verification
- PIDFD-based process management
- Normal user execution recommended

## Validation Results

- 42 automated tests passed
- Five laboratory services healthy
- Controlled rollback test passed
- Non-root startup verified
- Non-root report generation verified
- Python compilation passed
- Dependency check passed

## Limitations

- Passive OSINT uses offline sample datasets.
- DNS results originate from the local lab.
- WAF and load balancer findings are simulated.
- Security header presence does not guarantee security.
- Process completion does not guarantee scan success.
- Complete outbound network isolation is not verified.
- Abrupt startup interruption is not fully tested.
- ReconX is not a certified vulnerability scanner.

## Ethical Usage

Use ReconX only within the authorized local laboratory.
Do not use this framework against external systems.

## License

MIT License. See LICENSE for details.

## Release

ReconX v2.3.0
Working Educational Local Lab Release.

**ReconX - Learn. Analyze. Understand. Secure.**

## ReconX v3.0 Development Preview

Live HTTPS reconnaissance is available through menu option 13.

### Live Mode Features

- Public DNS records and IP addresses
- Verified TLS connections
- Certificate metadata and SHA-256 fingerprint
- Certificate DNS name classification
- Security header analysis
- Technology metadata
- HTTP infrastructure evidence
- Structured JSON, HTML and TXT reports

Live Mode does not require the local lab servers.

### Current Limitations

- Active subdomain discovery is not implemented.
- WAF presence is not independently verified.
- Load balancer topology and backend count remain unknown.
- Network port assessment remains lab-only.
- Missing security headers are not confirmed vulnerabilities.
- Live Mode supports HTTPS on port 443.
- Use only on authorized targets.

### Testing

Run automated tests:

    python -m unittest discover -s tests -v

Development validation: 53 automated tests passed.

## v3.0-beta.1

The beta includes:

- Integrated live HTTPS reconnaissance
- DNS and IP discovery
- TLS certificate assessment
- HTTP security header analysis
- Public HTML metadata
- Security recommendations
- Proxy and cache evidence classification
- HTTP error handling
- Structured JSON, HTML and TXT reports

Independent WAF verification, complete subdomain discovery,
live port scanning and backend topology verification
are not implemented in Live Mode.

