# ReconX

## Automated Web Application Reconnaissance Framework

- Version: 3.0.2
- Platform: Kali Linux / Compatible Linux
- Language: Python
- License: MIT

ReconX is a modular web reconnaissance and security
configuration assessment framework designed for cybersecurity
education and authorized security assessments.

ReconX is not restricted to a specific website,
technology stack or hosting provider.

## Live Reconnaissance

Option 01 provides authorized live web reconnaissance
without requiring local laboratory services.

### Features

- Public DNS and IP discovery
- HTTP port 80 and HTTPS port 443 support
- HTTPS redirect detection
- SSL/TLS certificate verification
- Certificate expiry and fingerprint analysis
- Certificate-based subdomain discovery
- DNS verification of discovered candidates
- Security header assessment
- Basic Content Security Policy assessment
- Cookie security attribute assessment
- Technology and HTML metadata extraction
- Server version disclosure observations
- Proxy and cache evidence classification
- Security configuration recommendations
- JSON, HTML and TXT reports

## Local Laboratory

Options 02 through 13 provide offline analysis,
controlled reconnaissance and simulated infrastructure
assessment.

## Installation

Use a normal user in a user-owned project directory.

Requirements:

- Linux with PIDFD support for laboratory mode
- Python 3 and virtual environment support
- OpenSSL, curl, dig, ss, flock and ping

Install dependencies:

    python3 -m venv venv
    source venv/bin/activate
    python -m pip install -r requirements.txt
    chmod +x start_lab.sh stop_lab.sh

## Live Mode Usage

    source venv/bin/activate
    python reconx.py

Select option 01 and enter an authorized HTTP or HTTPS URL.

Confirm authorization before continuing.

Local laboratory services are not required.

## Laboratory Usage

Start the laboratory:

    ./start_lab.sh

Launch ReconX:

    python reconx.py

Stop the laboratory:

    ./stop_lab.sh

Use the same normal user for all three operations.

## Menu Options

| Option | Module | Scope |
|--------|--------|-------|
| 01 | Live Reconnaissance and Reports | Authorized live targets |
| 02 | Passive Reconnaissance | Offline datasets |
| 03 | Active Reconnaissance | Local lab |
| 04 | DNS Enumeration | Local lab |
| 05 | Subdomain Discovery | Local lab |
| 06 | Technology Fingerprinting | Local lab |
| 07 | Security Headers Analysis | Local lab |
| 08 | SSL/TLS Assessment | Local lab |
| 09 | WAF Detection | Local simulation |
| 10 | Network and Port Analysis | Local lab |
| 11 | Full Reconnaissance | Local lab |
| 12 | Generate Report | Local lab |
| 13 | Load Balancer Analysis | Local simulation |
| 00 | Exit | Application |

## Laboratory Services

| Service | Address | Port |
|---------|---------|------|
| HTTP | 127.0.0.1 | 8000 |
| HTTPS | 127.0.0.1 | 8443 |
| DNS | 127.0.0.1 | 5353 |
| WAF | 127.0.0.1 | 8080 |
| Load Balancer | 127.0.0.1 | 8081 |
| Closed Port Control | 127.0.0.1 | 9999 |

Local domain: reconx.test

Runtime directory: /tmp/reconx-lab

## Reports

Live report filenames include the target hostname and a timestamp.

Reports are stored in the reports directory.

- JSON: structured live assessment results
- HTML: readable assessment output
- TXT: terminal assessment output

Review reports before sharing them publicly.

## Project Structure

    ReconX/
        data/
        lab/
        modules/
        reports/
        templates/
        tests/
        utils/
        reconx.py
        start_lab.sh
        stop_lab.sh
        requirements.txt
        README.md
        CHANGELOG.md
        SECURITY.md
        LICENSE

## Automated Testing

    python -m unittest discover -s tests -v
    python -m pip check

Release validation includes 98 automated tests,
HTTP and HTTPS live smoke tests, report generation
and dependency consistency checks.

## Security Design

- Explicit authorization confirmation
- Verified HTTPS connections
- Disabled automatic redirect following
- Disabled environment-derived HTTP proxies
- Bounded certificate-derived DNS verification
- Loopback-only laboratory services
- PIDFD-based laboratory process management
- Cookie values excluded from cookie assessment results
- Normal user execution recommended

## Limitations

- Live Mode supports standard HTTP and HTTPS ports only.
- Assessment examines the supplied URL, not every page.
- Redirect destinations are not automatically visited.
- Subdomain discovery is limited to certificate-derived names.
- DNS resolution does not prove application availability.
- TLS assessment examines the negotiated connection only.
- Configuration findings require manual review.
- Technology metadata is not independently verified.
- Live WAF and load balancer topology are not verified.
- Live network port scanning is not implemented.
- Authentication and exploit testing are not implemented.
- Universal website compatibility is not established.
- ReconX is not a comprehensive vulnerability scanner.

## Ethical Usage

Use ReconX only against systems you own or have explicit
permission to assess.

Respect authorization scope, applicable laws
and service restrictions.

## License

MIT License. See LICENSE for details.

**ReconX - Learn. Analyze. Understand. Secure.**
