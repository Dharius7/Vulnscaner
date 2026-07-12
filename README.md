# Authorized Read-Only Vulnerability Assessment Tool

This project provides a defensive Python 3 automation script for an authorized, read-only vulnerability assessment of company-owned infrastructure. It is intended for environments where a private application IP is mapped to a public URL through OPNsense, including deployments hosted inside Proxmox.

The script does not exploit vulnerabilities, brute force credentials, upload files, modify targets, restart services, change firewall rules, alter Proxmox/OPNsense settings, or perform remediation.

## Files

- `vuln_assessment.py` - CLI assessment tool.
- `requirements.txt` - Python dependencies.
- `sample_config.json` - Example configuration values.
- `sample_output/` - Example report structure.

## Installation

Python 3.10+ is required.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Install `nmap` separately if you want richer service/version detection. If `nmap` is not installed, the script continues with Python-native TCP connect checks against a conservative port list.

## Basic Usage

The script refuses to run unless `--confirm-authorized` is supplied.

```bash
python vuln_assessment.py \
  --target-url https://app.example.com \
  --private-ip 192.168.10.20 \
  --domain app.example.com \
  --allowed-subnet 192.168.10.0/24 \
  --output-dir reports \
  --scan-profile safe \
  --confirm-authorized
```

With a known public IP:

```bash
python vuln_assessment.py \
  --target-url https://app.example.com \
  --private-ip 192.168.10.20 \
  --public-ip 203.0.113.25 \
  --domain app.example.com \
  --allowed-subnet 192.168.10.0/24 \
  --output-dir reports \
  --scan-profile balanced \
  --confirm-authorized
```

From a Proxmox shell in read-only mode:

```bash
python3 vuln_assessment.py \
  --target-url https://app.example.com \
  --private-ip 192.168.10.20 \
  --public-ip 203.0.113.25 \
  --domain app.example.com \
  --allowed-subnet 192.168.10.0/24 \
  --output-dir /root/assessment-reports \
  --scan-profile safe \
  --proxmox-readonly \
  --confirm-authorized
```

Optional nmap NSE vulnerability checks are disabled by default and require two flags:

```bash
python vuln_assessment.py \
  --target-url https://app.example.com \
  --public-ip 203.0.113.25 \
  --domain app.example.com \
  --output-dir reports \
  --scan-profile safe \
  --enable-nse-vuln-checks \
  --confirm-nse-risk \
  --confirm-authorized
```

This uses only NSE scripts that match both the `vuln` and `safe` nmap categories, but it can generate additional traffic. Use it only when explicitly authorized.

## Scope Protection

The tool validates scope before network checks:

- IP targets must match `--private-ip`, `--public-ip`, or fall inside `--allowed-subnet`.
- Domain and URL hosts must match the supplied `--domain` or `--target-url` host.
- If a domain resolves to an IP outside the approved IP scope, that IP is logged, reported, and not port scanned.
- Redirects to off-scope hosts are not followed.

The `--allowed-subnet` option is used for validation. The script does not enumerate or sweep an entire subnet by default.

## What It Checks

Network and service discovery:

- DNS resolution details.
- Open ports and service metadata where available.
- `nmap` service/version detection when installed.
- Python-native TCP connect checks when `nmap` is missing.
- Internal versus external exposure comparison.
- Risky public services such as SSH, RDP, Proxmox, databases, Redis, Elasticsearch, MongoDB, FTP, Telnet, SMTP, and alternate admin ports.

Web checks:

- HTTP status and redirect chain.
- TLS certificate validation and expiry.
- TLS hostname/certificate validation failures.
- Supported TLS protocol probing where the local Python/OpenSSL stack allows it.
- Security headers.
- Cookie flags.
- Server and technology headers.
- Directory listing signatures.
- Safe `HEAD`/`GET` checks for common sensitive paths.

Optional Proxmox read-only checks:

- Detects whether the script appears to be running on a Proxmox host.
- Runs read-only commands such as `pveversion`, `qm list`, and `pct list`.
- Attempts read-only qemu guest agent network inventory when available.
- Does not start, stop, restart, migrate, delete, modify, or reconfigure VMs or containers.

## Reports

The output directory contains:

- `assessment.log` - JSON-lines structured log of actions, skips, warnings, and errors.
- `assessment_report.json` - Raw structured report.
- `findings_summary.csv` - Management-friendly finding summary.
- `technical_report.md` - Technical review report.
- `technical_report.html` - HTML report.
- `proxmox_findings.json` - Created when `--proxmox-readonly` is used.

Each finding includes title, target, description, evidence, risk level, business impact, remediation, exposure, and category.

## Risk Model

- `Critical` - Exposed admin panels/databases, default insecure services, expired production TLS, exposed sensitive files.
- `High` - Weak TLS, missing major headers, public SSH, version/banner leakage.
- `Medium` - Missing optional headers, administrative paths, unexpected exposure differences.
- `Low` - Minor leakage, redirect hygiene issues, robots metadata.
- `Info` - Normal service discovery and metadata.

## Safety Boundaries

This tool intentionally excludes:

- Exploit code.
- Authentication bypass.
- SQL injection or XSS exploitation.
- Password attacks, credential stuffing, or brute forcing.
- File uploads or web shell checks.
- Destructive payloads.
- DoS or stress testing.
- Automatic remediation.
- Firewall, Proxmox, OPNsense, VM, or application changes.
