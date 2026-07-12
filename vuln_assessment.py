#!/usr/bin/env python3
"""
Authorized read-only vulnerability assessment helper.

LEGAL AND SAFETY NOTICE
=======================
Run this tool only against systems you own or have explicit written
authorization to assess. The tool is designed for defensive, read-only
vulnerability assessment. It does not exploit vulnerabilities, brute force
credentials, upload files, change firewall rules, restart services, modify
Proxmox/OPNsense/VM/application settings, or perform remediation.

The operator is responsible for ensuring that every supplied target, domain,
IP address, and subnet is in scope. The script refuses to run unless
--confirm-authorized is provided.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import warnings
import xml.etree.ElementTree as ET
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

try:
    import requests
except ImportError as exc:  # pragma: no cover - exercised by operators.
    requests = None  # type: ignore[assignment]
    REQUESTS_IMPORT_ERROR: ImportError | None = exc
else:
    REQUESTS_IMPORT_ERROR = None

try:  # Rich is optional; the script still works without it.
    from rich.console import Console
    from rich.table import Table
except ImportError:  # pragma: no cover - optional dependency.
    Console = None
    Table = None

try:
    from urllib3.exceptions import InsecureRequestWarning

    warnings.filterwarnings("ignore", category=InsecureRequestWarning)
except Exception:  # pragma: no cover - urllib3 internals may vary.
    pass


APP_NAME = "AuthorizedReadOnlyVulnAssessment"
APP_VERSION = "1.0.0"
DEFAULT_USER_AGENT = f"{APP_NAME}/{APP_VERSION}"

RISK_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}

RISKY_PORTS = {
    21: ("FTP", "High", "FTP can expose credentials and file transfer surfaces."),
    22: ("SSH", "High", "Public SSH increases remote administration exposure."),
    23: ("Telnet", "Critical", "Telnet transmits credentials in clear text."),
    25: ("SMTP", "High", "SMTP should be exposed only when intentionally operated."),
    3306: ("MySQL", "Critical", "Databases should not normally be exposed publicly."),
    3389: ("RDP", "Critical", "Public RDP is a high-value remote access target."),
    5432: ("PostgreSQL", "Critical", "Databases should not normally be exposed publicly."),
    6379: ("Redis", "Critical", "Redis should not be publicly reachable."),
    8006: ("Proxmox", "Critical", "The Proxmox management interface should not be public."),
    8080: ("Admin/Web Alternate", "High", "Alternate admin panels are often overlooked."),
    8443: ("Admin/Web Alternate TLS", "High", "Alternate admin panels are often overlooked."),
    9200: ("Elasticsearch", "Critical", "Elasticsearch should not be publicly reachable."),
    27017: ("MongoDB", "Critical", "MongoDB should not be publicly reachable."),
}

BASE_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    465,
    587,
    993,
    995,
    3306,
    3389,
    5432,
    5900,
    6379,
    8006,
    8080,
    8443,
    9200,
    27017,
]

BALANCED_EXTRA_PORTS = [
    81,
    88,
    135,
    139,
    389,
    636,
    1433,
    1521,
    2049,
    2375,
    3000,
    5000,
    5601,
    5985,
    5986,
    9000,
    9090,
    9443,
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "risk": "High",
        "https_only": True,
        "impact": "Users may be exposed to protocol downgrade or SSL stripping attacks.",
        "remediation": "Enable HSTS with an appropriate max-age after confirming HTTPS is stable.",
    },
    "Content-Security-Policy": {
        "risk": "High",
        "https_only": False,
        "impact": "Browser-side injection issues can have a larger blast radius.",
        "remediation": "Define a Content-Security-Policy suited to the application.",
    },
    "X-Frame-Options": {
        "risk": "Medium",
        "https_only": False,
        "impact": "Pages may be more exposed to clickjacking.",
        "remediation": "Set X-Frame-Options or use CSP frame-ancestors.",
    },
    "X-Content-Type-Options": {
        "risk": "Medium",
        "https_only": False,
        "impact": "Browsers may MIME-sniff content unexpectedly.",
        "remediation": "Set X-Content-Type-Options: nosniff.",
    },
    "Referrer-Policy": {
        "risk": "Low",
        "https_only": False,
        "impact": "URLs may leak through the Referer header.",
        "remediation": "Set a Referrer-Policy such as strict-origin-when-cross-origin.",
    },
    "Permissions-Policy": {
        "risk": "Low",
        "https_only": False,
        "impact": "Browser features may be available more broadly than required.",
        "remediation": "Set a Permissions-Policy that disables unused browser features.",
    },
}

SENSITIVE_PATHS = [
    ("/.env", "Critical", "Environment files may expose secrets."),
    ("/backup.zip", "Critical", "Backup archives may expose source code or data."),
    ("/config.php", "Critical", "Configuration files may expose secrets."),
    ("/phpinfo.php", "High", "phpinfo output may expose sensitive runtime configuration."),
    ("/.git/", "Critical", "Exposed Git metadata may expose source code history."),
    ("/robots.txt", "Info", "robots.txt can reveal interesting application paths."),
    ("/security.txt", "Info", "security.txt provides security contact metadata."),
    ("/admin", "Medium", "Admin paths should be access controlled and intentionally exposed."),
    ("/login", "Low", "Login path discovered; review exposure and access protections."),
]

MANAGEMENT_PORTS = {22, 3389, 8006, 8080, 8443, 5900, 5985, 5986}
DATABASE_PORTS = {3306, 5432, 6379, 9200, 27017, 1433, 1521}
WEB_PORTS = {80, 443, 8080, 8443, 8006, 3000, 5000, 9000, 9090, 9443}


@dataclass
class Finding:
    title: str
    target: str
    description: str
    evidence: str
    risk: str
    business_impact: str
    recommendation: str
    exposure: str = "unknown"
    category: str = "general"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ServicePort:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ServiceScanResult:
    target: str
    target_type: str
    ip: str | None = None
    source: str = "unknown"
    ports: list[ServicePort] = field(default_factory=list)
    skipped_reason: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ports"] = [port.to_dict() for port in self.ports]
        return data


@dataclass
class AssessmentConfig:
    target_url: str | None
    private_ip: str | None
    public_ip: str | None
    domain: str | None
    allowed_subnets: list[str]
    output_dir: Path
    scan_profile: str
    confirm_authorized: bool
    enable_nse_vuln_checks: bool
    confirm_nse_risk: bool
    proxmox_readonly: bool
    timeout: float
    max_workers: int
    expected_public_ports: set[int]


class JsonLogFormatter(logging.Formatter):
    """JSON-line formatter for structured assessment logs."""

    RESERVED = {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
    }

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": dt.datetime.fromtimestamp(
                record.created, tz=dt.timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in self.RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


class Reporter:
    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet
        self.console = Console() if Console else None

    def print(self, message: str, style: str | None = None) -> None:
        if self.quiet:
            return
        if self.console:
            self.console.print(message, style=style)
        else:
            print(message)

    def table(self, title: str, rows: list[tuple[str, str]]) -> None:
        if self.quiet:
            return
        if self.console and Table:
            table = Table(title=title)
            table.add_column("Item")
            table.add_column("Value")
            for key, value in rows:
                table.add_row(str(key), str(value))
            self.console.print(table)
        else:
            print(title)
            for key, value in rows:
                print(f"  {key}: {value}")


class ScopeValidator:
    def __init__(self, config: AssessmentConfig, logger: logging.Logger) -> None:
        self.config = config
        self.logger = logger
        self.findings: list[Finding] = []
        self.allowed_networks: list[ipaddress._BaseNetwork] = []
        self.explicit_ips: set[str] = set()
        self.explicit_domains: set[str] = set()
        self.resolutions: dict[str, list[str]] = {}
        self.skipped_resolved_ips: dict[str, list[str]] = {}
        self._load_scope()

    def _load_scope(self) -> None:
        for raw_subnet in self.config.allowed_subnets:
            try:
                self.allowed_networks.append(ipaddress.ip_network(raw_subnet, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid --allowed-subnet value {raw_subnet!r}: {exc}") from exc

        for raw_ip in [self.config.private_ip, self.config.public_ip]:
            if not raw_ip:
                continue
            try:
                self.explicit_ips.add(str(ipaddress.ip_address(raw_ip)))
            except ValueError as exc:
                raise ValueError(f"Invalid IP address {raw_ip!r}: {exc}") from exc

        if self.config.domain:
            self.explicit_domains.add(normalize_hostname(self.config.domain))
        if self.config.target_url:
            host = host_from_url_or_host(self.config.target_url)
            if host and not is_ip_address(host):
                self.explicit_domains.add(normalize_hostname(host))

    def ip_in_scope(self, ip_text: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            return False
        if str(ip_obj) in self.explicit_ips:
            return True
        return any(ip_obj in network for network in self.allowed_networks)

    def host_in_scope(self, host: str | None) -> bool:
        if not host:
            return False
        normalized = normalize_hostname(host)
        if is_ip_address(normalized):
            return self.ip_in_scope(normalized)
        return normalized in self.explicit_domains

    def resolve(self, host: str) -> list[str]:
        normalized = normalize_hostname(host)
        if is_ip_address(normalized):
            self.resolutions[normalized] = [normalized]
            return [normalized]
        if normalized in self.resolutions:
            return self.resolutions[normalized]

        self.logger.info(
            "Resolving domain",
            extra={"event": "dns.resolve", "target": normalized, "status": "started"},
        )
        addresses: set[str] = set()
        try:
            for item in socket.getaddrinfo(normalized, None, proto=socket.IPPROTO_TCP):
                ip_text = item[4][0]
                addresses.add(ip_text)
        except socket.gaierror as exc:
            self.logger.warning(
                "DNS resolution failed",
                extra={
                    "event": "dns.resolve",
                    "target": normalized,
                    "status": "failed",
                    "error": str(exc),
                },
            )
            self.findings.append(
                Finding(
                    title="DNS resolution failed",
                    target=normalized,
                    description="The supplied domain could not be resolved.",
                    evidence=str(exc),
                    risk="Medium",
                    business_impact="External reachability checks may fail or produce incomplete results.",
                    recommendation="Verify the domain spelling, DNS records, and resolver availability.",
                    exposure="external-facing",
                    category="dns",
                )
            )

        ordered = sorted(addresses)
        self.resolutions[normalized] = ordered
        skipped = [ip for ip in ordered if not self.ip_in_scope(ip)]
        if skipped:
            self.skipped_resolved_ips[normalized] = skipped
            self.findings.append(
                Finding(
                    title="Resolved IP address outside approved IP scope",
                    target=normalized,
                    description=(
                        "The domain resolves to one or more IP addresses that are not the "
                        "private IP, public IP, or allowed subnet supplied by the operator. "
                        "Those IPs will not be port scanned."
                    ),
                    evidence=", ".join(skipped),
                    risk="High",
                    business_impact=(
                        "Accidental scanning of third-party infrastructure can create legal, "
                        "contractual, and operational risk."
                    ),
                    recommendation=(
                        "Add the correct --public-ip or --allowed-subnet only after confirming "
                        "the address is owned or explicitly authorized."
                    ),
                    exposure="external-facing",
                    category="scope",
                )
            )
        self.logger.info(
            "DNS resolution completed",
            extra={
                "event": "dns.resolve",
                "target": normalized,
                "status": "completed",
                "addresses": ordered,
                "skipped_out_of_scope": skipped,
            },
        )
        return ordered

    def network_scan_targets(self) -> list[tuple[str, str, str | None]]:
        """Return (target, target_type, ip) tuples approved for port scanning."""
        targets: list[tuple[str, str, str | None]] = []
        seen: set[str] = set()

        def add(target: str, target_type: str, ip_text: str | None) -> None:
            key = f"{target_type}:{target}:{ip_text or ''}"
            if key not in seen:
                seen.add(key)
                targets.append((target, target_type, ip_text))

        if self.config.private_ip and self.ip_in_scope(self.config.private_ip):
            add(self.config.private_ip, "private", self.config.private_ip)

        if self.config.public_ip and self.ip_in_scope(self.config.public_ip):
            add(self.config.public_ip, "public", self.config.public_ip)

        if self.config.domain:
            domain = normalize_hostname(self.config.domain)
            for ip_text in self.resolve(domain):
                if self.ip_in_scope(ip_text):
                    add(ip_text, "domain-resolved-public", ip_text)

        if self.config.target_url:
            host = host_from_url_or_host(self.config.target_url)
            if host and is_ip_address(host) and self.ip_in_scope(host):
                add(host, "target-url-ip", host)
            elif host and not is_ip_address(host):
                for ip_text in self.resolve(host):
                    if self.ip_in_scope(ip_text):
                        add(ip_text, "target-url-resolved", ip_text)

        return targets

    def target_url_is_allowed(self, url: str) -> bool:
        parsed = urllib.parse.urlparse(url)
        return parsed.scheme in {"http", "https"} and self.host_in_scope(parsed.hostname)


class AssessmentRunner:
    def __init__(
        self,
        config: AssessmentConfig,
        logger: logging.Logger,
        reporter: Reporter,
    ) -> None:
        self.config = config
        self.logger = logger
        self.reporter = reporter
        self.scope = ScopeValidator(config, logger)
        self.findings: list[Finding] = []
        self.service_results: list[ServiceScanResult] = []
        self.http_results: dict[str, Any] = {}
        self.tls_results: dict[str, Any] = {}
        self.proxmox_results: dict[str, Any] = {}
        self.nmap_path = shutil.which("nmap")

    def run(self) -> dict[str, Any]:
        self.findings.extend(self.scope.findings)

        self.logger.info(
            "Assessment started",
            extra={
                "event": "assessment.start",
                "scan_profile": self.config.scan_profile,
                "target_url": self.config.target_url,
                "private_ip": self.config.private_ip,
                "public_ip": self.config.public_ip,
                "domain": self.config.domain,
            },
        )
        self.reporter.print(
            "Authorized read-only assessment starting. No exploit, brute-force, "
            "upload, firewall, Proxmox, VM, or application changes will be attempted.",
            style="bold yellow",
        )

        self._run_dns_checks()
        self._run_service_discovery()
        self._run_web_checks()
        self._run_exposure_review()
        if self.config.proxmox_readonly:
            self._run_proxmox_readonly_checks()
        else:
            self.logger.info(
                "Proxmox checks skipped",
                extra={
                    "event": "proxmox.skip",
                    "status": "skipped",
                    "reason": "--proxmox-readonly not supplied",
                },
            )

        report = self._build_report()
        write_reports(report, self.config.output_dir, self.logger)
        self._print_summary()
        self.logger.info(
            "Assessment completed",
            extra={"event": "assessment.complete", "finding_count": len(self.findings)},
        )
        return report

    def _run_dns_checks(self) -> None:
        for host in self._domain_hosts():
            self.scope.resolve(host)
        self.findings.extend(
            finding for finding in self.scope.findings if finding not in self.findings
        )

    def _domain_hosts(self) -> list[str]:
        hosts: list[str] = []
        if self.config.domain:
            hosts.append(normalize_hostname(self.config.domain))
        if self.config.target_url:
            host = host_from_url_or_host(self.config.target_url)
            if host and not is_ip_address(host):
                hosts.append(normalize_hostname(host))
        return sorted(set(hosts))

    def _run_service_discovery(self) -> None:
        targets = self.scope.network_scan_targets()
        if not targets:
            self.logger.warning(
                "No approved network scan targets",
                extra={
                    "event": "service_discovery.skip",
                    "status": "skipped",
                    "reason": "No IP target was in explicit IP scope",
                },
            )
            self.findings.append(
                Finding(
                    title="No approved network scan targets",
                    target="scope",
                    description=(
                        "No private IP, public IP, domain-resolved IP, or target URL IP was "
                        "inside the approved IP scope for port scanning."
                    ),
                    evidence="Provide --private-ip, --public-ip, or --allowed-subnet as appropriate.",
                    risk="Medium",
                    business_impact="Service exposure comparison may be incomplete.",
                    recommendation="Confirm the intended assets and rerun with explicit in-scope IP values.",
                    exposure="unknown",
                    category="scope",
                )
            )
            return

        self.reporter.table(
            "Approved Network Scan Targets",
            [(target_type, target) for target, target_type, _ip in targets],
        )

        for target, target_type, ip_text in targets:
            try:
                if self.nmap_path:
                    result = self._run_nmap(target, target_type, ip_text)
                else:
                    result = self._run_python_port_scan(target, target_type, ip_text)
                self.service_results.append(result)
                self._add_service_findings(result)
            except Exception as exc:  # Continue with other modules.
                self.logger.exception(
                    "Service discovery failed",
                    extra={
                        "event": "service_discovery.error",
                        "target": target,
                        "status": "failed",
                    },
                )
                self.findings.append(
                    Finding(
                        title="Service discovery failed",
                        target=target,
                        description="The service discovery module failed for this target.",
                        evidence=str(exc),
                        risk="Medium",
                        business_impact="Open service inventory may be incomplete.",
                        recommendation="Review the log and rerun the assessment for this target.",
                        exposure=exposure_for_target_type(target_type),
                        category="service",
                    )
                )

    def _run_nmap(
        self, target: str, target_type: str, ip_text: str | None
    ) -> ServiceScanResult:
        if not self.nmap_path:
            raise RuntimeError("nmap is not installed")

        top_ports = "100" if self.config.scan_profile == "safe" else "1000"
        max_rate = "50" if self.config.scan_profile == "safe" else "100"
        host_timeout = "90s" if self.config.scan_profile == "safe" else "180s"
        cmd = [
            self.nmap_path,
            "-Pn",
            "-sT",
            "-sV",
            "--version-light",
            "--top-ports",
            top_ports,
            "--max-retries",
            "2",
            "--max-rate",
            max_rate,
            "--host-timeout",
            host_timeout,
        ]

        if self.config.enable_nse_vuln_checks:
            if self.config.confirm_nse_risk:
                cmd.extend(["--script", "(vuln and safe)"])
                self.findings.append(
                    Finding(
                        title="Optional safe NSE vulnerability scripts enabled",
                        target=target,
                        description=(
                            "The operator enabled nmap NSE scripts matching both the "
                            "'vuln' and 'safe' categories. This remains read-only by design "
                            "but may generate additional application traffic."
                        ),
                        evidence="--enable-nse-vuln-checks and --confirm-nse-risk supplied",
                        risk="Info",
                        business_impact="Additional detection coverage with increased request volume.",
                        recommendation="Use this option only with explicit authorization and maintenance awareness.",
                        exposure=exposure_for_target_type(target_type),
                        category="service",
                    )
                )
            else:
                self.findings.append(
                    Finding(
                        title="Optional NSE vulnerability checks skipped",
                        target=target,
                        description=(
                            "--enable-nse-vuln-checks was supplied without --confirm-nse-risk. "
                            "The optional NSE vulnerability checks were not run."
                        ),
                        evidence="Missing --confirm-nse-risk",
                        risk="Info",
                        business_impact="The assessment remains conservative; NSE-specific findings may be absent.",
                        recommendation="Rerun with --confirm-nse-risk only if this traffic is explicitly authorized.",
                        exposure=exposure_for_target_type(target_type),
                        category="service",
                    )
                )

        cmd.extend(["-oX", "-", target])

        self.logger.info(
            "Running nmap service discovery",
            extra={
                "event": "nmap.start",
                "target": target,
                "profile": self.config.scan_profile,
                "command": redact_command(cmd),
            },
        )
        started = time.time()
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=240 if self.config.scan_profile == "safe" else 420,
            check=False,
        )
        elapsed = round(time.time() - started, 2)
        self.logger.info(
            "nmap service discovery completed",
            extra={
                "event": "nmap.complete",
                "target": target,
                "returncode": proc.returncode,
                "elapsed_seconds": elapsed,
                "stderr": proc.stderr[-4000:],
            },
        )

        if proc.returncode not in {0, 1}:  # nmap often uses 1 when no hosts are up.
            self.findings.append(
                Finding(
                    title="nmap completed with warnings or errors",
                    target=target,
                    description="nmap did not complete cleanly. Results may be incomplete.",
                    evidence=f"returncode={proc.returncode}; stderr={proc.stderr[-1000:]}",
                    risk="Medium",
                    business_impact="Service inventory may be incomplete.",
                    recommendation="Review the saved logs and rerun after resolving local nmap issues.",
                    exposure=exposure_for_target_type(target_type),
                    category="service",
                )
            )

        ports = parse_nmap_xml_ports(proc.stdout)
        return ServiceScanResult(
            target=target,
            target_type=target_type,
            ip=ip_text,
            source="nmap",
            ports=ports,
            raw={"returncode": proc.returncode, "stderr_tail": proc.stderr[-4000:]},
        )

    def _run_python_port_scan(
        self, target: str, target_type: str, ip_text: str | None
    ) -> ServiceScanResult:
        self.logger.info(
            "nmap not installed; running Python-native TCP connect checks",
            extra={
                "event": "portscan.python.start",
                "target": target,
                "profile": self.config.scan_profile,
            },
        )
        self.findings.append(
            Finding(
                title="nmap not installed; using Python-native port checks",
                target=target,
                description=(
                    "nmap was not found in PATH. The tool performed TCP connect checks "
                    "against a conservative list of common ports instead."
                ),
                evidence="shutil.which('nmap') returned None",
                risk="Info",
                business_impact="Service version detection is limited without nmap.",
                recommendation="Install nmap for richer service and version detection.",
                exposure=exposure_for_target_type(target_type),
                category="service",
            )
        )

        ports = BASE_PORTS.copy()
        if self.config.scan_profile == "balanced":
            ports.extend(BALANCED_EXTRA_PORTS)
        ports = sorted(set(ports))
        open_ports: list[ServicePort] = []

        with ThreadPoolExecutor(max_workers=min(self.config.max_workers, len(ports))) as executor:
            futures = {
                executor.submit(self._check_tcp_port, target, port): port for port in ports
            }
            for future in as_completed(futures):
                port = futures[future]
                try:
                    result = future.result()
                    if result:
                        open_ports.append(result)
                except Exception as exc:
                    self.logger.debug(
                        "TCP port check failed",
                        extra={
                            "event": "portscan.python.port_error",
                            "target": target,
                            "port": port,
                            "error": str(exc),
                        },
                    )

        open_ports.sort(key=lambda item: item.port)
        self.logger.info(
            "Python-native TCP connect checks completed",
            extra={
                "event": "portscan.python.complete",
                "target": target,
                "open_ports": [port.port for port in open_ports],
            },
        )
        return ServiceScanResult(
            target=target,
            target_type=target_type,
            ip=ip_text,
            source="python-socket",
            ports=open_ports,
        )

    def _check_tcp_port(self, target: str, port: int) -> ServicePort | None:
        try:
            with socket.create_connection((target, port), timeout=self.config.timeout) as sock:
                sock.settimeout(1.5)
                evidence = "TCP connect succeeded"
                banner = ""
                if port in WEB_PORTS:
                    try:
                        request = (
                            f"HEAD / HTTP/1.0\r\nHost: {target}\r\n"
                            f"User-Agent: {DEFAULT_USER_AGENT}\r\n\r\n"
                        )
                        sock.sendall(request.encode("ascii", errors="ignore"))
                        banner = sock.recv(512).decode("latin-1", errors="replace").strip()
                    except Exception:
                        banner = ""
                else:
                    try:
                        banner = sock.recv(512).decode("latin-1", errors="replace").strip()
                    except Exception:
                        banner = ""
                if banner:
                    evidence = f"{evidence}; banner={banner[:200]}"
                service = service_name_for_port(port)
                return ServicePort(
                    port=port,
                    service=service,
                    evidence=evidence,
                    product=banner[:120] if banner else "",
                )
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
        return None

    def _add_service_findings(self, result: ServiceScanResult) -> None:
        exposure = exposure_for_target_type(result.target_type)
        if not result.ports:
            self.findings.append(
                Finding(
                    title="No open ports identified",
                    target=result.target,
                    description="No open TCP ports were identified by the selected discovery method.",
                    evidence=f"source={result.source}",
                    risk="Info",
                    business_impact="No exposed services were detected by this check.",
                    recommendation="Confirm expected firewall behavior and repeat with nmap if needed.",
                    exposure=exposure,
                    category="service",
                )
            )
            return

        for service_port in result.ports:
            service_label = service_port.service or service_name_for_port(service_port.port)
            self.findings.append(
                Finding(
                    title=f"Open TCP port {service_port.port} detected",
                    target=result.target,
                    description=f"TCP port {service_port.port} is reachable.",
                    evidence=service_evidence(service_port),
                    risk="Info",
                    business_impact="Open services increase the exposed attack surface.",
                    recommendation="Confirm the service is required and restricted to intended networks.",
                    exposure=exposure,
                    category="service",
                )
            )
            if service_port.product or service_port.version or service_port.extrainfo:
                self.findings.append(
                    Finding(
                        title=f"Service banner/version exposed on port {service_port.port}",
                        target=result.target,
                        description=f"The {service_label} service exposed banner or version metadata.",
                        evidence=service_evidence(service_port),
                        risk="High" if exposure == "external-facing" else "Medium",
                        business_impact="Version metadata can help attackers target known weaknesses.",
                        recommendation="Suppress unnecessary banners where practical and keep services patched.",
                        exposure=exposure,
                        category="service",
                    )
                )

    def _run_web_checks(self) -> None:
        if not self.config.target_url:
            self.logger.info(
                "Web checks skipped",
                extra={
                    "event": "web.skip",
                    "status": "skipped",
                    "reason": "--target-url not supplied",
                },
            )
            return

        url = normalize_url(self.config.target_url)
        if not self.scope.target_url_is_allowed(url):
            self.findings.append(
                Finding(
                    title="Target URL outside approved scope",
                    target=url,
                    description="The target URL host is not one of the approved domains or IP addresses.",
                    evidence="URL check refused by scope validator.",
                    risk="High",
                    business_impact="Prevents accidental testing of unrelated infrastructure.",
                    recommendation="Use a target URL whose host matches --domain, --private-ip, or --public-ip.",
                    exposure="external-facing",
                    category="scope",
                )
            )
            return

        self.logger.info(
            "Running web application checks",
            extra={"event": "web.start", "target_url": url},
        )
        try:
            redirect_result = self._fetch_with_redirects(url)
            self.http_results["redirect_chain"] = redirect_result["chain"]
            self.http_results["final_url"] = redirect_result.get("final_url")
            response = redirect_result.get("response")
            if response is None:
                return

            exposure = exposure_for_url(response.url, self.config, self.scope)
            self.findings.append(
                Finding(
                    title="HTTP endpoint reachable",
                    target=response.url,
                    description="The target URL responded to a safe HTTP GET request.",
                    evidence=f"status_code={response.status_code}; final_url={response.url}",
                    risk="Info",
                    business_impact="Confirms application reachability for assessment.",
                    recommendation="No action required if this endpoint is intentionally exposed.",
                    exposure=exposure,
                    category="web",
                )
            )
            self._check_security_headers(response, exposure)
            self._check_cookies(response, exposure)
            self._check_server_headers(response, exposure)
            self._check_directory_listing(response, exposure)
            self._check_sensitive_paths(response.url, exposure)

            parsed = urllib.parse.urlparse(response.url)
            if parsed.scheme == "https":
                self._check_tls(parsed.hostname, parsed.port or 443, exposure)
        except Exception as exc:
            self.logger.exception(
                "Web checks failed",
                extra={"event": "web.error", "target_url": url, "status": "failed"},
            )
            self.findings.append(
                Finding(
                    title="Web application checks failed",
                    target=url,
                    description="The web checks module failed.",
                    evidence=str(exc),
                    risk="Medium",
                    business_impact="HTTP, TLS, and header findings may be incomplete.",
                    recommendation="Review connectivity and the assessment log, then rerun.",
                    exposure="external-facing",
                    category="web",
                )
            )

    def _fetch_with_redirects(self, url: str) -> dict[str, Any]:
        chain: list[dict[str, Any]] = []
        current = url
        response: requests.Response | None = None
        for _ in range(6):
            if not self.scope.target_url_is_allowed(current):
                self.findings.append(
                    Finding(
                        title="Redirect target outside approved scope",
                        target=current,
                        description="A redirect pointed to a host outside approved scope. It was not followed.",
                        evidence=f"redirect_chain={chain}",
                        risk="High",
                        business_impact="Prevents accidental requests to third-party infrastructure.",
                        recommendation="Review application redirects and confirm approved public domains.",
                        exposure="external-facing",
                        category="scope",
                    )
                )
                break

            response = http_request(
                "GET",
                current,
                timeout=self.config.timeout,
                verify=True,
                logger=self.logger,
            )
            chain.append(
                {
                    "url": current,
                    "status_code": response.status_code,
                    "location": response.headers.get("Location"),
                }
            )
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                if not location:
                    break
                current = urllib.parse.urljoin(current, location)
                continue
            break

        self.findings.append(
            Finding(
                title="Redirect chain observed",
                target=url,
                description="The redirect chain was collected using safe GET requests without following off-scope hosts.",
                evidence=json.dumps(chain),
                risk="Low" if len(chain) > 1 else "Info",
                business_impact="Unexpected redirects can affect availability, security headers, and user trust.",
                recommendation="Review redirects for necessity, HTTPS enforcement, and domain consistency.",
                exposure="external-facing",
                category="web",
            )
        )
        return {"chain": chain, "final_url": response.url if response else None, "response": response}

    def _check_security_headers(self, response: requests.Response, exposure: str) -> None:
        headers = response.headers
        self.http_results["security_headers"] = {
            header: headers.get(header) for header in SECURITY_HEADERS
        }
        is_https = urllib.parse.urlparse(response.url).scheme == "https"
        for header, metadata in SECURITY_HEADERS.items():
            if metadata["https_only"] and not is_https:
                continue
            if not headers.get(header):
                self.findings.append(
                    Finding(
                        title=f"Missing security header: {header}",
                        target=response.url,
                        description=f"The HTTP response does not include {header}.",
                        evidence=f"status_code={response.status_code}; header_absent={header}",
                        risk=metadata["risk"],
                        business_impact=metadata["impact"],
                        recommendation=metadata["remediation"],
                        exposure=exposure,
                        category="web",
                    )
                )

    def _check_cookies(self, response: requests.Response, exposure: str) -> None:
        cookie_headers = get_set_cookie_headers(response)
        self.http_results["set_cookie_headers"] = cookie_headers
        if not cookie_headers:
            return

        is_https = urllib.parse.urlparse(response.url).scheme == "https"
        for header in cookie_headers:
            cookie_name = header.split("=", 1)[0].strip() or "unknown"
            lower = header.lower()
            parsed = SimpleCookie()
            try:
                parsed.load(header)
            except Exception:
                parsed = SimpleCookie()

            if is_https and "secure" not in lower:
                self.findings.append(
                    Finding(
                        title="Cookie missing Secure flag",
                        target=response.url,
                        description=f"Cookie {cookie_name} was set over HTTPS without the Secure attribute.",
                        evidence=safe_cookie_evidence(header),
                        risk="High",
                        business_impact="Session cookies may be exposed if transmitted over HTTP.",
                        recommendation="Set the Secure attribute on cookies used over HTTPS.",
                        exposure=exposure,
                        category="web",
                    )
                )
            if "httponly" not in lower:
                self.findings.append(
                    Finding(
                        title="Cookie missing HttpOnly flag",
                        target=response.url,
                        description=f"Cookie {cookie_name} does not include the HttpOnly attribute.",
                        evidence=safe_cookie_evidence(header),
                        risk="Medium",
                        business_impact="Client-side script access to cookies can increase XSS impact.",
                        recommendation="Set HttpOnly on session and authentication cookies.",
                        exposure=exposure,
                        category="web",
                    )
                )
            if "samesite" not in lower:
                self.findings.append(
                    Finding(
                        title="Cookie missing SameSite attribute",
                        target=response.url,
                        description=f"Cookie {cookie_name} does not include a SameSite attribute.",
                        evidence=safe_cookie_evidence(header),
                        risk="Low",
                        business_impact="Cross-site request contexts may be less constrained.",
                        recommendation="Set SameSite=Lax or SameSite=Strict where compatible.",
                        exposure=exposure,
                        category="web",
                    )
                )

    def _check_server_headers(self, response: requests.Response, exposure: str) -> None:
        banner_headers = {
            key: value
            for key, value in response.headers.items()
            if key.lower() in {"server", "x-powered-by", "x-aspnet-version", "x-runtime"}
        }
        self.http_results["technology_headers"] = banner_headers
        if not banner_headers:
            return

        self.findings.append(
            Finding(
                title="Server or technology header exposed",
                target=response.url,
                description="HTTP headers reveal server or technology metadata.",
                evidence=json.dumps(banner_headers),
                risk="High" if exposure == "external-facing" else "Medium",
                business_impact="Technology metadata can help attackers focus reconnaissance.",
                recommendation="Remove or minimize unnecessary server and framework version headers.",
                exposure=exposure,
                category="web",
            )
        )

    def _check_directory_listing(self, response: requests.Response, exposure: str) -> None:
        body = response.text[:65536] if response.text else ""
        if looks_like_directory_listing(body):
            self.findings.append(
                Finding(
                    title="Possible directory listing enabled",
                    target=response.url,
                    description="The response body resembles an automatically generated directory index.",
                    evidence=body[:500],
                    risk="High",
                    business_impact="Directory listings can expose sensitive files or application structure.",
                    recommendation="Disable directory indexing and review exposed directories.",
                    exposure=exposure,
                    category="web",
                )
            )

    def _check_sensitive_paths(self, base_url: str, exposure: str) -> None:
        parsed = urllib.parse.urlparse(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        results: list[dict[str, Any]] = []

        for path, risk, impact in SENSITIVE_PATHS:
            target = urllib.parse.urljoin(origin, path)
            if not self.scope.target_url_is_allowed(target):
                results.append({"path": path, "status": "skipped", "reason": "outside scope"})
                continue

            try:
                response = http_request(
                    "HEAD",
                    target,
                    timeout=self.config.timeout,
                    verify=True,
                    logger=self.logger,
                )
                if response.status_code in {405, 501}:
                    response = http_request(
                        "GET",
                        target,
                        timeout=self.config.timeout,
                        verify=True,
                        logger=self.logger,
                    )
                elif response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("Location", "")
                    redirected = urllib.parse.urljoin(target, location)
                    if self.scope.target_url_is_allowed(redirected):
                        response = http_request(
                            "GET",
                            redirected,
                            timeout=self.config.timeout,
                            verify=True,
                            logger=self.logger,
                        )

                result = {
                    "path": path,
                    "url": target,
                    "status_code": response.status_code,
                    "content_type": response.headers.get("Content-Type"),
                    "content_length": response.headers.get("Content-Length"),
                }
                results.append(result)

                if response.status_code == 200:
                    title = "Sensitive path appears exposed"
                    if path in {"/robots.txt", "/security.txt"}:
                        title = "Informational file is reachable"
                    elif path in {"/admin", "/login"}:
                        title = "Administrative or authentication path reachable"

                    evidence = json.dumps(result)
                    if path == "/robots.txt":
                        body = limited_body(response)
                        disallows = [
                            line.strip()
                            for line in body.splitlines()
                            if line.lower().startswith("disallow:")
                        ][:20]
                        if disallows:
                            evidence = f"{evidence}; disallow_entries={disallows}"

                    self.findings.append(
                        Finding(
                            title=f"{title}: {path}",
                            target=target,
                            description=f"{path} returned HTTP 200 to a safe request.",
                            evidence=evidence,
                            risk=risk,
                            business_impact=impact,
                            recommendation=recommendation_for_sensitive_path(path),
                            exposure=exposure,
                            category="web",
                        )
                    )
                elif response.status_code in {401, 403} and path in {"/admin", "/login"}:
                    self.findings.append(
                        Finding(
                            title=f"Protected path discovered: {path}",
                            target=target,
                            description=f"{path} exists but returned HTTP {response.status_code}.",
                            evidence=json.dumps(result),
                            risk="Info",
                            business_impact="The path appears access controlled based on status code.",
                            recommendation="Confirm authentication, MFA, and network restrictions are appropriate.",
                            exposure=exposure,
                            category="web",
                        )
                    )
            except Exception as exc:
                self.logger.info(
                    "Sensitive path check skipped or failed",
                    extra={
                        "event": "web.sensitive_path.error",
                        "target": target,
                        "path": path,
                        "error": str(exc),
                    },
                )
                results.append({"path": path, "url": target, "status": "error", "error": str(exc)})

        self.http_results["sensitive_path_checks"] = results

    def _check_tls(self, hostname: str | None, port: int, exposure: str) -> None:
        if not hostname:
            return
        self.logger.info(
            "Running TLS checks",
            extra={"event": "tls.start", "hostname": hostname, "port": port},
        )
        result: dict[str, Any] = {"hostname": hostname, "port": port}
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.config.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                    cert = tls_sock.getpeercert()
                    result["protocol"] = tls_sock.version()
                    result["cipher"] = tls_sock.cipher()
                    result["certificate"] = summarize_certificate(cert)
                    self._evaluate_certificate(hostname, cert, exposure)
        except ssl.SSLCertVerificationError as exc:
            self.findings.append(
                Finding(
                    title="TLS certificate validation failed",
                    target=f"{hostname}:{port}",
                    description="The TLS certificate could not be validated by the local trust store.",
                    evidence=str(exc),
                    risk="Critical" if "expired" in str(exc).lower() else "High",
                    business_impact="Users may see browser warnings or be exposed to impersonation risk.",
                    recommendation="Install a valid certificate for the public hostname and complete chain.",
                    exposure=exposure,
                    category="tls",
                )
            )
            result["verification_error"] = str(exc)
            unverified = fetch_unverified_certificate(hostname, port, self.config.timeout)
            if unverified:
                result["certificate_unverified"] = summarize_certificate(unverified)
                self._evaluate_certificate(hostname, unverified, exposure, verified=False)
        except Exception as exc:
            self.findings.append(
                Finding(
                    title="TLS handshake failed",
                    target=f"{hostname}:{port}",
                    description="The TLS handshake or certificate retrieval failed.",
                    evidence=str(exc),
                    risk="High",
                    business_impact="HTTPS users may be unable to connect reliably.",
                    recommendation="Review TLS listener, certificate chain, and firewall configuration.",
                    exposure=exposure,
                    category="tls",
                )
            )
            result["error"] = str(exc)

        result["supported_protocols"] = probe_tls_protocols(
            hostname, port, self.config.timeout, self.logger
        )
        for protocol_name, supported in result["supported_protocols"].items():
            if supported and protocol_name in {"TLSv1", "TLSv1.1"}:
                self.findings.append(
                    Finding(
                        title=f"Weak TLS protocol supported: {protocol_name}",
                        target=f"{hostname}:{port}",
                        description=f"The server accepted a {protocol_name} handshake.",
                        evidence=json.dumps(result["supported_protocols"]),
                        risk="High",
                        business_impact="Legacy TLS protocols weaken transport security.",
                        recommendation="Disable TLSv1.0 and TLSv1.1; prefer TLSv1.2 and TLSv1.3.",
                        exposure=exposure,
                        category="tls",
                    )
                )

        self.tls_results[f"{hostname}:{port}"] = result

    def _evaluate_certificate(
        self,
        hostname: str,
        cert: dict[str, Any],
        exposure: str,
        verified: bool = True,
    ) -> None:
        not_after = cert.get("notAfter")
        if not not_after:
            return
        try:
            expires_ts = ssl.cert_time_to_seconds(not_after)
            expires_at = dt.datetime.fromtimestamp(expires_ts, tz=dt.timezone.utc)
        except Exception:
            return
        now = dt.datetime.now(dt.timezone.utc)
        days_left = (expires_at - now).days
        if days_left < 0:
            self.findings.append(
                Finding(
                    title="TLS certificate expired",
                    target=hostname,
                    description="The TLS certificate is expired.",
                    evidence=f"notAfter={not_after}; days_left={days_left}; verified={verified}",
                    risk="Critical",
                    business_impact="Users may be blocked by browser warnings and integrations may fail.",
                    recommendation="Renew and deploy a valid TLS certificate immediately.",
                    exposure=exposure,
                    category="tls",
                )
            )
        elif days_left <= 14:
            self.findings.append(
                Finding(
                    title="TLS certificate expires soon",
                    target=hostname,
                    description="The TLS certificate expires within 14 days.",
                    evidence=f"notAfter={not_after}; days_left={days_left}; verified={verified}",
                    risk="High",
                    business_impact="A near-term certificate outage can affect availability and user trust.",
                    recommendation="Renew and deploy the certificate before expiry.",
                    exposure=exposure,
                    category="tls",
                )
            )
        elif days_left <= 30:
            self.findings.append(
                Finding(
                    title="TLS certificate expires within 30 days",
                    target=hostname,
                    description="The TLS certificate is approaching expiry.",
                    evidence=f"notAfter={not_after}; days_left={days_left}; verified={verified}",
                    risk="Medium",
                    business_impact="Certificate renewal work is needed soon to avoid service disruption.",
                    recommendation="Schedule certificate renewal and verify automation.",
                    exposure=exposure,
                    category="tls",
                )
            )

    def _run_exposure_review(self) -> None:
        public_ports: dict[int, list[str]] = defaultdict(list)
        private_ports: dict[int, list[str]] = defaultdict(list)

        for result in self.service_results:
            exposure = exposure_for_target_type(result.target_type)
            for port in result.ports:
                if exposure == "external-facing":
                    public_ports[port.port].append(result.target)
                elif exposure == "internal-only":
                    private_ports[port.port].append(result.target)

        for port, targets in public_ports.items():
            if port in RISKY_PORTS:
                service_name, risk, impact = RISKY_PORTS[port]
                self.findings.append(
                    Finding(
                        title=f"Risky service publicly exposed: {service_name} ({port}/tcp)",
                        target=", ".join(targets),
                        description=f"{service_name} is reachable from an external-facing target.",
                        evidence=f"port={port}; targets={targets}",
                        risk=risk,
                        business_impact=impact,
                        recommendation=(
                            "Restrict the service to VPN, private management networks, or trusted "
                            "source IPs. Remove public NAT/firewall exposure unless explicitly required."
                        ),
                        exposure="external-facing",
                        category="exposure",
                    )
                )
            elif self.config.expected_public_ports and port not in self.config.expected_public_ports:
                self.findings.append(
                    Finding(
                        title=f"Unexpected public port exposed: {port}/tcp",
                        target=", ".join(targets),
                        description="A public-facing port is open but not in the expected public port list.",
                        evidence=(
                            f"port={port}; expected_public_ports="
                            f"{sorted(self.config.expected_public_ports)}"
                        ),
                        risk="Medium",
                        business_impact="Unexpected public services expand the attack surface.",
                        recommendation="Close the port or add it to the approved exposure baseline.",
                        exposure="external-facing",
                        category="exposure",
                    )
                )

        for port in sorted(set(public_ports) & set(private_ports)):
            self.findings.append(
                Finding(
                    title=f"Port exposed internally and externally: {port}/tcp",
                    target=f"internal={private_ports[port]}; external={public_ports[port]}",
                    description="The same TCP port is reachable on both private and public-facing targets.",
                    evidence=f"port={port}",
                    risk="Info" if port in {80, 443} else "Medium",
                    business_impact="Dual exposure may be intended, but should be verified against firewall rules.",
                    recommendation="Confirm that OPNsense NAT/firewall rules match the intended service exposure.",
                    exposure="both",
                    category="exposure",
                )
            )

        for port in sorted(set(public_ports) - set(private_ports)):
            self.findings.append(
                Finding(
                    title=f"Port visible externally but not internally: {port}/tcp",
                    target=", ".join(public_ports[port]),
                    description="A port was detected on external-facing targets but not on the private IP scan.",
                    evidence=f"public_targets={public_ports[port]}; private_targets={private_ports.get(port, [])}",
                    risk="Low" if port in {80, 443} else "Medium",
                    business_impact="May indicate NAT to another host, a proxy, or different firewall path.",
                    recommendation="Review OPNsense NAT and firewall rules for expected mapping.",
                    exposure="external-facing",
                    category="exposure",
                )
            )

        for port in sorted(set(private_ports) - set(public_ports)):
            risk = "Info"
            if port in MANAGEMENT_PORTS or port in DATABASE_PORTS:
                risk = "Medium"
            self.findings.append(
                Finding(
                    title=f"Internal-only service detected: {port}/tcp",
                    target=", ".join(private_ports[port]),
                    description="A port is reachable internally but was not observed externally.",
                    evidence=f"private_targets={private_ports[port]}",
                    risk=risk,
                    business_impact="Internal services should still be minimized and access controlled.",
                    recommendation="Confirm internal firewall segmentation and service necessity.",
                    exposure="internal-only",
                    category="exposure",
                )
            )

    def _run_proxmox_readonly_checks(self) -> None:
        self.logger.info(
            "Running Proxmox read-only checks",
            extra={"event": "proxmox.start"},
        )
        result: dict[str, Any] = {
            "detected": False,
            "commands": {},
            "guest_agent_network": {},
            "skipped": [],
        }

        pveversion = shutil.which("pveversion")
        qm = shutil.which("qm")
        pct = shutil.which("pct")
        etc_pve_exists = Path("/etc/pve").exists()
        result["detected"] = bool(pveversion or etc_pve_exists)
        result["environment"] = {
            "platform": platform.platform(),
            "etc_pve_exists": etc_pve_exists,
            "pveversion_path": pveversion,
            "qm_path": qm,
            "pct_path": pct,
        }

        if not result["detected"]:
            result["skipped"].append("This system does not appear to be a Proxmox host.")
            self.findings.append(
                Finding(
                    title="Proxmox host not detected",
                    target="local-host",
                    description="Proxmox read-only checks were requested but Proxmox was not detected.",
                    evidence=json.dumps(result["environment"]),
                    risk="Info",
                    business_impact="No Proxmox inventory was collected.",
                    recommendation="Run --proxmox-readonly from a Proxmox host if inventory is required.",
                    exposure="internal-only",
                    category="proxmox",
                )
            )
            self.proxmox_results = result
            write_json(self.config.output_dir / "proxmox_findings.json", result)
            return

        if pveversion:
            result["commands"]["pveversion"] = run_readonly_command(
                [pveversion], self.logger, "proxmox.pveversion"
            )
        else:
            result["skipped"].append("pveversion command not found.")

        vm_ids: list[str] = []
        if qm:
            qm_list = run_readonly_command([qm, "list"], self.logger, "proxmox.qm_list")
            result["commands"]["qm list"] = qm_list
            vm_ids = parse_qm_ids(qm_list.get("stdout", ""))
        else:
            result["skipped"].append("qm command not found.")

        if pct:
            result["commands"]["pct list"] = run_readonly_command(
                [pct, "list"], self.logger, "proxmox.pct_list"
            )
        else:
            result["skipped"].append("pct command not found.")

        if qm and vm_ids:
            for vmid in vm_ids:
                result["guest_agent_network"][vmid] = run_readonly_command(
                    [qm, "guest", "cmd", vmid, "network-get-interfaces"],
                    self.logger,
                    "proxmox.qm_guest_network",
                    timeout=10,
                )
        elif qm:
            result["skipped"].append("No VM IDs found for qemu guest agent network collection.")

        self.proxmox_results = result
        write_json(self.config.output_dir / "proxmox_findings.json", result)
        self.findings.append(
            Finding(
                title="Proxmox read-only inventory collected",
                target="local-host",
                description="Read-only Proxmox commands were run to collect host, VM, and container metadata.",
                evidence=json.dumps({"commands": list(result["commands"].keys()), "vm_ids": vm_ids}),
                risk="Info",
                business_impact="Provides infrastructure context for vulnerability review.",
                recommendation="Review VM/container inventory and guest IP mapping for expected exposure.",
                exposure="internal-only",
                category="proxmox",
            )
        )

    def _build_report(self) -> dict[str, Any]:
        self.findings.sort(key=lambda item: (RISK_ORDER.get(item.risk, 99), item.title))
        metadata = {
            "tool": APP_NAME,
            "version": APP_VERSION,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "scan_profile": self.config.scan_profile,
            "authorized_confirmation": self.config.confirm_authorized,
            "safety_model": "read-only, no exploit, no brute force, no changes",
        }
        scope = {
            "target_url": self.config.target_url,
            "private_ip": self.config.private_ip,
            "public_ip": self.config.public_ip,
            "domain": self.config.domain,
            "allowed_subnets": self.config.allowed_subnets,
            "explicit_ips": sorted(self.scope.explicit_ips),
            "explicit_domains": sorted(self.scope.explicit_domains),
            "dns_resolutions": self.scope.resolutions,
            "skipped_resolved_ips": self.scope.skipped_resolved_ips,
        }
        return {
            "metadata": metadata,
            "scope": scope,
            "findings": [finding.to_dict() for finding in self.findings],
            "service_discovery": [result.to_dict() for result in self.service_results],
            "http": self.http_results,
            "tls": self.tls_results,
            "proxmox": self.proxmox_results,
        }

    def _print_summary(self) -> None:
        counts: dict[str, int] = defaultdict(int)
        for finding in self.findings:
            counts[finding.risk] += 1
        rows = [(risk, str(counts.get(risk, 0))) for risk in RISK_ORDER]
        self.reporter.table("Finding Summary", rows)
        self.reporter.print(f"Reports written to: {self.config.output_dir.resolve()}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only vulnerability assessment helper for authorized company-owned "
            "infrastructure."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--target-url", help="HTTP/HTTPS URL to assess, e.g. https://app.example.com")
    parser.add_argument("--private-ip", help="Private application IP address, e.g. 192.168.10.20")
    parser.add_argument("--public-ip", help="Public IP address mapped through the firewall")
    parser.add_argument("--domain", help="Public DNS name mapped to the application")
    parser.add_argument(
        "--allowed-subnet",
        action="append",
        default=[],
        dest="allowed_subnets",
        help="Approved CIDR subnet. Repeat for multiple subnets.",
    )
    parser.add_argument("--output-dir", default="reports", help="Directory for logs and reports")
    parser.add_argument(
        "--scan-profile",
        choices=["safe", "balanced"],
        default="safe",
        help="safe checks fewer ports; balanced checks more common ports.",
    )
    parser.add_argument(
        "--expected-public-ports",
        default="80,443",
        help="Comma-separated public ports expected to be exposed. Empty string disables this baseline.",
    )
    parser.add_argument(
        "--enable-nse-vuln-checks",
        action="store_true",
        help=(
            "Optionally run nmap NSE scripts that are both 'vuln' and 'safe'. "
            "Disabled by default and also requires --confirm-nse-risk."
        ),
    )
    parser.add_argument(
        "--confirm-nse-risk",
        action="store_true",
        help="Second explicit confirmation required for optional NSE vulnerability scripts.",
    )
    parser.add_argument(
        "--proxmox-readonly",
        action="store_true",
        help="Run optional read-only Proxmox host inventory commands if available.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=6.0,
        help="Network timeout per request/connection in seconds.",
    )
    parser.add_argument(
        "--max-workers",
        type=int,
        default=16,
        help="Maximum threads for Python-native port checks.",
    )
    parser.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Required: confirm you are authorized to assess all supplied targets.",
    )
    parser.add_argument("--quiet", action="store_true", help="Reduce terminal output.")
    return parser.parse_args(argv)


def build_config(args: argparse.Namespace) -> AssessmentConfig:
    if not args.confirm_authorized:
        raise SystemExit(
            "Refusing to run. You must provide --confirm-authorized to confirm "
            "written authorization for all targets."
        )

    if not any([args.target_url, args.private_ip, args.public_ip, args.domain]):
        raise SystemExit(
            "Provide at least one target: --target-url, --private-ip, --public-ip, or --domain."
        )

    expected_public_ports = parse_port_csv(args.expected_public_ports)
    return AssessmentConfig(
        target_url=args.target_url,
        private_ip=args.private_ip,
        public_ip=args.public_ip,
        domain=args.domain,
        allowed_subnets=args.allowed_subnets,
        output_dir=Path(args.output_dir),
        scan_profile=args.scan_profile,
        confirm_authorized=args.confirm_authorized,
        enable_nse_vuln_checks=args.enable_nse_vuln_checks,
        confirm_nse_risk=args.confirm_nse_risk,
        proxmox_readonly=args.proxmox_readonly,
        timeout=args.timeout,
        max_workers=max(1, args.max_workers),
        expected_public_ports=expected_public_ports,
    )


def parse_port_csv(raw: str) -> set[int]:
    if not raw.strip():
        return set()
    ports: set[int] = set()
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError as exc:
            raise SystemExit(f"Invalid port in --expected-public-ports: {item!r}") from exc
        if port < 1 or port > 65535:
            raise SystemExit(f"Invalid port in --expected-public-ports: {port}")
        ports.add(port)
    return ports


def setup_logging(output_dir: Path) -> logging.Logger:
    output_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("vuln_assessment")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    file_handler = logging.FileHandler(output_dir / "assessment.log", encoding="utf-8")
    file_handler.setFormatter(JsonLogFormatter())
    logger.addHandler(file_handler)

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    stream_handler.setLevel(logging.WARNING)
    logger.addHandler(stream_handler)
    return logger


def normalize_hostname(value: str) -> str:
    host = host_from_url_or_host(value) or value
    return host.strip().strip(".").lower()


def normalize_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme:
        return f"https://{url}"
    return url


def host_from_url_or_host(value: str) -> str | None:
    parsed = urllib.parse.urlparse(value if "://" in value else f"//{value}")
    return parsed.hostname


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def exposure_for_target_type(target_type: str) -> str:
    if target_type == "private":
        return "internal-only"
    if "public" in target_type or "domain" in target_type or "target-url" in target_type:
        return "external-facing"
    return "unknown"


def exposure_for_url(url: str, config: AssessmentConfig, scope: ScopeValidator) -> str:
    host = urllib.parse.urlparse(url).hostname
    if not host:
        return "unknown"
    if config.private_ip and host == config.private_ip:
        return "internal-only"
    if is_ip_address(host) and config.private_ip and host == config.private_ip:
        return "internal-only"
    if scope.host_in_scope(host):
        return "external-facing"
    return "unknown"


def service_name_for_port(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        if port in RISKY_PORTS:
            return RISKY_PORTS[port][0]
        return "unknown"


def parse_nmap_xml_ports(xml_text: str) -> list[ServicePort]:
    if not xml_text.strip():
        return []
    ports: list[ServicePort] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        state = state_el.attrib.get("state", "") if state_el is not None else ""
        if state != "open":
            continue
        service_el = port_el.find("service")
        service_attrib = service_el.attrib if service_el is not None else {}
        ports.append(
            ServicePort(
                port=int(port_el.attrib.get("portid", "0")),
                protocol=port_el.attrib.get("protocol", "tcp"),
                state=state,
                service=service_attrib.get("name", ""),
                product=service_attrib.get("product", ""),
                version=service_attrib.get("version", ""),
                extrainfo=service_attrib.get("extrainfo", ""),
                evidence=json.dumps(service_attrib),
            )
        )
    return sorted(ports, key=lambda item: item.port)


def service_evidence(service_port: ServicePort) -> str:
    details = {
        "port": service_port.port,
        "protocol": service_port.protocol,
        "state": service_port.state,
        "service": service_port.service,
        "product": service_port.product,
        "version": service_port.version,
        "extrainfo": service_port.extrainfo,
        "evidence": service_port.evidence,
    }
    return json.dumps({key: value for key, value in details.items() if value})


def http_request(
    method: str,
    url: str,
    timeout: float,
    verify: bool,
    logger: logging.Logger,
) -> requests.Response:
    headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "*/*"}
    logger.info(
        "HTTP request",
        extra={"event": "http.request", "method": method, "url": url, "verify": verify},
    )
    try:
        response = requests.request(
            method,
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            verify=verify,
        )
        # Pull only a bounded amount into memory for simple content checks.
        content = b""
        if method.upper() == "GET":
            for chunk in response.iter_content(chunk_size=8192):
                content += chunk
                if len(content) >= 65536:
                    break
            response._content = content
        return response
    except requests.exceptions.SSLError:
        if verify:
            logger.warning(
                "Verified HTTP request failed due to TLS validation; retrying unverified for header collection",
                extra={"event": "http.ssl_retry", "url": url},
            )
            return http_request(method, url, timeout, verify=False, logger=logger)
        raise


def get_set_cookie_headers(response: requests.Response) -> list[str]:
    raw_headers = getattr(response.raw, "headers", None)
    if raw_headers and hasattr(raw_headers, "get_all"):
        values = raw_headers.get_all("Set-Cookie")
        if values:
            return list(values)
    header = response.headers.get("Set-Cookie")
    return [header] if header else []


def safe_cookie_evidence(header: str) -> str:
    if "=" not in header:
        return header[:200]
    name, rest = header.split("=", 1)
    attributes = []
    for part in rest.split(";")[1:]:
        attributes.append(part.strip())
    return f"{name}=<redacted>; attributes={attributes}"


def looks_like_directory_listing(body: str) -> bool:
    patterns = [
        r"<title>\s*Index of\s*/?",
        r"<h1>\s*Index of\s*/?",
        r"Directory Listing For",
        r"Parent Directory</a>",
    ]
    return any(re.search(pattern, body, re.IGNORECASE) for pattern in patterns)


def limited_body(response: requests.Response) -> str:
    try:
        return response.text[:65536]
    except Exception:
        return ""


def recommendation_for_sensitive_path(path: str) -> str:
    if path in {"/robots.txt", "/security.txt"}:
        return "Review the file contents for unintended disclosure."
    if path in {"/admin", "/login"}:
        return "Confirm authentication, MFA, rate limiting, and network restrictions are appropriate."
    return "Remove the file from the web root and rotate any exposed secrets if applicable."


def summarize_certificate(cert: dict[str, Any]) -> dict[str, Any]:
    subject = cert.get("subject", [])
    issuer = cert.get("issuer", [])
    san = cert.get("subjectAltName", [])
    return {
        "subject": flatten_cert_name(subject),
        "issuer": flatten_cert_name(issuer),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "subject_alt_names": san,
        "serial_number": cert.get("serialNumber"),
    }


def flatten_cert_name(name: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        for group in name:
            for key, value in group:
                result[key] = value
    except Exception:
        return {}
    return result


def fetch_unverified_certificate(
    hostname: str, port: int, timeout: float
) -> dict[str, Any] | None:
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                return tls_sock.getpeercert()
    except Exception:
        return None


def probe_tls_protocols(
    hostname: str, port: int, timeout: float, logger: logging.Logger
) -> dict[str, bool]:
    protocols: list[tuple[str, Any]] = []
    if hasattr(ssl, "TLSVersion"):
        version = ssl.TLSVersion
        protocols = [
            ("TLSv1", getattr(version, "TLSv1", None)),
            ("TLSv1.1", getattr(version, "TLSv1_1", None)),
            ("TLSv1.2", getattr(version, "TLSv1_2", None)),
            ("TLSv1.3", getattr(version, "TLSv1_3", None)),
        ]
    supported: dict[str, bool] = {}
    for protocol_name, tls_version in protocols:
        if tls_version is None:
            supported[protocol_name] = False
            continue
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = tls_version
            context.maximum_version = tls_version
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname):
                    supported[protocol_name] = True
        except Exception as exc:
            supported[protocol_name] = False
            logger.debug(
                "TLS protocol probe failed",
                extra={
                    "event": "tls.protocol_probe",
                    "hostname": hostname,
                    "protocol": protocol_name,
                    "error": str(exc),
                },
            )
    return supported


def parse_qm_ids(stdout: str) -> list[str]:
    vm_ids: list[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("vmid"):
            continue
        first = line.split()[0]
        if first.isdigit():
            vm_ids.append(first)
    return vm_ids


def run_readonly_command(
    cmd: list[str],
    logger: logging.Logger,
    event: str,
    timeout: int = 20,
) -> dict[str, Any]:
    logger.info(
        "Running read-only command",
        extra={"event": event, "command": redact_command(cmd)},
    )
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": redact_command(cmd),
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    except Exception as exc:
        logger.warning(
            "Read-only command failed",
            extra={"event": event, "command": redact_command(cmd), "error": str(exc)},
        )
        return {"command": redact_command(cmd), "error": str(exc)}


def redact_command(cmd: list[str]) -> list[str]:
    return [str(part) for part in cmd]


def write_reports(report: dict[str, Any], output_dir: Path, logger: logging.Logger) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    write_json(output_dir / "assessment_report.json", report)
    write_csv_summary(output_dir / "findings_summary.csv", report["findings"])
    write_markdown_report(output_dir / "technical_report.md", report)
    write_html_report(output_dir / "technical_report.html", report)
    logger.info(
        "Reports written",
        extra={
            "event": "report.write",
            "output_dir": str(output_dir.resolve()),
            "files": [
                "assessment_report.json",
                "findings_summary.csv",
                "technical_report.md",
                "technical_report.html",
                "assessment.log",
            ],
        },
    )


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def write_csv_summary(path: Path, findings: list[dict[str, Any]]) -> None:
    fieldnames = [
        "risk",
        "title",
        "target",
        "exposure",
        "category",
        "description",
        "business_impact",
        "recommendation",
        "evidence",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow({field: finding.get(field, "") for field in fieldnames})


def write_markdown_report(path: Path, report: dict[str, Any]) -> None:
    findings = report["findings"]
    counts: dict[str, int] = defaultdict(int)
    for finding in findings:
        counts[finding["risk"]] += 1

    lines = [
        "# Vulnerability Assessment Report",
        "",
        "## Safety Statement",
        "",
        "This assessment was performed in read-only mode. The tool does not exploit, "
        "brute force, upload files, modify infrastructure, change firewall rules, or "
        "perform remediation.",
        "",
        "## Metadata",
        "",
    ]
    for key, value in report["metadata"].items():
        lines.append(f"- **{key}**: `{value}`")
    lines.extend(["", "## Scope", ""])
    for key, value in report["scope"].items():
        lines.append(f"- **{key}**: `{json.dumps(value, default=str)}`")
    lines.extend(["", "## Finding Summary", ""])
    for risk in RISK_ORDER:
        lines.append(f"- **{risk}**: {counts.get(risk, 0)}")
    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No findings were generated.")
    for index, finding in enumerate(findings, start=1):
        lines.extend(
            [
                f"### {index}. {finding['title']}",
                "",
                f"- **Risk**: {finding['risk']}",
                f"- **Target**: `{finding['target']}`",
                f"- **Exposure**: {finding['exposure']}",
                f"- **Category**: {finding['category']}",
                f"- **Description**: {finding['description']}",
                f"- **Evidence**: `{finding['evidence']}`",
                f"- **Business impact**: {finding['business_impact']}",
                f"- **Recommended remediation**: {finding['recommendation']}",
                "",
            ]
        )
    path.write_text("\n".join(lines), encoding="utf-8")


def write_html_report(path: Path, report: dict[str, Any]) -> None:
    findings = report["findings"]
    counts: dict[str, int] = defaultdict(int)
    for finding in findings:
        counts[finding["risk"]] += 1

    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            f"<td><span class='risk {html.escape(finding['risk'].lower())}'>"
            f"{html.escape(finding['risk'])}</span></td>"
            f"<td>{html.escape(finding['title'])}</td>"
            f"<td>{html.escape(finding['target'])}</td>"
            f"<td>{html.escape(finding['exposure'])}</td>"
            f"<td>{html.escape(finding['category'])}</td>"
            f"<td>{html.escape(finding['recommendation'])}</td>"
            "</tr>"
        )

    html_text = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Vulnerability Assessment Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; color: #1f2933; }}
    h1, h2 {{ color: #102a43; }}
    .summary {{ display: flex; gap: 12px; flex-wrap: wrap; }}
    .card {{ border: 1px solid #d9e2ec; border-radius: 6px; padding: 12px 16px; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 16px; }}
    th, td {{ border: 1px solid #d9e2ec; padding: 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f0f4f8; }}
    .risk {{ font-weight: bold; }}
    .critical {{ color: #b42318; }}
    .high {{ color: #c2410c; }}
    .medium {{ color: #b7791f; }}
    .low {{ color: #2f855a; }}
    .info {{ color: #2b6cb0; }}
    code, pre {{ background: #f7fafc; padding: 2px 4px; border-radius: 4px; }}
  </style>
</head>
<body>
  <h1>Vulnerability Assessment Report</h1>
  <p><strong>Safety:</strong> read-only assessment; no exploit, brute force, uploads,
  infrastructure modification, firewall change, or remediation.</p>
  <h2>Metadata</h2>
  <pre>{html.escape(json.dumps(report["metadata"], indent=2, default=str))}</pre>
  <h2>Scope</h2>
  <pre>{html.escape(json.dumps(report["scope"], indent=2, default=str))}</pre>
  <h2>Summary</h2>
  <div class="summary">
    {''.join(f"<div class='card'><strong>{risk}</strong><br>{counts.get(risk, 0)}</div>" for risk in RISK_ORDER)}
  </div>
  <h2>Findings</h2>
  <table>
    <thead>
      <tr>
        <th>Risk</th><th>Title</th><th>Target</th><th>Exposure</th><th>Category</th><th>Recommendation</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows) if rows else '<tr><td colspan="6">No findings generated.</td></tr>'}
    </tbody>
  </table>
</body>
</html>
"""
    path.write_text(html_text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        config = build_config(args)
        if REQUESTS_IMPORT_ERROR is not None:
            print(
                "Missing dependency: requests. Install dependencies with "
                "'python -m pip install -r requirements.txt'.",
                file=sys.stderr,
            )
            return 2
        logger = setup_logging(config.output_dir)
        reporter = Reporter(quiet=args.quiet)
        runner = AssessmentRunner(config, logger, reporter)
        runner.run()
        return 0
    except KeyboardInterrupt:
        print("Interrupted by user.", file=sys.stderr)
        return 130
    except SystemExit:
        raise
    except Exception as exc:
        print(f"Assessment failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
