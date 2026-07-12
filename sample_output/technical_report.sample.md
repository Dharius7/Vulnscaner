# Vulnerability Assessment Report

## Safety Statement

This assessment was performed in read-only mode. The tool does not exploit, brute force, upload files, modify infrastructure, change firewall rules, or perform remediation.

## Finding Summary

- **Critical**: 0
- **High**: 0
- **Medium**: 0
- **Low**: 0
- **Info**: 1

## Findings

### 1. Open TCP port 443 detected

- **Risk**: Info
- **Target**: `203.0.113.25`
- **Exposure**: external-facing
- **Category**: service
- **Description**: TCP port 443 is reachable.
- **Evidence**: `{"port": 443}`
- **Business impact**: Open services increase the exposed attack surface.
- **Recommended remediation**: Confirm the service is required and restricted to intended networks.
