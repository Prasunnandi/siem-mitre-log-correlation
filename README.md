# SIEM & MITRE ATT&CK Log Correlation Platform

[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-Enterprise_v14-amber.svg)]()
[![Schema](https://img.shields.io/badge/ECS-v8.11_Normalized-blue.svg)]()
[![License](https://img.shields.io/badge/license-MIT-blue.svg)]()
[![Docker](https://img.shields.io/badge/docker-ready-0ea5e9.svg)]()

> High-throughput SIEM and security telemetry correlation engine. Ingests raw audit logs from Windows Event Logs, Linux syslog, and AWS CloudTrail, normalizes fields into Elastic Common Schema (ECS), evaluates in-memory Sigma rules, and maps multi-stage kill chains to the MITRE ATT&CK matrix.

---

## 📸 Platform Dashboard

![SIEM MITRE Platform Dashboard](docs/screenshots/dashboard.png)

---

## ⚡ Core SOC Capabilities

- **Elastic Common Schema (ECS v8.11) Normalization:** Unifies diverse telemetry sources (Windows Event ID 4624/4688, Linux `/var/log/auth.log`, Zeek DNS, AWS CloudTrail) into uniform timestamp, host, user, and network attributes.
- **Sigma Detection Rule Engine:** Vendor-agnostic YAML detection signatures evaluated against live streaming telemetry.
- **MITRE ATT&CK Kill Chain Correlation:** Groups discrete security alerts into unified attack campaigns spanning Initial Access (T1110.001) to Exfiltration (T1048).
- **Automated Incident Containment:** One-click automated isolation actions dispatched via EDR & IAM APIs to quarantine compromised hosts.

---

## 🏗️ Architecture & Correlation Pipeline

```mermaid
flowchart LR
    A[Linux Auth Logs\n/var/log/auth.log] --> D[ECS Normalizer]
    B[Windows Security\nEvent ID 4624/4688] --> D
    C[AWS CloudTrail\nManagement Events] --> D
    D --> E[Sigma Engine\nIn-Memory Matcher]
    E --> F[MITRE ATT&CK Matrix\nKill Chain Correlator]
    F --> G{Incident Risk > 85?}
    G -->|Yes| H[SOC Critical Alert 🚨\nCrowdStrike Host Isolation]
    G -->|No| I[Telemetry Data Lake]
```

---

## 📊 Dataset Benchmark Reference

Bundled benchmark dataset located at `data/kaggle_siem_mitre_threat_logs.csv`:

| Event ID | Source | Host | User | MITRE Technique | Sigma Rule | Score |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `EVT-90401` | `win_event_security` | `dc-prod-01.corp` | `administrator` | `T1003.001` | LSASS Process Memory Dump | 98 |
| `EVT-90402` | `win_event_security` | `dc-prod-01.corp` | `SYSTEM` | `T1059.001` | Suspicious PowerShell EncodedCommand | 94 |
| `EVT-90403` | `linux_auth` | `bastion-linux-01` | `root` | `T1110.001` | SSH Password Spraying Velocity | 88 |
| `EVT-90404` | `aws_cloudtrail` | `aws-prod-account` | `svc-deployer` | `T1078` | CloudTrail Login Without MFA (Tor) | 96 |
| `EVT-90406` | `suricata_ids` | `ips-sensor-dmz` | `achowdhury` | `T1048` | Exfiltration Over Port 8443 | 92 |

---

## 🚀 Quickstart Guide

### Option 1: Docker Compose

```bash
git clone https://github.com/Prasunnandi/siem-mitre-log-correlation.git
cd siem-mitre-log-correlation
docker-compose up --build
```
- SOC Web Dashboard: `http://localhost:3000`
- REST & Ingestion API: `http://localhost:8000`

### Option 2: Local Development

```bash
# 1. Start Ingestion Backend
cd backend
npm install
npm run dev

# 2. Start SOC Dashboard
cd ../frontend
npm install
npm run dev
```

---

## 🛠️ API Reference

- `GET /api/rules` - Registered Sigma rules and 24h trigger statistics.
- `GET /api/incidents` - Correlated high-fidelity multi-stage attack incidents.
- `POST /api/incidents/:id/contain` - Executes automated host isolation & token revocation.
- `GET /api/logs` - Normalized Elastic Common Schema (ECS) event feed.

---

## 📄 License

MIT © [Prasun Nandi](https://github.com/Prasunnandi)
