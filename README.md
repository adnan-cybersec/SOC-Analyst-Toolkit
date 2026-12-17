# SOC Analyst Toolkit 🔐

A Python-based cybersecurity project focused on SOC alert management, data validation, suspicious activity analysis, and security reporting.

This project is being developed incrementally alongside practical Python programming and cybersecurity training.

## 🎯 Project Objective

The objective is to build a practical SOC investigation toolkit that processes security alert records, identifies invalid or suspicious data, classifies alerts based on severity, and generates structured security summaries.

The long-term goal is to expand the toolkit with log analysis, threat detection, incident investigation, and AI-assisted security operations.

## 🚀 Implemented Features

### SOC Alert Management
- Dictionary-based security alert management.
- Search alerts by IP address.
- Search alerts by severity.
- Categorize alerts into Critical, High, and Low severity levels.
- Filter alerts by Open and Resolved status.
- Normalize recognized attack names.

### Data Validation
- IPv4 address format validation.
- Detection of invalid IPv4 octets and out-of-range values.
- Detection of leading zeros in IPv4 octets.
- Detection of non-numeric octets and incorrect IP data types.
- Attack type validation.
- Severity validation (1–10).
- Alert status validation.
- Missing-field detection.
- Invalid record type detection.

### Data Quality and Integrity
- Individual field validation error tracking.
- Record-level validation error tracking.
- Valid and invalid record counting.
- Data quality percentage calculation.
- Record integrity checking.
- Invalid record reporting.

### SOC Reporting
- Critical, High, and Low alert summaries.
- Open and Resolved alert summaries.
- Invalid IP, severity, status, attack, and record reports.
- Consolidated SOC alert summary.

## 🛠️ Technologies

- Python
- Git
- GitHub
- Visual Studio Code

## 📁 Project Structure

```text
SOC-Analyst-Toolkit/
│
├── src/
│   └── alert_manager.py
│
└── README.md
```

## 📊 Current Development Status

**Current Module:** SOC Alert Analyzer

**Status:** Core alert management and validation features implemented.

The current prototype uses predefined, in-memory Python dictionaries as sample security alert records.

Validation and data-quality calculations have been tested using multiple invalid-data scenarios.

### Sample Validation Results

| Metric | Result |
|---|---:|
| Total Security Alerts | 8 |
| Processed Records | 7 |
| Invalid Records | 1 |
| Valid Records | 5 |
| Records With Validation Errors | 2 |
| Data Quality | 71.43% |
| Field Validation Errors | 4 |
| Record Integrity | PASSED |

*Results are based on the current sample dataset.*

## 🔭 Planned Improvements

- Windows Event Log ingestion and analysis.
- Failed login detection.
- Suspicious IP activity detection.
- Rule-based threat detection.
- Risk scoring and incident classification.
- JSON and CSV security event ingestion.
- Automated investigation reports.
- MITRE ATT&CK mapping.
- SOC monitoring dashboard using Streamlit.
- AI-assisted security analysis.

## ⚠️ Current Limitations

- Uses predefined sample records rather than live security telemetry.
- Does not currently ingest Windows or Linux event logs.
- Detection logic is rule-based.
- No AI/LLM integration or live SOC monitoring functionality has been implemented yet.

## 👨‍💻 Author

**Adnan Fareed Chishti**

GitHub: [@adnan-cybersec](https://github.com/adnan-cybersec)

---

*Building practical cybersecurity skills through hands-on development.*
