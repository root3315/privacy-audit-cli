# privacy-audit-cli

A command-line tool for auditing data privacy compliance across codebases and configuration files. Scans source code for potential privacy risks including hardcoded secrets, personally identifiable information (PII), insecure data handling patterns, and GDPR/CCPA compliance indicators.

## Features

- Detects hardcoded passwords, API keys, AWS credentials, bearer tokens, and private keys
- Identifies PII patterns such as email addresses, SSNs, credit card numbers, and phone numbers
- Flags potential PII exposure in log statements
- Detects plaintext URLs that may indicate insecure data transmission
- Identates encryption and cryptographic library usage
- Generates severity-weighted risk scores (0-100)
- Supports text and JSON report output
- Configurable severity filtering and directory exclusions

## Installation

No dependencies required beyond Python 3.6+. Clone or copy the project directory.

```bash
git clone <repository-url>
cd privacy-audit-cli_b7_uxznj
```

## Usage

```bash
python privacy_audit_cli.py [target] [options]
```

### Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `target` | Directory to scan | Current directory (`.`) |
| `-o, --output` | Save report to file | stdout |
| `-f, --format` | Output format: `text` or `json` | `text` |
| `--min-severity` | Minimum severity: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | `INFO` |
| `--exclude-dirs` | Additional directories to exclude | node_modules, .git, etc. |
| `--extensions` | File extensions to scan | All common source extensions |
| `-v, --version` | Show version | - |

### Examples

Scan current directory:
```bash
python privacy_audit_cli.py
```

Scan a specific project and save as JSON:
```bash
python privacy_audit_cli.py /path/to/project -f json -o report.json
```

Only show HIGH and CRITICAL findings:
```bash
python privacy_audit_cli.py /path/to/project --min-severity HIGH
```

Scan only Python and JavaScript files:
```bash
python privacy_audit_cli.py /path/to/project --extensions .py .js
```

Exclude additional directories:
```bash
python privacy_audit_cli.py /path/to/project --exclude-dirs test docs
```

## Severity Levels

| Level | Description |
|-------|-------------|
| CRITICAL | Hardcoded secrets, SSNs, credit card numbers, private keys |
| HIGH | Passwords in logs, phone numbers, bearer tokens |
| MEDIUM | Email addresses, plaintext HTTP URLs |
| LOW | Postal codes, minor indicators |
| INFO | GDPR references, encryption usage, personal data references |

## Risk Score

The overall risk score ranges from 0 to 100. It is calculated by weighting findings by severity:
- CRITICAL: 20 points each
- HIGH: 10 points each
- MEDIUM: 5 points each
- LOW: 2 points each
- INFO: 0 points each

The score is capped at 100.

## JSON Output Format

When using `--format json`, the output follows this structure:

```json
{
  "timestamp": "2025-01-15T10:30:00.000000",
  "total_findings": 5,
  "risk_score": 45,
  "findings": [
    {
      "file": "/path/to/file.py",
      "line": 42,
      "pattern": "hardcoded_password",
      "severity": "CRITICAL",
      "snippet": "password = 'supersecret123'"
    }
  ]
}
```

## Exit Codes

| Code | Meaning |
|------|--------|
| 0 | No issues found or only LOW/INFO issues |
| 1 | CRITICAL or HIGH severity issues found |
| 2 | Invalid target directory |

## Scanned File Types

Python, JavaScript, TypeScript, Java, Go, Ruby, PHP, C#, YAML, JSON, XML, ENV, CFG, INI, CONF, TOML, SH, SQL, and environment files (`.env`, `.env.local`, `.env.production`).

## Excluded Directories (Default)

node_modules, .git, __pycache__, .venv, venv, .tox, .mypy_cache, dist, build, .eggs

## License

MIT
