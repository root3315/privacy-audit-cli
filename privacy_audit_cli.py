#!/usr/bin/env python3
"""
Privacy Audit CLI - A tool for auditing data privacy compliance across codebases and configs.
Scans source files for potential privacy risks including hardcoded secrets,
PII patterns, insecure data handling, and GDPR/CCPA compliance indicators.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Tuple

VERSION = "1.0.0"

SEVERITY_LEVELS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

DEFAULT_SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb",
    ".php", ".cs", ".yml", ".yaml", ".json", ".xml", ".env",
    ".cfg", ".ini", ".conf", ".toml", ".sh", ".sql",
}

DEFAULT_EXCLUDE_DIRS = {
    "node_modules", ".git", "__pycache__", ".venv", "venv",
    ".tox", ".mypy_cache", "dist", "build", ".eggs",
}

PII_PATTERNS = [
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "email_address", "MEDIUM"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "ssn_us", "CRITICAL"),
    (r"\b\d{15,16}\b", "credit_card_number", "CRITICAL"),
    (r"\b\d{3}[-\s]?\d{3}[-\s]?\d{4}\b", "phone_number", "HIGH"),
    (r"\b\d{5}(?:-\d{4})?\b", "postal_code_us", "LOW"),
]

SECRET_PATTERNS = [
    (r"(?i)(api[_-]?key|apikey)\s*[=:]\s*['\"][A-Za-z0-9]{16,}['\"]", "hardcoded_api_key", "CRITICAL"),
    (r"(?i)(secret[_-]?key|secret)\s*[=:]\s*['\"][A-Za-z0-9+/=]{20,}['\"]", "hardcoded_secret", "CRITICAL"),
    (r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^\s'\"]{4,}['\"]", "hardcoded_password", "CRITICAL"),
    (r"(?i)aws[_-]?access[_-]?key[_-]?id\s*[=:]\s*['\"][A-Z0-9]{16,}['\"]", "aws_access_key", "CRITICAL"),
    (r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[=:]\s*['\"][A-Za-z0-9/+=]{30,}['\"]", "aws_secret_key", "CRITICAL"),
    (r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----", "private_key", "CRITICAL"),
    (r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*", "bearer_token", "HIGH"),
]

GDPR_PATTERNS = [
    (r"(?i)(gdpr|general\s+data\s+protection)", "gdpr_reference", "INFO"),
    (r"(?i)(data\s+subject|consent|right\s+to\s+erasure|right\s+to\s+be\s+forgotten)", "gdpr_concept", "INFO"),
    (r"(?i)(personal\s+data|personally\s+identifiable)", "personal_data_reference", "INFO"),
]

DATA_HANDLING_PATTERNS = [
    (r"(?i)(log|print|console\.log)\s*\(.*(?:user|email|phone|password|ssn|credit)", "pii_in_logs", "HIGH"),
    (r"(?i)(http|ftp)://[^\s'\"]+", "plaintext_url", "MEDIUM"),
    (r"(?i)(encrypt|aes|rsa|sha256|sha512|chacha)", "encryption_reference", "INFO"),
    (r"(?i)(hashlib|crypto|cipher|digest)", "crypto_library_usage", "INFO"),
]


def collect_files(root_dir: str, extensions: set, exclude_dirs: set) -> List[str]:
    """Collect all scannable files under root_dir."""
    files = []
    root = Path(root_dir).resolve()
    if not root.exists():
        print(f"Error: Path '{root_dir}' does not exist.", file=sys.stderr)
        return files
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs]
        for fname in filenames:
            ext = os.path.splitext(fname)[1].lower()
            if ext in extensions or fname in {".env", ".env.local", ".env.production"}:
                files.append(os.path.join(dirpath, fname))
    return sorted(files)


def scan_file(filepath: str) -> List[Dict]:
    """Scan a single file for privacy compliance issues."""
    findings = []
    try:
        with open(filepath, "r", errors="ignore") as fh:
            lines = fh.readlines()
    except (IOError, PermissionError) as exc:
        print(f"Warning: Cannot read '{filepath}': {exc}", file=sys.stderr)
        return findings

    all_patterns = PII_PATTERNS + SECRET_PATTERNS + GDPR_PATTERNS + DATA_HANDLING_PATTERNS
    categories = {p[1]: p[2] for p in all_patterns}

    for line_num, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        for pattern, name, default_severity in all_patterns:
            if re.search(pattern, line):
                severity = categories.get(name, default_severity)
                findings.append({
                    "file": filepath,
                    "line": line_num,
                    "pattern": name,
                    "severity": severity,
                    "snippet": stripped[:120],
                })
    return findings


def generate_report(findings: List[Dict]) -> str:
    """Generate a formatted report from findings."""
    if not findings:
        return "No privacy compliance issues detected."

    severity_counts = {}
    category_counts = {}
    for f in findings:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        pat = f["pattern"]
        category_counts[pat] = category_counts.get(pat, 0) + 1

    report_lines = []
    report_lines.append("=" * 70)
    report_lines.append("  PRIVACY AUDIT REPORT")
    report_lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report_lines.append(f"  Total findings: {len(findings)}")
    report_lines.append("=" * 70)
    report_lines.append("")
    report_lines.append("SEVERITY SUMMARY:")
    report_lines.append("-" * 40)
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = severity_counts.get(level, 0)
        if count:
            report_lines.append(f"  {level:12s}: {count}")
    report_lines.append("")
    report_lines.append("FINDING CATEGORIES:")
    report_lines.append("-" * 40)
    for cat, cnt in sorted(category_counts.items(), key=lambda x: -x[1]):
        report_lines.append(f"  {cat:30s}: {cnt}")
    report_lines.append("")
    report_lines.append("DETAILED FINDINGS:")
    report_lines.append("-" * 70)

    sorted_findings = sorted(findings, key=lambda f: -SEVERITY_LEVELS.get(f["severity"], 0))
    for i, finding in enumerate(sorted_findings, 1):
        report_lines.append(f"  [{i}] {finding['severity']} - {finding['pattern']}")
        report_lines.append(f"      File: {finding['file']}:{finding['line']}")
        report_lines.append(f"      Snippet: {finding['snippet']}")
        report_lines.append("")

    risk_score = calculate_risk_score(findings)
    report_lines.append(f"OVERALL RISK SCORE: {risk_score}/100")
    report_lines.append("=" * 70)
    return "\n".join(report_lines)


def calculate_risk_score(findings: List[Dict]) -> int:
    """Calculate a risk score from 0 to 100 based on findings."""
    if not findings:
        return 0
    weights = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 0}
    total_weight = sum(weights.get(f["severity"], 0) for f in findings)
    score = min(100, total_weight)
    return score


def export_json(findings: List[Dict], output_path: str) -> None:
    """Export findings to a JSON file."""
    report_data = {
        "timestamp": datetime.now().isoformat(),
        "total_findings": len(findings),
        "risk_score": calculate_risk_score(findings),
        "findings": findings,
    }
    with open(output_path, "w") as fh:
        json.dump(report_data, fh, indent=2)
    print(f"JSON report saved to: {output_path}")


def scan_directory(target_dir: str, extensions: set, exclude_dirs: set) -> List[Dict]:
    """Scan all files in a directory and return aggregated findings."""
    all_findings = []
    files = collect_files(target_dir, extensions, exclude_dirs)
    if not files:
        print(f"No scannable files found in '{target_dir}'.", file=sys.stderr)
        return all_findings
    print(f"Scanning {len(files)} file(s)...", file=sys.stderr)
    for idx, filepath in enumerate(files, 1):
        if idx % 50 == 0:
            print(f"  Progress: {idx}/{len(files)}", file=sys.stderr)
        findings = scan_file(filepath)
        all_findings.extend(findings)
    print(f"Scan complete. Found {len(all_findings)} issue(s).", file=sys.stderr)
    return all_findings


def parse_args(argv=None):
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="privacy-audit-cli",
        description="Audit data privacy compliance across codebases and configurations.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Target directory to scan (default: current directory)",
    )
    parser.add_argument(
        "-o", "--output",
        help="Path to save the report (default: stdout)",
    )
    parser.add_argument(
        "-f", "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="INFO",
        help="Minimum severity level to report (default: INFO)",
    )
    parser.add_argument(
        "--exclude-dirs",
        nargs="*",
        default=[],
        help="Additional directories to exclude",
    )
    parser.add_argument(
        "--extensions",
        nargs="*",
        default=[],
        help="File extensions to scan (overrides defaults)",
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser.parse_args(argv)


def filter_by_severity(findings: List[Dict], min_severity: str) -> List[Dict]:
    """Filter findings to only include those at or above the minimum severity."""
    threshold = SEVERITY_LEVELS.get(min_severity, 0)
    return [f for f in findings if SEVERITY_LEVELS.get(f["severity"], 0) >= threshold]


def main(argv=None):
    """Main entry point for the privacy audit CLI."""
    args = parse_args(argv)

    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        print(f"Error: '{target}' is not a valid directory.", file=sys.stderr)
        return 2

    extensions = DEFAULT_SCAN_EXTENSIONS.copy()
    if args.extensions:
        extensions.clear()
        for ext in args.extensions:
            if not ext.startswith("."):
                ext = "." + ext
            extensions.add(ext.lower())

    exclude_dirs = DEFAULT_EXCLUDE_DIRS.copy()
    for d in args.exclude_dirs:
        exclude_dirs.add(d)

    findings = scan_directory(target, extensions, exclude_dirs)

    if not findings:
        print("No privacy compliance issues detected.")
        return 0

    filtered = filter_by_severity(findings, args.min_severity)
    if args.format == "json" and args.output:
        export_json(filtered, args.output)
    elif args.format == "json":
        print(json.dumps(filtered, indent=2))
    else:
        report = generate_report(filtered)
        if args.output:
            with open(args.output, "w") as fh:
                fh.write(report)
            print(f"Report saved to: {args.output}")
        else:
            print(report)

    return 1 if any(f["severity"] in ("CRITICAL", "HIGH") for f in filtered) else 0


if __name__ == "__main__":
    sys.exit(main())
