#!/usr/bin/env python3
"""
App Vulnerability Scanner (Static Code Analysis)
Author: AbuBakar Issa Sabalah

A lightweight static analysis tool that scans source code (Python, JS,
PHP) for common, well-known insecure coding patterns: SQL injection
risk, command injection, hardcoded secrets, weak cryptography, unsafe
deserialization, and more. Paste in a file or a folder to get a
findings report with line numbers and remediation advice.

This is a defensive/educational SAST helper, not an exploitation tool.
"""

import re
import os
import sys
import argparse

RULES = [
    {
        "id": "SQLI-001",
        "pattern": re.compile(r"(execute|query)\s*\(\s*[\"'].*%s.*[\"']\s*%"),
        "message": "Possible SQL injection: query built with string formatting",
        "remediation": "Use parameterized queries / prepared statements instead of string interpolation",
        "severity": "HIGH",
    },
    {
        "id": "SQLI-002",
        "pattern": re.compile(r"(execute|query)\s*\(\s*.*\+.*[\"']\s*(SELECT|INSERT|UPDATE|DELETE)", re.IGNORECASE),
        "message": "Possible SQL injection: query built with string concatenation",
        "remediation": "Use parameterized queries / an ORM instead of concatenating SQL strings",
        "severity": "HIGH",
    },
    {
        "id": "CMDI-001",
        "pattern": re.compile(r"\b(os\.system|subprocess\.(call|run|Popen))\s*\(.*\+"),
        "message": "Possible command injection: shell command built with untrusted concatenation",
        "remediation": "Avoid shell=True with concatenated input; use argument lists and input validation",
        "severity": "HIGH",
    },
    {
        "id": "EVAL-001",
        "pattern": re.compile(r"\b(eval|exec)\s*\("),
        "message": "Use of eval()/exec() — can execute arbitrary code",
        "remediation": "Avoid eval/exec on any input that isn't fully trusted and sanitized",
        "severity": "MEDIUM",
    },
    {
        "id": "SECRET-001",
        "pattern": re.compile(r"(api_key|secret|password|token)\s*=\s*[\"'][A-Za-z0-9_\-]{8,}[\"']", re.IGNORECASE),
        "message": "Possible hardcoded credential or secret",
        "remediation": "Move secrets to environment variables or a secrets manager, never commit them to source",
        "severity": "HIGH",
    },
    {
        "id": "CRYPTO-001",
        "pattern": re.compile(r"\b(md5|sha1)\s*\(", re.IGNORECASE),
        "message": "Use of weak hashing algorithm (MD5/SHA1)",
        "remediation": "Use SHA-256+ for integrity, or bcrypt/argon2/scrypt for passwords",
        "severity": "MEDIUM",
    },
    {
        "id": "DESER-001",
        "pattern": re.compile(r"\bpickle\.loads\s*\("),
        "message": "Unsafe deserialization with pickle.loads on potentially untrusted data",
        "remediation": "Avoid unpickling untrusted data; use JSON or validate/sign the payload first",
        "severity": "HIGH",
    },
    {
        "id": "DEBUG-001",
        "pattern": re.compile(r"\bDEBUG\s*=\s*True\b"),
        "message": "Debug mode enabled — may leak stack traces and internals in production",
        "remediation": "Ensure DEBUG is False in production environments",
        "severity": "LOW",
    },
    {
        "id": "TLS-001",
        "pattern": re.compile(r"verify\s*=\s*False"),
        "message": "TLS/SSL certificate verification disabled",
        "remediation": "Never disable certificate verification in production code",
        "severity": "HIGH",
    },
]


def scan_text(code: str):
    findings = []
    lines = code.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append({
                    "line": lineno,
                    "id": rule["id"],
                    "severity": rule["severity"],
                    "message": rule["message"],
                    "remediation": rule["remediation"],
                    "snippet": line.strip()[:100],
                })
    return findings


def scan_file(path: str):
    with open(path, "r", errors="ignore") as f:
        code = f.read()
    return scan_text(code)


def print_report(filename: str, findings):
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 3))

    print(f"\nScan report: {filename}")
    print("=" * 60)
    if not findings:
        print("No known insecure patterns detected.")
        return

    for f in findings:
        print(f"\n[{f['severity']}] {f['id']} — line {f['line']}")
        print(f"  Issue:       {f['message']}")
        print(f"  Code:        {f['snippet']}")
        print(f"  Remediation: {f['remediation']}")

    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    print(f"\nSummary: {high} High, {med} Medium, {low} Low severity findings")


def main():
    parser = argparse.ArgumentParser(description="Static App Vulnerability Scanner")
    parser.add_argument("path", help="File or directory to scan")
    args = parser.parse_args()

    if os.path.isdir(args.path):
        for root, _, files in os.walk(args.path):
            for name in files:
                if name.endswith((".py", ".js", ".php")):
                    full_path = os.path.join(root, name)
                    findings = scan_file(full_path)
                    print_report(full_path, findings)
    else:
        findings = scan_file(args.path)
        print_report(args.path, findings)


if __name__ == "__main__":
    main()
