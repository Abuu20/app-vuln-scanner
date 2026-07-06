# App Vulnerability Scanner (Static Code Analysis)

A static analysis (SAST) tool that scans application source code for
well-known insecure patterns — SQL injection, command injection,
hardcoded secrets, weak cryptography, unsafe deserialization, disabled
TLS verification, and more — and reports findings with severity and
remediation advice.

## Features
- Rule-based pattern matching across Python, JS, and PHP files
- Severity-ranked findings (HIGH / MEDIUM / LOW)
- Line-numbered results with a code snippet and fix suggestion
- Scan a single file or an entire project directory

## Usage
```bash
python3 code_vuln_scanner.py app.py
python3 code_vuln_scanner.py ./my-project/
```

Example finding:
```
[HIGH] SQLI-002 — line 42
  Issue:       Possible SQL injection: query built with string concatenation
  Code:        cursor.execute("SELECT * FROM users WHERE id=" + user_id)
  Remediation: Use parameterized queries / an ORM instead of concatenating SQL strings
```

## Requirements
- Python 3.8+, standard library only

## Disclaimer
This is a defensive, educational static-analysis aid. It catches common
patterns but is not a substitute for a full professional security audit.

## Author
AbuBakar Issa Sabalah — Cybersecurity Analyst
