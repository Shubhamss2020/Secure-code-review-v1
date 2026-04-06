# Source Code Security Scanner

No external dependencies required — uses only Python standard library.

## Requirements

- **Python 3.8+**
- No pip installs needed (uses built-in `ast`, `re`, `math` modules)

## Quick Start

```bash
# Scan a directory → HTML report
python scanner.py --path ./your-project

# Open the report
# Windows:
start security_report.html
# Linux/Mac:
open security_report.html
```

## Usage

```
python scanner.py --path <target> [options]

Options:
  --path, -p          Path to source code directory or single file (required)
  --output, -o        Output file (default: security_report.html)
  --format, -f        Output format: html | json | console (default: html)
  --severity, -s      Minimum severity: CRITICAL | HIGH | MEDIUM | LOW | INFO (default: INFO)
  --exclude, -e       Comma-separated dirs to exclude (e.g. "tests,vendor,node_modules")
  --include-ext       Comma-separated extensions to scan (e.g. "py,js,java")
  --verbose, -v       Show each file as it's scanned
```

## Examples

```bash
# Scan and generate HTML report
python scanner.py --path ./myapp

# Only CRITICAL and HIGH
python scanner.py --path ./myapp --severity HIGH

# CI/CD — JSON output, fails build on CRITICAL/HIGH
python scanner.py --path ./myapp --format json --output findings.json

# Exclude test and vendor dirs
python scanner.py --path ./myapp --exclude "tests,vendor,__pycache__"

# Scan only Python files
python scanner.py --path ./myapp --include-ext py

# Quick console scan
python scanner.py --path ./myapp --format console --severity HIGH
```

## Vulnerability Coverage

### Analysis Engines

| Engine | Languages | Method |
|---|---|---|
| **Python AST Analyzer** | Python | Abstract Syntax Tree — semantic analysis |
| **Generic Regex Analyzer** | JS, TS, Java, PHP, C/C++, C#, Ruby, Go | Pattern matching |
| **Secret Scanner** | All files | Known patterns + Shannon entropy |

### Detected Vulnerability Categories

| Category | Examples |
|---|---|
| SQL Injection | String concat in queries, f-string SQL, raw() bypass |
| Command Injection | os.system(), subprocess shell=True, shell_exec() |
| XSS | innerHTML=, dangerouslySetInnerHTML, v-html, echo $_ |
| Code Injection | eval(), exec() with user input, Flask debug mode |
| Insecure Deserialization | pickle.loads(), yaml.load(), unserialize() (PHP) |
| Path Traversal | open() with user path, include() with $_ (PHP) |
| Cryptographic Failures | MD5/SHA1/DES/RC4, weak TLS, hardcoded keys |
| Hardcoded Secrets | AWS keys, GitHub tokens, Google API, Stripe, DB passwords |
| High-Entropy Secrets | Shannon entropy analysis on quoted strings |
| SSRF | Unvalidated URL fetches |
| XXE | External entity injection |
| CORS Misconfiguration | Access-Control-Allow-Origin: * |
| Prototype Pollution | __proto__ assignments (JavaScript) |
| CSRF | @csrf_exempt, disabled CSRF middleware |
| Buffer Overflow | strcpy, gets, sprintf (C/C++) |

### Severity Levels

| Level | Description |
|---|---|
| 🔴 **CRITICAL** | Direct exploitation (RCE, critical SQLi, hardcoded root creds) |
| 🟠 **HIGH** | Serious vulnerability with clear attack path |
| 🟡 **MEDIUM** | Vulnerability requiring specific conditions |
| 🔵 **LOW** | Best practice violation |
| ⚪ **INFO** | Informational finding |

## Exit Codes (for CI/CD)

| Code | Meaning |
|---|---|
| `0` | No CRITICAL or HIGH findings |
| `1` | At least one CRITICAL or HIGH finding found |

## Test the Scanner

```bash
# Scan the included vulnerable sample
python scanner.py --path ./test_samples --format console
```

## Architecture

```
source-code-reviewer/
├── scanner.py                  ← CLI entry point
├── core/
│   ├── models.py               ← Finding, Severity dataclasses
│   └── engine.py               ← File discovery + analyzer dispatch
├── analyzers/
│   ├── python_analyzer.py      ← Python AST + taint tracking
│   ├── generic_analyzer.py     ← Multi-language regex (40+ rules)
│   └── secret_scanner.py       ← Entropy + known secret patterns
├── reporters/
│   ├── html_reporter.py        ← Dark-themed interactive HTML
│   ├── console_reporter.py     ← Colored terminal output
│   └── json_reporter.py        ← Machine-readable JSON
└── test_samples/
    └── vulnerable_sample.py    ← Deliberately vulnerable test file
```
