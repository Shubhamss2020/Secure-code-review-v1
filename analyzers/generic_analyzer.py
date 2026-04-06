"""
Generic multi-language regex-based vulnerability analyzer.
Covers: JavaScript, TypeScript, Java, PHP, C/C++, C#, Ruby, Go, Kotlin, Swift, and Python.

Each rule is defined as a dict with:
  id, title, description, pattern (regex), severity, category, cwe_id,
  owasp, remediation, confidence, extensions (optional - limits to specific langs)
"""

import re
from pathlib import Path
from typing import List, Optional, Set

from core.models import Finding, Severity

# fmt: off
RULES = [
    # ══════════════════════════════════════════════════════
    # INJECTION — SQL
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-SQL-001",
        "title": "SQL Injection: String Concatenation in Query",
        "description": (
            "A SQL query appears to be built by concatenating strings. "
            "If any part is user-controlled, attackers can manipulate the query structure."
        ),
        "pattern": r'(?i)(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|EXEC)\s.{0,60}(\+\s*[a-zA-Z_]+|\$\{[^}]+\}|"\s*\+\s*"|"\s*\.\s*\$)',
        "severity": Severity.HIGH,
        "category": "SQL Injection",
        "cwe_id": "CWE-89",
        "owasp": "A03:2021",
        "remediation": "Use parameterized queries or prepared statements. Never concatenate user input into SQL.",
        "confidence": "MEDIUM",
        "extensions": None,
    },
    {
        "id": "GEN-SQL-002",
        "title": "SQL Injection: Format String in Query (PHP/Python)",
        "description": "A SQL query is built using sprintf, string formatting, or similar functions with variables.",
        "pattern": r'(?i)(sprintf|mysql_query|pg_query|mysqli_query)\s*\(.{0,80}(SELECT|INSERT|UPDATE|DELETE)',
        "severity": Severity.HIGH,
        "category": "SQL Injection",
        "cwe_id": "CWE-89",
        "owasp": "A03:2021",
        "remediation": "Use PDO with prepared statements (PHP) or parameterized queries.",
        "confidence": "MEDIUM",
        "extensions": {".php", ".py"},
    },
    {
        "id": "GEN-SQL-003",
        "title": "Raw SQL Query with User Input (Django ORM Bypass)",
        "description": "Django's .raw() or extra() methods bypass ORM protections. If user data is embedded, SQL injection is possible.",
        "pattern": r'\.(raw|extra)\s*\(\s*["\']?\s*(SELECT|INSERT|UPDATE|DELETE|DROP)',
        "severity": Severity.HIGH,
        "category": "SQL Injection",
        "cwe_id": "CWE-89",
        "owasp": "A03:2021",
        "remediation": "Use ORM methods with parameterized placeholders: Model.objects.raw('SELECT ... WHERE id=%s', [user_id])",
        "confidence": "MEDIUM",
        "extensions": {".py"},
    },

    # ══════════════════════════════════════════════════════
    # INJECTION — Command
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-CMD-001",
        "title": "Command Injection: shell_exec() / passthru() / system() (PHP)",
        "description": "PHP functions that execute OS commands. If arguments contain user input, command injection is possible.",
        "pattern": r'(?i)(shell_exec|passthru|system|exec|popen|proc_open)\s*\(',
        "severity": Severity.HIGH,
        "category": "Command Injection",
        "cwe_id": "CWE-78",
        "owasp": "A03:2021",
        "remediation": "Avoid executing OS commands from PHP. If necessary, use escapeshellarg() and escapeshellcmd() with a strict allowlist.",
        "confidence": "MEDIUM",
        "extensions": {".php"},
    },
    {
        "id": "GEN-CMD-002",
        "title": "Command Injection: Runtime.exec() (Java)",
        "description": "Java's Runtime.exec() or ProcessBuilder with string commands is vulnerable to injection if arguments are user-controlled.",
        "pattern": r'(?i)(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(',
        "severity": Severity.HIGH,
        "category": "Command Injection",
        "cwe_id": "CWE-78",
        "owasp": "A03:2021",
        "remediation": "Pass a String[] array of arguments to Runtime.exec() or ProcessBuilder. Never construct command strings from user input.",
        "confidence": "MEDIUM",
        "extensions": {".java"},
    },
    {
        "id": "GEN-CMD-003",
        "title": "Command Injection: child_process.exec() (Node.js)",
        "description": "Node.js child_process.exec() passes the command to the shell. User-controlled input enables command injection.",
        "pattern": r'(?i)(child_process\s*\.\s*exec|require\s*\(\s*[\'"]child_process[\'"]\s*\)[\s\S]{0,50}exec)\s*\(',
        "severity": Severity.HIGH,
        "category": "Command Injection",
        "cwe_id": "CWE-78",
        "owasp": "A03:2021",
        "remediation": "Use child_process.execFile() or child_process.spawn() with argument arrays instead of exec().",
        "confidence": "MEDIUM",
        "extensions": {".js", ".ts", ".mjs"},
    },

    # ══════════════════════════════════════════════════════
    # INJECTION — LDAP
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-LDAP-001",
        "title": "LDAP Injection Risk",
        "description": "LDAP search filters constructed with string concatenation allow injection of special LDAP characters to manipulate queries.",
        "pattern": r'(?i)(ldap_search|DirContext|DirSearch|LdapConnection|NativeFilter|ldapsearch)\s*[\(.]',
        "severity": Severity.HIGH,
        "category": "LDAP Injection",
        "cwe_id": "CWE-90",
        "owasp": "A03:2021",
        "remediation": "Escape special LDAP characters in user input: \\, *, (, ), NUL. Use a vetted LDAP library that handles escaping.",
        "confidence": "LOW",
        "extensions": None,
    },

    # ══════════════════════════════════════════════════════
    # XSS
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-XSS-001",
        "title": "Cross-Site Scripting (XSS): innerHTML Assignment",
        "description": "Setting innerHTML with unsanitized user data allows attackers to inject and execute JavaScript in victims' browsers.",
        "pattern": r'\.innerHTML\s*=(?!=)',
        "severity": Severity.HIGH,
        "category": "Cross-Site Scripting",
        "cwe_id": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Use textContent or innerText instead of innerHTML. If HTML is needed, sanitize with DOMPurify.",
        "confidence": "MEDIUM",
        "extensions": {".js", ".ts", ".jsx", ".tsx", ".html", ".htm"},
    },
    {
        "id": "GEN-XSS-002",
        "title": "Cross-Site Scripting (XSS): document.write()",
        "description": "document.write() with user-controlled input allows injection of arbitrary HTML/JavaScript.",
        "pattern": r'document\.write\s*\(',
        "severity": Severity.HIGH,
        "category": "Cross-Site Scripting",
        "cwe_id": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Replace document.write() with DOM manipulation methods (createElement, appendChild). Sanitize all user input.",
        "confidence": "MEDIUM",
        "extensions": {".js", ".ts", ".jsx", ".tsx"},
    },
    {
        "id": "GEN-XSS-003",
        "title": "Cross-Site Scripting (XSS): dangerouslySetInnerHTML (React)",
        "description": "dangerouslySetInnerHTML bypasses React's XSS protections. Using it with unsanitized data leads to XSS.",
        "pattern": r'dangerouslySetInnerHTML\s*=',
        "severity": Severity.HIGH,
        "category": "Cross-Site Scripting",
        "cwe_id": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Avoid dangerouslySetInnerHTML. If required, always sanitize HTML with DOMPurify before rendering.",
        "confidence": "MEDIUM",
        "extensions": {".js", ".ts", ".jsx", ".tsx"},
    },
    {
        "id": "GEN-XSS-004",
        "title": "Cross-Site Scripting (XSS): v-html Directive (Vue.js)",
        "description": "Vue's v-html renders raw HTML. If the value contains user input, it results in stored or reflected XSS.",
        "pattern": r'v-html\s*=',
        "severity": Severity.HIGH,
        "category": "Cross-Site Scripting",
        "cwe_id": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Avoid v-html with user-controlled data. Use v-text or sanitize the HTML with DOMPurify.",
        "confidence": "MEDIUM",
        "extensions": {".vue", ".js", ".ts"},
    },
    {
        "id": "GEN-XSS-005",
        "title": "Cross-Site Scripting (XSS): echo/print with $_GET/$_POST (PHP)",
        "description": "Outputting unescaped user input directly to the browser results in reflected XSS.",
        "pattern": r'(?i)(echo|print)\s+.*\$_(GET|POST|REQUEST|COOKIE|SERVER)',
        "severity": Severity.CRITICAL,
        "category": "Cross-Site Scripting",
        "cwe_id": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Always escape output with htmlspecialchars($var, ENT_QUOTES, 'UTF-8') before echoing user data.",
        "confidence": "HIGH",
        "extensions": {".php"},
    },
    {
        "id": "GEN-XSS-006",
        "title": "Cross-Site Scripting (XSS): eval() with User Data (JavaScript)",
        "description": "eval() executing user-controlled strings allows JavaScript injection.",
        "pattern": r'\beval\s*\(',
        "severity": Severity.HIGH,
        "category": "Cross-Site Scripting",
        "cwe_id": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Never use eval() with external data. Use JSON.parse() for JSON, or alternative approaches.",
        "confidence": "MEDIUM",
        "extensions": {".js", ".ts", ".jsx", ".tsx"},
    },

    # ══════════════════════════════════════════════════════
    # PATH TRAVERSAL
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-PATH-001",
        "title": "Path Traversal: Dot-Dot-Slash in File Operation",
        "description": "A file operation contains '../' which may indicate user-controlled path traversal. Attackers supply '../../etc/passwd' to read arbitrary files.",
        "pattern": r'[\'"/](\.\./){2,}',
        "severity": Severity.HIGH,
        "category": "Path Traversal",
        "cwe_id": "CWE-22",
        "owasp": "A03:2021",
        "remediation": "Resolve the path using realpath/canonicalize and verify it starts with the intended base directory.",
        "confidence": "MEDIUM",
        "extensions": None,
    },
    {
        "id": "GEN-PATH-002",
        "title": "Path Traversal: File Include with User Input (PHP)",
        "description": "PHP include/require with user-supplied file paths allows reading arbitrary server files or including malicious code.",
        "pattern": r'(?i)(include|require|include_once|require_once)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
        "severity": Severity.CRITICAL,
        "category": "Path Traversal",
        "cwe_id": "CWE-22",
        "owasp": "A03:2021",
        "remediation": "Never pass user input to include/require. Use a strict allowlist of permitted file paths.",
        "confidence": "HIGH",
        "extensions": {".php"},
    },

    # ══════════════════════════════════════════════════════
    # SSRF
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-SSRF-001",
        "title": "Server-Side Request Forgery (SSRF): URL from Request Parameter",
        "description": "The application makes an HTTP request to a URL derived from user input. Attackers can redirect requests to internal services or metadata endpoints.",
        "pattern": r'(?i)(fetch|axios|http\.get|curl_exec|urllib|requests\.(get|post|put))\s*[\((].{0,80}(param|query|input|user|request|url|href)',
        "severity": Severity.HIGH,
        "category": "SSRF",
        "cwe_id": "CWE-918",
        "owasp": "A10:2021",
        "remediation": "Validate and restrict URLs using an allowlist of permitted hosts. Block requests to private IP ranges (10.x, 172.16.x, 192.168.x, 127.x, 169.254.x).",
        "confidence": "LOW",
        "extensions": None,
    },
    {
        "id": "GEN-SSRF-002",
        "title": "SSRF Risk: file_get_contents() with Variable URL (PHP)",
        "description": "file_get_contents() with a user-supplied URL can be used to read internal resources or perform SSRF.",
        "pattern": r'file_get_contents\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
        "severity": Severity.HIGH,
        "category": "SSRF",
        "cwe_id": "CWE-918",
        "owasp": "A10:2021",
        "remediation": "Validate the URL against an allowlist before fetching. Disable allow_url_fopen if not needed.",
        "confidence": "HIGH",
        "extensions": {".php"},
    },

    # ══════════════════════════════════════════════════════
    # XXE — XML External Entity
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-XXE-001",
        "title": "XML External Entity (XXE) Injection Risk (Java)",
        "description": "XML parsers with external entity processing enabled can be exploited to read server files, perform SSRF, or denial of service.",
        "pattern": r'(?i)(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\s*\.(newInstance|setFeature)',
        "severity": Severity.HIGH,
        "category": "XXE Injection",
        "cwe_id": "CWE-611",
        "owasp": "A05:2021",
        "remediation": "Disable external entity processing: factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true); factory.setFeature(\"http://xml.org/sax/features/external-general-entities\", false);",
        "confidence": "MEDIUM",
        "extensions": {".java"},
    },
    {
        "id": "GEN-XXE-002",
        "title": "XML External Entity (XXE): LIBXML_NOENT Enabled (PHP)",
        "description": "LIBXML_NOENT expands external entities in XML, enabling XXE attacks to read server files.",
        "pattern": r'LIBXML_NOENT',
        "severity": Severity.HIGH,
        "category": "XXE Injection",
        "cwe_id": "CWE-611",
        "owasp": "A05:2021",
        "remediation": "Remove LIBXML_NOENT from XML parsing functions. Use libxml_disable_entity_loader(true) for older PHP versions.",
        "confidence": "HIGH",
        "extensions": {".php"},
    },

    # ══════════════════════════════════════════════════════
    # INSECURE DESERIALIZATION
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-DESER-001",
        "title": "Insecure Deserialization: unserialize() (PHP)",
        "description": "PHP's unserialize() with user-controlled input can lead to object injection, arbitrary code execution, and other critical vulnerabilities.",
        "pattern": r'unserialize\s*\(',
        "severity": Severity.CRITICAL,
        "category": "Insecure Deserialization",
        "cwe_id": "CWE-502",
        "owasp": "A08:2021",
        "remediation": "Never pass untrusted data to unserialize(). Use json_decode() for data interchange instead.",
        "confidence": "MEDIUM",
        "extensions": {".php"},
    },
    {
        "id": "GEN-DESER-002",
        "title": "Insecure Deserialization: ObjectInputStream (Java)",
        "description": "Java ObjectInputStream deserializes objects and can execute attacker-controlled code through gadget chains in classpath dependencies.",
        "pattern": r'ObjectInputStream\s*\(',
        "severity": Severity.HIGH,
        "category": "Insecure Deserialization",
        "cwe_id": "CWE-502",
        "owasp": "A08:2021",
        "remediation": "Use SerialKiller, ValidatingObjectInputStream, or switch to JSON/Protobuf serialization.",
        "confidence": "MEDIUM",
        "extensions": {".java"},
    },
    {
        "id": "GEN-DESER-003",
        "title": "Insecure Deserialization: JSON.parse() with eval (JavaScript)",
        "description": "Using eval() to parse JSON is both a deserialization and code injection vulnerability.",
        "pattern": r'eval\s*\(\s*[^\)]*json[^\)]*\)',
        "severity": Severity.HIGH,
        "category": "Insecure Deserialization",
        "cwe_id": "CWE-502",
        "owasp": "A08:2021",
        "remediation": "Replace eval(json) with JSON.parse(json). JSON.parse is safe and does not execute code.",
        "confidence": "MEDIUM",
        "extensions": {".js", ".ts"},
    },

    # ══════════════════════════════════════════════════════
    # CRYPTOGRAPHIC FAILURES
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-CRYPTO-001",
        "title": "Weak Hash Algorithm: MD5",
        "description": "MD5 is cryptographically broken and unsuitable for security purposes. Collision attacks can be performed in seconds.",
        "pattern": r'(?i)\bmd5\s*\(',
        "severity": Severity.MEDIUM,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-327",
        "owasp": "A02:2021",
        "remediation": "Use SHA-256/SHA-3 for hashing. For passwords, use bcrypt, scrypt, or Argon2.",
        "confidence": "MEDIUM",
        "extensions": None,
    },
    {
        "id": "GEN-CRYPTO-002",
        "title": "Weak Hash Algorithm: SHA-1",
        "description": "SHA-1 is cryptographically weak. Google demonstrated a practical collision attack in 2017.",
        "pattern": r'(?i)\b(sha1|sha-1)\s*\(',
        "severity": Severity.MEDIUM,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-327",
        "owasp": "A02:2021",
        "remediation": "Replace SHA-1 with SHA-256 or SHA-3 family.",
        "confidence": "MEDIUM",
        "extensions": None,
    },
    {
        "id": "GEN-CRYPTO-003",
        "title": "Weak Encryption: DES / 3DES / RC4 / RC2",
        "description": "DES (56-bit), 3DES, RC4, and RC2 are deprecated ciphers with known weaknesses and should not be used.",
        "pattern": r'(?i)\b(DES|3DES|TripleDES|RC4|ARCFOUR|RC2|Blowfish)\b',
        "severity": Severity.HIGH,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-327",
        "owasp": "A02:2021",
        "remediation": "Use AES-256-GCM or ChaCha20-Poly1305 for symmetric encryption.",
        "confidence": "MEDIUM",
        "extensions": None,
    },
    {
        "id": "GEN-CRYPTO-004",
        "title": "Insecure TLS Version: SSLv2 / SSLv3 / TLSv1.0 / TLSv1.1",
        "description": "Old SSL/TLS versions are vulnerable to POODLE, BEAST, and other attacks. They should be explicitly disabled.",
        "pattern": r'(?i)\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLS_1_0|TLS_1_1|PROTOCOL_TLSv1\b|PROTOCOL_SSLv)',
        "severity": Severity.HIGH,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-326",
        "owasp": "A02:2021",
        "remediation": "Configure TLS to use only TLSv1.2 or TLSv1.3. Explicitly disable older versions.",
        "confidence": "HIGH",
        "extensions": None,
    },
    {
        "id": "GEN-CRYPTO-005",
        "title": "Hardcoded Cryptographic Key or IV",
        "description": "Hardcoded encryption keys or initialization vectors undermine cryptographic protections. Anyone with source code access can decrypt data.",
        "pattern": r'(?i)(private_key|secret_key|encryption_key|aes_key|cipher_key|signing_key|iv\s*=|nonce\s*=)\s*=\s*["\'][^"\']{8,}["\']',
        "severity": Severity.CRITICAL,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-321",
        "owasp": "A02:2021",
        "remediation": "Store keys in environment variables or a key management service (AWS KMS, HashiCorp Vault). Generate IVs randomly for each encryption operation.",
        "confidence": "MEDIUM",
        "extensions": None,
    },

    # ══════════════════════════════════════════════════════
    # AUTHENTICATION & SESSION
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-AUTH-001",
        "title": "JWT: algorithm='none' (Algorithm Confusion)",
        "description": "Using 'none' as a JWT algorithm disables signature verification, allowing attackers to forge arbitrary tokens.",
        "pattern": r'(?i)(algorithm|alg)\s*[=:]\s*["\']none["\']',
        "severity": Severity.CRITICAL,
        "category": "Broken Authentication",
        "cwe_id": "CWE-347",
        "owasp": "A07:2021",
        "remediation": "Explicitly specify a strong algorithm (HS256, RS256, ES256). Reject tokens with 'none' algorithm.",
        "confidence": "HIGH",
        "extensions": None,
    },
    {
        "id": "GEN-AUTH-002",
        "title": "Insecure Cookie: Missing HttpOnly or Secure Flag",
        "description": "Cookies without HttpOnly can be stolen via XSS. Cookies without Secure can be transmitted over unencrypted HTTP.",
        "pattern": r'(?i)set[_-]?cookie.{0,80}(httponly\s*=\s*(false|0)|secure\s*=\s*(false|0))',
        "severity": Severity.MEDIUM,
        "category": "Broken Authentication",
        "cwe_id": "CWE-614",
        "owasp": "A07:2021",
        "remediation": "Set cookies with HttpOnly; Secure; SameSite=Strict attributes.",
        "confidence": "HIGH",
        "extensions": None,
    },
    {
        "id": "GEN-AUTH-003",
        "title": "Weak Password Comparison: == Instead of Constant-Time Compare",
        "description": "Comparing passwords with == is vulnerable to timing attacks that can leak password information.",
        "pattern": r'(?i)(password|passwd|pwd)\s*==\s*["\$\$_\w]',
        "severity": Severity.MEDIUM,
        "category": "Broken Authentication",
        "cwe_id": "CWE-208",
        "owasp": "A07:2021",
        "remediation": "Use a constant-time comparison function: hmac.compare_digest() (Python), hash_equals() (PHP), MessageDigest.isEqual() (Java).",
        "confidence": "LOW",
        "extensions": None,
    },

    # ══════════════════════════════════════════════════════
    # CORS
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-CORS-001",
        "title": "CORS: Access-Control-Allow-Origin: * (Wildcard)",
        "description": "Setting CORS to allow all origins (*) enables any website to make authenticated cross-origin requests to this API.",
        "pattern": r'Access-Control-Allow-Origin[\'"\s:]+\*',
        "severity": Severity.MEDIUM,
        "category": "Security Misconfiguration",
        "cwe_id": "CWE-942",
        "owasp": "A05:2021",
        "remediation": "Restrict CORS to specific trusted origins. Only use * for truly public APIs that don't rely on cookies or authentication.",
        "confidence": "HIGH",
        "extensions": None,
    },
    {
        "id": "GEN-CORS-002",
        "title": "CORS: credentials:true with Wildcard Origin",
        "description": "Combining credentials:true with a wildcard origin is rejected by browsers but the intent is dangerous. If a specific origin is later set with credentials, it allows session hijacking.",
        "pattern": r'(?i)(credentials\s*:\s*["\']?include["\']?|withCredentials\s*=\s*true)',
        "severity": Severity.LOW,
        "category": "Security Misconfiguration",
        "cwe_id": "CWE-942",
        "owasp": "A05:2021",
        "remediation": "Ensure credentials:include/withCredentials:true is only used with trusted, explicit origins.",
        "confidence": "LOW",
        "extensions": None,
    },

    # ══════════════════════════════════════════════════════
    # SECURITY MISCONFIGURATION
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-CONFIG-001",
        "title": "Debug Mode Enabled",
        "description": "Debug mode is explicitly enabled. In production, this exposes stack traces, internal paths, environment variables, and other sensitive information.",
        "pattern": r'(?i)(debug\s*=\s*true|debug\s*:\s*true|DEBUG\s*=\s*True|app\.debug\s*=\s*true)',
        "severity": Severity.HIGH,
        "category": "Security Misconfiguration",
        "cwe_id": "CWE-489",
        "owasp": "A05:2021",
        "remediation": "Disable debug mode in production. Use environment variables to control it: DEBUG = os.environ.get('DEBUG', 'False') == 'True'",
        "confidence": "HIGH",
        "extensions": None,
    },
    {
        "id": "GEN-CONFIG-002",
        "title": "Verbose Error Display Enabled",
        "description": "Displaying detailed errors to users reveals application internals, file paths, database schemas, and aids attacker reconnaissance.",
        "pattern": r'(?i)(display_errors\s*=\s*(on|1|true)|ini_set\s*\(\s*[\'"]display_errors[\'"]\s*,\s*[\'"]?(on|1)[\'"]?\s*\))',
        "severity": Severity.MEDIUM,
        "category": "Security Misconfiguration",
        "cwe_id": "CWE-209",
        "owasp": "A05:2021",
        "remediation": "Set display_errors = Off in php.ini for production. Log errors to a secure file instead.",
        "confidence": "HIGH",
        "extensions": {".php", ".ini"},
    },
    {
        "id": "GEN-CONFIG-003",
        "title": "Insecure HTTP URL (Not HTTPS)",
        "description": "Using HTTP instead of HTTPS transmits data in plaintext, allowing interception and modification.",
        "pattern": r'(?<!["\']https)://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)',
        "severity": Severity.LOW,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-319",
        "owasp": "A02:2021",
        "remediation": "Use HTTPS for all external communications. Redirect HTTP to HTTPS.",
        "confidence": "LOW",
        "extensions": None,
    },
    {
        "id": "GEN-CONFIG-004",
        "title": "TODO / FIXME Security Note",
        "description": "A TODO or FIXME comment references a security concern that has not been addressed.",
        "pattern": r'(?i)(TODO|FIXME|HACK|XXX).{0,40}(security|auth|vuln|inject|xss|sqli|csrf|password|secret|encrypt)',
        "severity": Severity.LOW,
        "category": "Security Misconfiguration",
        "cwe_id": "CWE-1078",
        "owasp": "A05:2021",
        "remediation": "Resolve the security concern referenced in the comment.",
        "confidence": "MEDIUM",
        "extensions": None,
    },

    # ══════════════════════════════════════════════════════
    # PROTOTYPE POLLUTION (JavaScript)
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-PROTO-001",
        "title": "Prototype Pollution: __proto__ Assignment",
        "description": "Assigning properties to __proto__ can pollute the prototype chain, affecting all objects and leading to unexpected behavior or security bypass.",
        "pattern": r'__proto__\s*[\[=]',
        "severity": Severity.HIGH,
        "category": "Prototype Pollution",
        "cwe_id": "CWE-1321",
        "owasp": "A03:2021",
        "remediation": "Use Object.create(null) to create prototype-less objects. Validate and sanitize keys before merging objects. Use JSON schema validation.",
        "confidence": "HIGH",
        "extensions": {".js", ".ts", ".jsx", ".tsx"},
    },
    {
        "id": "GEN-PROTO-002",
        "title": "Prototype Pollution: Object.assign() / Spread with User Data",
        "description": "Merging user-supplied objects without sanitization can lead to prototype pollution.",
        "pattern": r'Object\.assign\s*\(\s*\{\s*\}',
        "severity": Severity.LOW,
        "category": "Prototype Pollution",
        "cwe_id": "CWE-1321",
        "owasp": "A03:2021",
        "remediation": "Sanitize object keys: reject '__proto__', 'constructor', 'prototype' keys from user input. Use a deep merge library that handles prototype pollution.",
        "confidence": "LOW",
        "extensions": {".js", ".ts", ".jsx", ".tsx"},
    },

    # ══════════════════════════════════════════════════════
    # OPEN REDIRECT
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-REDIRECT-001",
        "title": "Open Redirect: Redirect Using User-Supplied URL",
        "description": "Redirecting to a URL from user input without validation allows attackers to redirect victims to malicious sites.",
        "pattern": r'(?i)(redirect|location\s*=|header\s*\(\s*[\'"]Location)\s*.*\$_(GET|POST|REQUEST|COOKIE)',
        "severity": Severity.MEDIUM,
        "category": "Open Redirect",
        "cwe_id": "CWE-601",
        "owasp": "A01:2021",
        "remediation": "Validate redirect URLs against an allowlist. Reject absolute URLs or off-domain URLs.",
        "confidence": "HIGH",
        "extensions": {".php"},
    },

    # ══════════════════════════════════════════════════════
    # BUFFER OVERFLOW (C/C++)
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-BUF-001",
        "title": "Buffer Overflow Risk: Unsafe strcpy() / strcat() / sprintf()",
        "description": "These C functions do not check buffer boundaries. Providing a longer-than-expected input results in buffer overflow.",
        "pattern": r'\b(strcpy|strcat|sprintf|gets|scanf|memcpy|strncat)\s*\(',
        "severity": Severity.HIGH,
        "category": "Buffer Overflow",
        "cwe_id": "CWE-120",
        "owasp": "A06:2021",
        "remediation": "Replace with safe versions: strncpy, strncat, snprintf, fgets. Always specify buffer sizes.",
        "confidence": "MEDIUM",
        "extensions": {".c", ".cpp", ".cc", ".h", ".hpp"},
    },
    {
        "id": "GEN-BUF-002",
        "title": "Use of gets() — Unlimited Buffer Read",
        "description": "gets() reads unlimited input into a fixed buffer, making buffer overflow trivially exploitable.",
        "pattern": r'\bgets\s*\(',
        "severity": Severity.CRITICAL,
        "category": "Buffer Overflow",
        "cwe_id": "CWE-120",
        "owasp": "A06:2021",
        "remediation": "Replace gets() with fgets(buf, sizeof(buf), stdin).",
        "confidence": "HIGH",
        "extensions": {".c", ".cpp", ".h"},
    },

    # ══════════════════════════════════════════════════════
    # SENSITIVE DATA IN LOGS
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-LOG-001",
        "title": "Sensitive Data in Log Statement",
        "description": "Logging sensitive information (passwords, tokens, SSNs) exposes it in log files which may be accessible to unauthorized parties.",
        "pattern": r'(?i)(log|logger|console\.(log|info|debug)|print)\s*[\.(].{0,80}(password|passwd|secret|token|api_key|ssn|credit_card|cvv)',
        "severity": Severity.MEDIUM,
        "category": "Sensitive Data Exposure",
        "cwe_id": "CWE-532",
        "owasp": "A02:2021",
        "remediation": "Never log sensitive values. Mask or redact them before logging.",
        "confidence": "MEDIUM",
        "extensions": None,
    },

    # ══════════════════════════════════════════════════════
    # INSECURE RANDOM (general)
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-RAND-001",
        "title": "Insecure Randomness: Math.random() for Security Purpose",
        "description": "Math.random() is not cryptographically secure. Using it for tokens, session IDs, or OTPs allows prediction of future values.",
        "pattern": r'Math\.random\s*\(',
        "severity": Severity.MEDIUM,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-338",
        "owasp": "A02:2021",
        "remediation": "Use crypto.getRandomValues() (browser) or crypto.randomBytes() (Node.js) for security-sensitive randomness.",
        "confidence": "LOW",
        "extensions": {".js", ".ts", ".jsx", ".tsx"},
    },
    {
        "id": "GEN-RAND-002",
        "title": "Insecure Randomness: rand() / mt_rand() (PHP) for Security Purpose",
        "description": "PHP's rand() and mt_rand() are predictable and not cryptographically secure.",
        "pattern": r'(?<!\w)(rand|mt_rand)\s*\(',
        "severity": Severity.MEDIUM,
        "category": "Cryptographic Failure",
        "cwe_id": "CWE-338",
        "owasp": "A02:2021",
        "remediation": "Use random_bytes() or random_int() for security-sensitive randomness in PHP 7+.",
        "confidence": "LOW",
        "extensions": {".php"},
    },

    # ══════════════════════════════════════════════════════
    # CSRF
    # ══════════════════════════════════════════════════════
    {
        "id": "GEN-CSRF-001",
        "title": "CSRF Protection Disabled (Django @csrf_exempt)",
        "description": "Disabling CSRF protection removes defense against Cross-Site Request Forgery attacks that can trick users into performing unintended actions.",
        "pattern": r'@\s*csrf_exempt',
        "severity": Severity.MEDIUM,
        "category": "Broken Access Control",
        "cwe_id": "CWE-352",
        "owasp": "A01:2021",
        "remediation": "Remove @csrf_exempt unless the endpoint is designed for non-browser clients. Use CSRF tokens on all state-changing endpoints.",
        "confidence": "HIGH",
        "extensions": {".py"},
    },
    {
        "id": "GEN-CSRF-002",
        "title": "CSRF Protection Disabled (Laravel csrf_field missing or nocsrftoken)",
        "description": "Removing CSRF middleware or using @csrf_exempt equivalent in Laravel disables CSRF protection.",
        "pattern": r'(?i)(\\VerifyCsrfToken|csrf_token)\s*::\s*(except|ignore)',
        "severity": Severity.MEDIUM,
        "category": "Broken Access Control",
        "cwe_id": "CWE-352",
        "owasp": "A01:2021",
        "remediation": "Only disable CSRF for specific API routes that use token-based authentication. Never disable globally.",
        "confidence": "MEDIUM",
        "extensions": {".php"},
    },
]
# fmt: on


class GenericAnalyzer:
    """Multi-language regex-based vulnerability analyzer."""

    def __init__(self):
        # Pre-compile all patterns for performance
        self._compiled = []
        for rule in RULES:
            try:
                self._compiled.append(
                    (rule, re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE))
                )
            except re.error:
                pass  # Skip malformed patterns

    def analyze(self, file_path: str, source: str, ext: str) -> List[Finding]:
        findings: List[Finding] = []
        lines = source.splitlines()

        for rule, pattern in self._compiled:
            # Check extension filter
            allowed = rule.get("extensions")
            if allowed and ext not in allowed:
                continue

            for match in pattern.finditer(source):
                # Calculate line number
                lineno = source[: match.start()].count("\n") + 1
                snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else match.group()

                # Skip lines that are pure comments (best effort)
                stripped = snippet.lstrip()
                if stripped.startswith(("#", "//", "/*", "*", "--")):
                    continue

                findings.append(
                    Finding(
                        rule_id=rule["id"],
                        title=rule["title"],
                        description=rule["description"],
                        severity=rule["severity"],
                        file_path=file_path,
                        line_number=lineno,
                        code_snippet=snippet,
                        remediation=rule["remediation"],
                        category=rule["category"],
                        cwe_id=rule["cwe_id"],
                        owasp_category=rule["owasp"],
                        confidence=rule["confidence"],
                        analyzer="generic",
                    )
                )

        return findings
