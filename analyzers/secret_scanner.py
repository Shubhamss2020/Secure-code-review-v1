"""
Secret Scanner — detects hardcoded credentials, API keys, and high-entropy strings.

Two-pronged approach:
1. Known patterns: regex for specific secret formats (AWS, GitHub, Google, Stripe, etc.)
2. Entropy analysis: Shannon entropy > threshold on strings 20+ chars = likely secret
"""

import re
import math
from collections import Counter
from typing import List

from core.models import Finding, Severity

# ─────────────────────────────────────────────────────────────────────────────
# Known Secret Patterns
# Each entry: (rule_id, title, pattern, severity, remediation, confidence)
# ─────────────────────────────────────────────────────────────────────────────
SECRET_PATTERNS = [
    (
        "SEC-AWS-001",
        "Hardcoded AWS Access Key ID",
        r'(?<![A-Z0-9])(AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])',
        Severity.CRITICAL,
        "Immediately rotate the AWS key. Remove from code and use IAM roles or AWS Secrets Manager.",
        "HIGH",
    ),
    (
        "SEC-AWS-002",
        "Hardcoded AWS Secret Access Key",
        r'(?i)aws.{0,20}secret.{0,20}[\'"\s:=]+([A-Za-z0-9/+=]{40})',
        Severity.CRITICAL,
        "Rotate the key immediately. Use AWS IAM roles for EC2/Lambda instead of static keys.",
        "HIGH",
    ),
    (
        "SEC-GH-001",
        "Hardcoded GitHub Personal Access Token",
        r'ghp_[a-zA-Z0-9]{36}',
        Severity.CRITICAL,
        "Revoke the token immediately at github.com/settings/tokens. Use GitHub Actions secrets instead.",
        "HIGH",
    ),
    (
        "SEC-GH-002",
        "Hardcoded GitHub OAuth Token",
        r'gho_[a-zA-Z0-9]{36}',
        Severity.CRITICAL,
        "Revoke the token immediately. Store OAuth tokens in secure storage, never in code.",
        "HIGH",
    ),
    (
        "SEC-GH-003",
        "Hardcoded GitHub App Token",
        r'(ghu_|ghs_|ghr_)[a-zA-Z0-9]{36}',
        Severity.CRITICAL,
        "Revoke the token. Use environment variables or secrets management for GitHub App tokens.",
        "HIGH",
    ),
    (
        "SEC-GOOGLE-001",
        "Hardcoded Google API Key",
        r'AIza[0-9A-Za-z\-_]{35}',
        Severity.CRITICAL,
        "Restrict the key in Google Cloud Console and rotate it. Use application credentials instead.",
        "HIGH",
    ),
    (
        "SEC-GOOGLE-002",
        "Google OAuth Client Secret",
        r'(?i)google.{0,30}(client_secret|client-secret)\s*[=:]\s*[\'"][A-Za-z0-9_-]{24,}[\'"]',
        Severity.CRITICAL,
        "Rotate the OAuth client secret in Google Cloud Console. Store in environment variables.",
        "HIGH",
    ),
    (
        "SEC-STRIPE-001",
        "Hardcoded Stripe Live Secret Key",
        r'sk_live_[0-9a-zA-Z]{24,}',
        Severity.CRITICAL,
        "Roll the key immediately in Stripe Dashboard. Use Stripe's restricted keys with least privilege.",
        "HIGH",
    ),
    (
        "SEC-STRIPE-002",
        "Hardcoded Stripe Test Secret Key",
        r'sk_test_[0-9a-zA-Z]{24,}',
        Severity.HIGH,
        "Avoid committing test keys. Use environment variables for all Stripe keys.",
        "HIGH",
    ),
    (
        "SEC-STRIPE-003",
        "Hardcoded Stripe Publishable Key",
        r'pk_(live|test)_[0-9a-zA-Z]{24,}',
        Severity.MEDIUM,
        "Publishable keys are lower risk but should not be hardcoded. Use environment variables.",
        "HIGH",
    ),
    (
        "SEC-SLACK-001",
        "Hardcoded Slack Token",
        r'xox[baprs]-([0-9a-zA-Z]{10,48})',
        Severity.CRITICAL,
        "Revoke the token at api.slack.com/apps. Use Slack App's secret management.",
        "HIGH",
    ),
    (
        "SEC-SLACK-002",
        "Hardcoded Slack Webhook URL",
        r'https://hooks\.slack\.com/services/[A-Za-z0-9+/]{44}',
        Severity.HIGH,
        "Regenerate the webhook URL and restrict it to specific channels/IP addresses.",
        "HIGH",
    ),
    (
        "SEC-TWILIO-001",
        "Hardcoded Twilio API Key",
        r'SK[a-z0-9]{32}',
        Severity.CRITICAL,
        "Revoke the key at console.twilio.com. Store Twilio credentials in environment variables.",
        "HIGH",
    ),
    (
        "SEC-SENDGRID-001",
        "Hardcoded SendGrid API Key",
        r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}',
        Severity.CRITICAL,
        "Revoke at app.sendgrid.com/settings/api_keys. Use environment variables.",
        "HIGH",
    ),
    (
        "SEC-GITHUB-WEBHOOK",
        "GitHub Webhook Secret",
        r'(?i)github.{0,20}(webhook|secret).{0,10}[=:]\s*[\'"][a-zA-Z0-9]{20,}[\'"]',
        Severity.HIGH,
        "Rotate the webhook secret in repository settings. Store in environment variables.",
        "MEDIUM",
    ),
    (
        "SEC-PRIVATEKEY-001",
        "Private Key (PEM Format)",
        r'-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY(\s+BLOCK)?-----',
        Severity.CRITICAL,
        "Remove the private key from code immediately. Revoke and regenerate the key pair. "
        "Store keys in a secure vault or HSM.",
        "HIGH",
    ),
    (
        "SEC-JWT-WEAK-001",
        "Hardcoded JWT Secret",
        r'(?i)(jwt.secret|jwt_secret|jwt.key|secret_key)\s*[=:]\s*[\'"][a-zA-Z0-9_!@#$%^&*()]{8,}[\'"]',
        Severity.CRITICAL,
        "Use a cryptographically random secret of at least 256 bits. Store in environment variables, never in code.",
        "MEDIUM",
    ),
    (
        "SEC-DB-001",
        "Hardcoded Database Connection String with Password",
        r'(?i)(mongodb|mysql|postgresql|postgres|mssql|oracle|redis)://[^:]+:[^@]+@',
        Severity.CRITICAL,
        "Remove connection strings from code. Use environment variables or a secrets manager. "
        "Never include credentials in connection strings in version-controlled files.",
        "HIGH",
    ),
    (
        "SEC-DB-002",
        "Hardcoded Database Password",
        r'(?i)(db_pass|database_password|db_password|mysql_password|postgres_password)\s*[=:]\s*[\'"][^\'"]{4,}[\'"]',
        Severity.CRITICAL,
        "Move database credentials to environment variables or a secrets vault.",
        "HIGH",
    ),
    (
        "SEC-PWD-001",
        "Hardcoded Password in Code",
        r'(?i)(password|passwd|pwd|pass)\s*=\s*["\'][^"\']{6,}["\']',
        Severity.HIGH,
        "Remove hardcoded passwords. Use environment variables, secrets managers, or configuration files excluded from version control.",
        "MEDIUM",
    ),
    (
        "SEC-TOKEN-001",
        "Hardcoded Bearer/Access Token",
        r'(?i)(bearer|access_token|auth_token|api_token)\s*[=:]\s*[\'"][a-zA-Z0-9\-_.+/]{20,}[\'"]',
        Severity.HIGH,
        "Rotate the token and store it in an environment variable or secrets manager.",
        "MEDIUM",
    ),
    (
        "SEC-AZURE-001",
        "Azure Storage Account Key",
        r'(?i)AccountKey\s*=\s*[A-Za-z0-9+/]{86}==',
        Severity.CRITICAL,
        "Regenerate the storage key in Azure Portal. Use Managed Identity or Azure Key Vault instead.",
        "HIGH",
    ),
    (
        "SEC-HEROKU-001",
        "Heroku API Key",
        r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
        Severity.MEDIUM,
        "Verify this UUID is not a Heroku API key or similar credential. Rotate if it is.",
        "LOW",
    ),
    (
        "SEC-NPM-001",
        "NPM Auth Token",
        r'npm_[a-zA-Z0-9]{36}',
        Severity.CRITICAL,
        "Revoke the token at npmjs.com. Use npm token create with scoped permissions.",
        "HIGH",
    ),
    (
        "SEC-MAILCHIMP-001",
        "Mailchimp API Key",
        r'[a-f0-9]{32}-us[0-9]{1,2}',
        Severity.HIGH,
        "Revoke the key at mailchimp.com/account/api. Store in environment variables.",
        "MEDIUM",
    ),
    (
        "SEC-PAYPAL-001",
        "PayPal Braintree Access Token",
        r'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}',
        Severity.CRITICAL,
        "Revoke immediately at developer.paypal.com. Never commit payment gateway credentials.",
        "HIGH",
    ),
    (
        "SEC-FIREBASE-001",
        "Firebase API Key",
        r'(?i)(firebase|firebaseio)\s*[=:]\s*[\'"][A-Za-z0-9_-]{30,}[\'"]',
        Severity.HIGH,
        "Secure Firebase API keys with security rules and domain restrictions in Firebase Console.",
        "MEDIUM",
    ),
]

# Character sets for entropy calculation
BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
HEX_CHARS = "0123456789abcdefABCDEF"

# Entropy thresholds
ENTROPY_BASE64_THRESHOLD = 4.5
ENTROPY_HEX_THRESHOLD = 3.5
MIN_SECRET_LENGTH = 20
MAX_SECRET_LENGTH = 200

# Strings to skip (common non-secret high-entropy strings)
ENTROPY_SKIP_PATTERNS = re.compile(
    r'(?i)(example|placeholder|test|dummy|fake|mock|sample|your[-_]?|changeme|localhost|'
    r'selectize|bootstrap|minified|uglified|base64_encode|base64_decode|'
    r'AAAAAAA|BBBBBBB|00000000|11111111)',
    re.IGNORECASE,
)

# Pattern to find quoted strings
QUOTED_STRING_RE = re.compile(r'["\']([A-Za-z0-9+/=_\-]{20,200})["\']')
HEX_STRING_RE = re.compile(r'["\']([0-9a-fA-F]{32,})["\']')


def shannon_entropy(data: str, charset: str) -> float:
    """Calculate Shannon entropy of a string with respect to a character set."""
    if not data:
        return 0.0
    filtered = [c for c in data if c in charset]
    if len(filtered) < MIN_SECRET_LENGTH:
        return 0.0
    counter = Counter(filtered)
    length = len(filtered)
    return -sum((count / length) * math.log2(count / length) for count in counter.values())


def is_likely_secret(s: str) -> bool:
    """Heuristic: does this string look like a secret?"""
    if ENTROPY_SKIP_PATTERNS.search(s):
        return False
    if len(s) < MIN_SECRET_LENGTH or len(s) > MAX_SECRET_LENGTH:
        return False
    # Check Base64 entropy
    if shannon_entropy(s, BASE64_CHARS) >= ENTROPY_BASE64_THRESHOLD:
        return True
    # Check Hex entropy
    if all(c in HEX_CHARS for c in s) and shannon_entropy(s, HEX_CHARS) >= ENTROPY_HEX_THRESHOLD:
        return True
    return False


class SecretScanner:
    def __init__(self):
        self._patterns = []
        for rule_id, title, pattern, severity, remediation, confidence in SECRET_PATTERNS:
            try:
                self._patterns.append(
                    (rule_id, title, re.compile(pattern), severity, remediation, confidence)
                )
            except re.error:
                pass

    def analyze(self, file_path: str, source: str) -> List[Finding]:
        findings: List[Finding] = []
        lines = source.splitlines()
        seen = set()  # (lineno, rule_id) deduplicate

        # ── 1. Known secret patterns ──────────────────────────────────────────
        for rule_id, title, pattern, severity, remediation, confidence in self._patterns:
            for match in pattern.finditer(source):
                lineno = source[: match.start()].count("\n") + 1
                key = (lineno, rule_id, file_path)
                if key in seen:
                    continue
                seen.add(key)

                snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else match.group()
                # Skip comment lines
                stripped = snippet.lstrip()
                if stripped.startswith(("#", "//", "/*", "*", "--")):
                    continue

                # Mask the actual secret value in output
                masked_snippet = self._mask_secret(snippet, match.group())

                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        description=(
                            f"A {title} was found hardcoded in the source code. "
                            f"Credentials committed to version control are accessible to anyone with repository access, "
                            f"including historical git history even after deletion."
                        ),
                        severity=severity,
                        file_path=file_path,
                        line_number=lineno,
                        code_snippet=masked_snippet,
                        remediation=remediation,
                        category="Sensitive Data Exposure",
                        cwe_id="CWE-798",
                        owasp_category="A02:2021",
                        confidence=confidence,
                        analyzer="secret_scanner",
                    )
                )

        # ── 2. Entropy-based secret detection ────────────────────────────────
        skipped_exts = {".min.js", ".bundle.js", ".map"}
        ext = "." + file_path.rsplit(".", 1)[-1] if "." in file_path else ""
        if any(file_path.endswith(e) for e in skipped_exts):
            return findings  # Skip minified/bundled files for entropy

        for match in QUOTED_STRING_RE.finditer(source):
            value = match.group(1)
            if is_likely_secret(value):
                lineno = source[: match.start()].count("\n") + 1
                key = (lineno, "SEC-ENTROPY-001", file_path)
                if key in seen:
                    continue
                seen.add(key)

                snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else match.group()
                stripped = snippet.lstrip()
                if stripped.startswith(("#", "//", "/*", "*", "--")):
                    continue

                entropy = max(
                    shannon_entropy(value, BASE64_CHARS),
                    shannon_entropy(value, HEX_CHARS),
                )

                findings.append(
                    Finding(
                        rule_id="SEC-ENTROPY-001",
                        title="High-Entropy String — Possible Hardcoded Secret",
                        description=(
                            f"A high-entropy string (entropy={entropy:.2f}) was detected. "
                            f"High-entropy strings frequently indicate secrets, tokens, keys, or passwords. "
                            f"Value length: {len(value)} characters."
                        ),
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line_number=lineno,
                        code_snippet=snippet[:200],
                        remediation=(
                            "Review this string. If it is a secret, credential, or key: "
                            "remove from source code, rotate/revoke the value, and store in "
                            "an environment variable or secrets manager."
                        ),
                        category="Sensitive Data Exposure",
                        cwe_id="CWE-798",
                        owasp_category="A02:2021",
                        confidence="LOW",
                        analyzer="secret_scanner",
                    )
                )

        return findings

    @staticmethod
    def _mask_secret(snippet: str, secret: str) -> str:
        """Mask most of the secret in the output to avoid reporting actual credentials."""
        if len(secret) > 8:
            visible = secret[:4]
            masked = visible + "*" * (len(secret) - 4)
            return snippet.replace(secret, masked)
        return snippet
