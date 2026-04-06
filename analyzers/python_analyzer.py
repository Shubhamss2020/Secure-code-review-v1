"""
Python AST-based vulnerability analyzer.
Uses Python's built-in ast module for semantic analysis (far more accurate than regex).
Also performs simplified taint tracking: user-input sources → dangerous sinks.
"""

import ast
import textwrap
from pathlib import Path
from typing import List, Set, Dict, Optional

from core.models import Finding, Severity


# ── Taint Sources ─────────────────────────────────────────────────────────────
# Variables assigned from these expressions are considered "tainted" (user-controlled)
TAINT_SOURCE_ATTRS = {
    # Django
    ("request", "GET"), ("request", "POST"), ("request", "FILES"),
    ("request", "body"), ("request", "data"), ("request", "json"),
    ("request", "META"), ("request", "headers"), ("request", "COOKIES"),
    # Flask
    ("request", "args"), ("request", "form"), ("request", "values"),
    ("request", "json"), ("request", "get_json"),
    # FastAPI / generic
    ("request", "query_params"), ("request", "path_params"),
}

TAINT_SOURCE_CALLS = {
    "input", "raw_input",
}

TAINT_SOURCE_MODULES = {"sys.argv", "os.environ"}


# ── Dangerous Sinks ───────────────────────────────────────────────────────────
# (function_name, severity, title, description, cwe, owasp, remediation)
DANGEROUS_CALLS: Dict[str, tuple] = {
    "eval": (
        Severity.CRITICAL, "Code Injection via eval()",
        "eval() executes arbitrary Python code. If user-controlled data reaches eval(), "
        "an attacker can run any code on the server.",
        "CWE-94", "A03:2021",
        "Never pass user input to eval(). Use ast.literal_eval() for safe data parsing.",
        "HIGH",
    ),
    "exec": (
        Severity.CRITICAL, "Code Injection via exec()",
        "exec() executes arbitrary Python code. An attacker who controls its argument "
        "can achieve Remote Code Execution.",
        "CWE-94", "A03:2021",
        "Avoid exec() with dynamic input. Refactor to use importlib or define explicit functions.",
        "HIGH",
    ),
    "compile": (
        Severity.HIGH, "Dynamic Code Compilation via compile()",
        "compile() followed by exec/eval with user-controlled source is a code injection risk.",
        "CWE-94", "A03:2021",
        "Avoid compiling user-supplied strings into code.",
        "MEDIUM",
    ),
    "__import__": (
        Severity.HIGH, "Dynamic Module Import via __import__()",
        "__import__() with user-controlled module names can lead to arbitrary module loading.",
        "CWE-94", "A03:2021",
        "Use importlib.import_module() with a strict allowlist of permitted module names.",
        "MEDIUM",
    ),
    "os.system": (
        Severity.CRITICAL, "OS Command Injection via os.system()",
        "os.system() passes its argument to the system shell. User-controlled input leads "
        "to arbitrary command execution.",
        "CWE-78", "A03:2021",
        "Use subprocess.run() with a list of arguments (not shell=True) to avoid shell injection.",
        "HIGH",
    ),
    "os.popen": (
        Severity.CRITICAL, "OS Command Injection via os.popen()",
        "os.popen() executes shell commands. User input in the argument leads to command injection.",
        "CWE-78", "A03:2021",
        "Replace with subprocess.run([...], capture_output=True) with explicit argument lists.",
        "HIGH",
    ),
    "commands.getoutput": (
        Severity.CRITICAL, "OS Command Injection via commands.getoutput()",
        "Legacy function that executes shell commands. Inherently vulnerable to injection.",
        "CWE-78", "A03:2021",
        "Use subprocess.run() with list arguments.",
        "HIGH",
    ),
    "commands.getstatusoutput": (
        Severity.CRITICAL, "OS Command Injection via commands.getstatusoutput()",
        "Legacy function that executes shell commands. Inherently vulnerable to injection.",
        "CWE-78", "A03:2021",
        "Use subprocess.run() with list arguments.",
        "HIGH",
    ),
    "pickle.loads": (
        Severity.CRITICAL, "Insecure Deserialization via pickle.loads()",
        "pickle.loads() can execute arbitrary code during deserialization. Deserializing "
        "untrusted data allows Remote Code Execution.",
        "CWE-502", "A08:2021",
        "Never deserialize untrusted data with pickle. Use JSON, MessagePack, or other safe formats.",
        "HIGH",
    ),
    "pickle.load": (
        Severity.CRITICAL, "Insecure Deserialization via pickle.load()",
        "pickle.load() can execute arbitrary code. Deserializing attacker-controlled data "
        "leads to Remote Code Execution.",
        "CWE-502", "A08:2021",
        "Use json.load() or safer serialization formats for untrusted data.",
        "HIGH",
    ),
    "marshal.loads": (
        Severity.CRITICAL, "Insecure Deserialization via marshal.loads()",
        "marshal can execute arbitrary code when loading attacker-controlled data.",
        "CWE-502", "A08:2021",
        "Avoid marshal for untrusted data. Use JSON instead.",
        "HIGH",
    ),
    "shelve.open": (
        Severity.HIGH, "Insecure Deserialization via shelve",
        "shelve uses pickle internally and is vulnerable to code execution from malicious shelf files.",
        "CWE-502", "A08:2021",
        "Do not use shelve with user-controlled file paths.",
        "MEDIUM",
    ),
    "yaml.load": (
        Severity.HIGH, "Unsafe YAML Deserialization via yaml.load()",
        "yaml.load() without a safe Loader can execute arbitrary Python code via YAML tags.",
        "CWE-502", "A08:2021",
        "Always use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).",
        "HIGH",
    ),
    "tempfile.mktemp": (
        Severity.MEDIUM, "Race Condition (TOCTOU) via tempfile.mktemp()",
        "mktemp() returns a path but does not create the file atomically, creating a "
        "Time-of-Check-Time-of-Use race condition that can be exploited.",
        "CWE-377", "A01:2021",
        "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile() which create files atomically.",
        "HIGH",
    ),
    "hashlib.md5": (
        Severity.MEDIUM, "Weak Hash Algorithm: MD5",
        "MD5 is cryptographically broken and should not be used for security-sensitive "
        "purposes such as password hashing, signatures, or integrity checks.",
        "CWE-327", "A02:2021",
        "Use SHA-256 or SHA-3 for general hashing. For passwords, use bcrypt, scrypt, or argon2.",
        "MEDIUM",
    ),
    "hashlib.sha1": (
        Severity.MEDIUM, "Weak Hash Algorithm: SHA-1",
        "SHA-1 is cryptographically weak. Collision attacks have been demonstrated. "
        "Do not use for security-sensitive purposes.",
        "CWE-327", "A02:2021",
        "Use SHA-256, SHA-384, or SHA-512 instead.",
        "MEDIUM",
    ),
    "Fernet": (
        Severity.INFO, "Cryptography: Fernet key should be stored securely",
        "Ensure the Fernet key is not hardcoded or stored in source code.",
        "CWE-321", "A02:2021",
        "Store encryption keys in environment variables or a secrets manager (e.g., AWS Secrets Manager).",
        "LOW",
    ),
}

# Subprocess-related — checked separately (need shell=True detection)
SUBPROCESS_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.Popen",
                    "subprocess.check_call", "subprocess.check_output"}


class _TaintVisitor(ast.NodeVisitor):
    """
    Simplified taint tracker.
    Tracks variables assigned from known user-input sources,
    then reports if those variables flow into dangerous sinks.
    """

    def __init__(self, file_path: str, lines: List[str]):
        self.file_path = file_path
        self.lines = lines
        self.tainted: Set[str] = set()
        self.findings: List[Finding] = []
        # Function call stack for local scope tracking (simplified)
        self._assign_map: Dict[str, ast.expr] = {}

    # ── Source detection ──────────────────────────────────────────────────────

    def _is_tainted_expr(self, node: ast.expr) -> bool:
        """Return True if this expression likely carries user-supplied data."""
        if isinstance(node, ast.Name) and node.id in self.tainted:
            return True
        if isinstance(node, ast.Call):
            # input() or raw_input()
            func = node.func
            if isinstance(func, ast.Name) and func.id in TAINT_SOURCE_CALLS:
                return True
            # request.GET.get(...), request.form.get(...)
            if isinstance(func, ast.Attribute):
                if isinstance(func.value, ast.Attribute):
                    obj = func.value
                    if isinstance(obj.value, ast.Name):
                        if (obj.value.id, obj.attr) in TAINT_SOURCE_ATTRS:
                            return True
                if isinstance(func.value, ast.Name):
                    if (func.value.id, func.attr) in TAINT_SOURCE_ATTRS:
                        return True
                # request.args.get(), request.form.get()
                if func.attr == "get" and isinstance(func.value, ast.Attribute):
                    inner = func.value
                    if isinstance(inner.value, ast.Name):
                        if (inner.value.id, inner.attr) in TAINT_SOURCE_ATTRS:
                            return True
        if isinstance(node, ast.Subscript):
            # sys.argv[1], os.environ[...]
            if isinstance(node.value, ast.Attribute):
                attr = node.value
                if isinstance(attr.value, ast.Name):
                    key = f"{attr.value.id}.{attr.attr}"
                    if key in TAINT_SOURCE_MODULES:
                        return True
            if isinstance(node.value, ast.Name) and node.value.id in self.tainted:
                return True
        # Binary ops / formatted strings propagate taint
        if isinstance(node, ast.BinOp) and (
            self._is_tainted_expr(node.left) or self._is_tainted_expr(node.right)
        ):
            return True
        if isinstance(node, ast.JoinedStr):
            return any(
                self._is_tainted_expr(v)
                for v in node.values
                if isinstance(v, ast.FormattedValue)
            )
        if isinstance(node, ast.FormattedValue):
            return self._is_tainted_expr(node.value)
        return False

    def visit_Assign(self, node: ast.Assign):
        if self._is_tainted_expr(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted.add(target.id)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value and self._is_tainted_expr(node.value):
            if isinstance(node.target, ast.Name):
                self.tainted.add(node.target.id)
        self.generic_visit(node)

    # ── Sink detection ────────────────────────────────────────────────────────

    def visit_Call(self, node: ast.Call):
        func_name = self._get_call_name(node)

        # ---------- SQL Injection ----------
        if func_name in {"execute", "executemany", "raw", "RawSQL", "cursor.execute"}:
            if node.args:
                arg = node.args[0]
                if self._is_tainted_expr(arg) or self._is_dynamic_string(arg):
                    self._add_finding(
                        node,
                        "PY-SQL-001",
                        "SQL Injection via Dynamic Query",
                        "A database query is constructed using user-controlled data. "
                        "This allows an attacker to manipulate the SQL query structure.",
                        Severity.CRITICAL,
                        "SQL Injection",
                        "CWE-89", "A03:2021",
                        "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id=%s', (user_id,)). "
                        "Never concatenate/format user input into SQL strings.",
                        confidence="HIGH",
                    )

        # ---------- Command Injection ----------
        if func_name in {"os.system", "os.popen", "commands.getoutput"}:
            if node.args and self._is_tainted_expr(node.args[0]):
                self._add_finding(
                    node, "PY-CMD-001",
                    "OS Command Injection (Tainted Input)",
                    "User-controlled data flows directly into a shell command execution function.",
                    Severity.CRITICAL, "Command Injection",
                    "CWE-78", "A03:2021",
                    "Use subprocess.run() with a list of arguments (not a string) and shell=False.",
                    confidence="HIGH",
                )

        # ---------- subprocess shell=True ----------
        if func_name in SUBPROCESS_FUNCS or "subprocess" in (func_name or ""):
            shell_kw = self._get_keyword(node, "shell")
            if shell_kw and isinstance(shell_kw.value, ast.Constant) and shell_kw.value.value is True:
                # Check if first arg is tainted
                if node.args and self._is_tainted_expr(node.args[0]):
                    self._add_finding(
                        node, "PY-CMD-002",
                        "Command Injection via subprocess(shell=True) with Tainted Input",
                        "subprocess is called with shell=True and a user-controlled command string. "
                        "This is equivalent to os.system() and allows command injection.",
                        Severity.CRITICAL, "Command Injection",
                        "CWE-78", "A03:2021",
                        "Pass a list of arguments instead of a string: subprocess.run(['cmd', arg1, arg2], shell=False).",
                        confidence="HIGH",
                    )
                else:
                    # shell=True alone is risky
                    self._add_finding(
                        node, "PY-CMD-003",
                        "subprocess Called with shell=True",
                        "Using shell=True with subprocess is dangerous as it passes the command "
                        "through the system shell, enabling shell injection if any part is user-controlled.",
                        Severity.HIGH, "Command Injection",
                        "CWE-78", "A03:2021",
                        "Use shell=False (the default) and pass arguments as a list.",
                        confidence="MEDIUM",
                    )

        # ---------- eval / exec with tainted input ----------
        if func_name == "eval" and node.args and self._is_tainted_expr(node.args[0]):
            self._add_finding(
                node, "PY-CODE-001",
                "Code Injection: eval() with User-Controlled Input",
                "User-controlled data flows into eval(). An attacker can execute arbitrary Python code.",
                Severity.CRITICAL, "Code Injection",
                "CWE-94", "A03:2021",
                "Remove eval() entirely or use ast.literal_eval() for safe literal parsing.",
                confidence="HIGH",
            )

        if func_name == "exec" and node.args and self._is_tainted_expr(node.args[0]):
            self._add_finding(
                node, "PY-CODE-002",
                "Code Injection: exec() with User-Controlled Input",
                "User-controlled data flows into exec(). An attacker can execute arbitrary Python code.",
                Severity.CRITICAL, "Code Injection",
                "CWE-94", "A03:2021",
                "Remove exec() entirely. Restructure the code to avoid dynamic code execution.",
                confidence="HIGH",
            )

        # ---------- open() with tainted path (path traversal) ----------
        if func_name == "open" and node.args and self._is_tainted_expr(node.args[0]):
            self._add_finding(
                node, "PY-PATH-001",
                "Path Traversal: open() with User-Controlled Path",
                "A file is opened using a user-controlled path. An attacker can supply '../../../etc/passwd' "
                "to read arbitrary files on the server.",
                Severity.HIGH, "Path Traversal",
                "CWE-22", "A03:2021",
                "Validate and sanitize file paths. Use os.path.realpath() and verify the result starts "
                "with the expected base directory. Consider using pathlib.Path.resolve().",
                confidence="HIGH",
            )

        # ---------- yaml.load without SafeLoader ----------
        if func_name in {"yaml.load", "yaml.load_all"}:
            loader_kw = self._get_keyword(node, "Loader")
            if loader_kw is None:
                self._add_finding(
                    node, "PY-YAML-001",
                    "Unsafe YAML Deserialization",
                    "yaml.load() without specifying Loader=yaml.SafeLoader can execute arbitrary Python "
                    "objects embedded in YAML input.",
                    Severity.HIGH, "Insecure Deserialization",
                    "CWE-502", "A08:2021",
                    "Replace with yaml.safe_load() or explicitly pass Loader=yaml.SafeLoader.",
                    confidence="HIGH",
                )

        # ---------- hashlib weak algorithms ----------
        if func_name in {"hashlib.md5", "hashlib.sha1"}:
            algo = func_name.split(".")[1].upper()
            self._add_finding(
                node, f"PY-CRYPTO-{algo}",
                f"Weak Hash Algorithm: {algo}",
                f"{algo} is cryptographically broken. Collisions can be crafted by attackers. "
                f"Do not use for passwords, MACs, or security-sensitive integrity checks.",
                Severity.MEDIUM, "Cryptographic Failure",
                "CWE-327", "A02:2021",
                f"Use hashlib.sha256() or hashlib.sha3_256() instead of {algo}. "
                f"For password hashing, use bcrypt or argon2-cffi.",
                confidence="MEDIUM",
            )

        # ---------- ssl.CERT_NONE / verify=False ----------
        if func_name in {"ssl.create_default_context", "ssl._create_unverified_context",
                         "ssl._create_default_https_context"}:
            if "unverified" in func_name:
                self._add_finding(
                    node, "PY-TLS-001",
                    "TLS Certificate Verification Disabled",
                    "ssl._create_unverified_context() disables certificate verification, making the "
                    "connection vulnerable to Man-in-the-Middle (MitM) attacks.",
                    Severity.HIGH, "Cryptographic Failure",
                    "CWE-295", "A02:2021",
                    "Use ssl.create_default_context() which verifies certificates by default. "
                    "Never disable certificate verification in production.",
                    confidence="HIGH",
                )

        # ---------- verify=False in requests ----------
        if func_name in {"requests.get", "requests.post", "requests.put", "requests.delete",
                         "requests.patch", "requests.request", "requests.Session"}:
            verify_kw = self._get_keyword(node, "verify")
            if verify_kw and isinstance(verify_kw.value, ast.Constant) and verify_kw.value.value is False:
                self._add_finding(
                    node, "PY-TLS-002",
                    "TLS Certificate Verification Disabled (requests verify=False)",
                    "Setting verify=False in requests disables SSL/TLS certificate validation. "
                    "This allows MITM attacks where an attacker can intercept encrypted traffic.",
                    Severity.HIGH, "Cryptographic Failure",
                    "CWE-295", "A02:2021",
                    "Remove verify=False. If using a private CA, pass verify='/path/to/ca-bundle.crt'.",
                    confidence="HIGH",
                )

        # ---------- pickle ----------
        if func_name in {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load"}:
            self._add_finding(
                node, "PY-DESER-001",
                "Insecure Deserialization via pickle",
                "pickle.load/loads() can execute arbitrary Python code embedded in the data. "
                "Deserializing untrusted input with pickle is a critical vulnerability.",
                Severity.CRITICAL, "Insecure Deserialization",
                "CWE-502", "A08:2021",
                "Never deserialize untrusted data using pickle. Use JSON, MessagePack, or "
                "similar safe serialization formats.",
                confidence="HIGH",
            )

        # ---------- marshal ----------
        if func_name in {"marshal.loads", "marshal.load"}:
            self._add_finding(
                node, "PY-DESER-002",
                "Insecure Deserialization via marshal",
                "marshal can execute arbitrary code and is not designed for untrusted data.",
                Severity.CRITICAL, "Insecure Deserialization",
                "CWE-502", "A08:2021",
                "Use JSON or another safe format for data interchange.",
                confidence="HIGH",
            )

        # ---------- tempfile.mktemp ----------
        if func_name == "tempfile.mktemp":
            self._add_finding(
                node, "PY-RACE-001",
                "Race Condition (TOCTOU) via tempfile.mktemp()",
                "mktemp() returns a name but doesn't atomically create the file. Between the call "
                "and file creation, an attacker can create a symlink at that path.",
                Severity.MEDIUM, "Race Condition",
                "CWE-377", "A01:2021",
                "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile() instead.",
                confidence="HIGH",
            )

        # ---------- General dangerous functions (from table) ----------
        if func_name in DANGEROUS_CALLS and func_name not in {
            "hashlib.md5", "hashlib.sha1", "yaml.load", "os.system",
            "os.popen", "eval", "exec", "pickle.loads", "pickle.load",
            "marshal.loads", "marshal.load", "tempfile.mktemp",
        }:
            info = DANGEROUS_CALLS[func_name]
            self._add_finding(
                node, f"PY-DANGER-{func_name.replace('.', '-').upper()}",
                info[1], info[2], info[0],
                "Dangerous Function", info[3], info[4],
                info[5], confidence=info[6],
            )

        self.generic_visit(node)

    # ── Assign analysis (hardcoded secrets, debug flags) ─────────────────────

    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name):
                name_upper = target.id.upper()

                # DEBUG = True
                if name_upper == "DEBUG" and isinstance(node.value, ast.Constant):
                    if node.value.value is True:
                        self._add_finding(
                            node, "PY-CONFIG-DEBUG",
                            "Debug Mode Enabled",
                            "DEBUG=True exposes stack traces, internal paths, and sensitive information "
                            "to end users. Never enable debug mode in production.",
                            Severity.HIGH, "Security Misconfiguration",
                            "CWE-489", "A05:2021",
                            "Set DEBUG=False in production. Use environment variables: "
                            "DEBUG = os.environ.get('DEBUG', 'False') == 'True'",
                            confidence="HIGH",
                        )

                # Hardcoded SECRET_KEY / PASSWORD / API_KEY / TOKEN
                if any(kw in name_upper for kw in (
                    "SECRET_KEY", "PASSWORD", "API_KEY", "API_SECRET",
                    "ACCESS_TOKEN", "AUTH_TOKEN", "DB_PASSWORD", "PRIVATE_KEY",
                )):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        val = node.value.value
                        if len(val) > 5 and val not in ("", "changeme", "your-secret-here", "xxx"):
                            self._add_finding(
                                node, "PY-SECRET-HARDCODED",
                                f"Hardcoded Secret: {target.id}",
                                f"A sensitive value is hardcoded in the source code as '{target.id}'. "
                                f"Anyone with access to the source code or repository can extract this secret.",
                                Severity.CRITICAL, "Sensitive Data Exposure",
                                "CWE-798", "A02:2021",
                                "Move secrets to environment variables or a secrets manager. "
                                "Use os.environ.get('SECRET_KEY') or python-decouple.",
                                confidence="HIGH",
                            )

                # ALLOWED_HOSTS = ['*'] or CORS wildcard
                if name_upper in {"ALLOWED_HOSTS", "CORS_ORIGIN_WHITELIST", "CORS_ALLOWED_ORIGINS"}:
                    if isinstance(node.value, ast.List):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and elt.value == "*":
                                self._add_finding(
                                    node, "PY-CONFIG-ALLOWEDHOSTS",
                                    f"{target.id} = ['*'] — Wildcard Host Allowed",
                                    "Allowing all hosts/origins disables host header validation "
                                    "and opens the application to Host Header Injection and SSRF.",
                                    Severity.MEDIUM, "Security Misconfiguration",
                                    "CWE-183", "A05:2021",
                                    "Restrict ALLOWED_HOSTS to specific domain names for your application.",
                                    confidence="HIGH",
                                )

        # Call taint tracking for assignment targets
        if self._is_tainted_expr(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted.add(target.id)

        self.generic_visit(node)

    # ── Flask-specific: app.run(debug=True) ───────────────────────────────────

    def visit_Expr(self, node: ast.Expr):
        if isinstance(node.value, ast.Call):
            call = node.value
            func = call.func
            if isinstance(func, ast.Attribute) and func.attr == "run":
                debug_kw = self._get_keyword(call, "debug")
                if debug_kw and isinstance(debug_kw.value, ast.Constant) and debug_kw.value.value is True:
                    self._add_finding(
                        node, "PY-CONFIG-FLASK-DEBUG",
                        "Flask app.run(debug=True) – Debug Mode in Production",
                        "Running Flask with debug=True enables the interactive debugger, which allows "
                        "execution of arbitrary Python code via the browser if the PIN is known or bypassed.",
                        Severity.CRITICAL, "Security Misconfiguration",
                        "CWE-94", "A05:2021",
                        "Set debug=False and never run the Flask development server in production. "
                        "Use a production WSGI server like gunicorn or uWSGI.",
                        confidence="HIGH",
                    )
        self.generic_visit(node)

    # ── Assert for security checks ────────────────────────────────────────────

    def visit_Assert(self, node: ast.Assert):
        # Assert is stripped when running with -O (optimize flag)
        # This is a common mistake when using assert for authentication checks
        if isinstance(node.test, ast.Compare):
            # Look for patterns like: assert user.is_authenticated
            self._add_finding(
                node, "PY-AUTH-ASSERT",
                "Security Check via assert Statement",
                "Python's assert statement is removed at runtime when the -O (optimize) flag is used. "
                "Using assert for authentication or authorization checks can be bypassed.",
                Severity.MEDIUM, "Broken Access Control",
                "CWE-617", "A01:2021",
                "Replace assert for security checks with explicit if statements that raise proper exceptions.",
                confidence="LOW",
            )
        self.generic_visit(node)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _get_call_name(self, node: ast.Call) -> Optional[str]:
        """Return a dotted name for the called function."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            val = node.func.value
            if isinstance(val, ast.Name):
                return f"{val.id}.{node.func.attr}"
            if isinstance(val, ast.Attribute):
                if isinstance(val.value, ast.Name):
                    return f"{val.value.id}.{val.attr}.{node.func.attr}"
        return None

    def _get_keyword(self, node: ast.Call, name: str) -> Optional[ast.keyword]:
        for kw in node.keywords:
            if kw.arg == name:
                return kw
        return None

    def _is_dynamic_string(self, node: ast.expr) -> bool:
        """True if node is a f-string, %-format, or + concatenation (not a bare literal)."""
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
            return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                return True
        return False

    def _code_line(self, lineno: int) -> str:
        if 0 < lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def _add_finding(
        self,
        node: ast.AST,
        rule_id: str,
        title: str,
        description: str,
        severity: Severity,
        category: str,
        cwe_id: str,
        owasp: str,
        remediation: str,
        confidence: str = "MEDIUM",
    ):
        lineno = getattr(node, "lineno", 0)
        snippet = self._code_line(lineno)
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                description=description,
                severity=severity,
                file_path=self.file_path,
                line_number=lineno,
                code_snippet=snippet,
                remediation=remediation,
                category=category,
                cwe_id=cwe_id,
                owasp_category=owasp,
                confidence=confidence,
                analyzer="python_ast",
            )
        )


class PythonAnalyzer:
    """Entry point for Python AST analysis."""

    def analyze(self, file_path: str, source: str) -> List[Finding]:
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError:
            return []

        lines = source.splitlines()
        visitor = _TaintVisitor(file_path, lines)
        visitor.visit(tree)
        return visitor.findings
