import ast


SENSITIVE_NAMES = {
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "token",
}


def check_hardcoded_secret(node):
    issues = []

    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name):
                name = target.id.lower()

                if name in SENSITIVE_NAMES and isinstance(node.value, ast.Constant):
                    if isinstance(node.value.value, str):
                        issues.append({
                            "type": "Hardcoded Secret",
                            "severity": "HIGH",
                            "line": node.lineno,
                            "message": f"Possible hardcoded secret found in '{target.id}'.",
                            "recommendation": "Store secrets in environment variables."
                        })

    return issues


def check_dangerous_eval(node):
    issues = []

    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "eval":
            issues.append({
                "type": "Dangerous Function",
                "severity": "HIGH",
                "line": node.lineno,
                "message": "Use of eval() can execute arbitrary Python code.",
                "recommendation": "Avoid eval(). Use safer parsing or explicit logic."
            })

    return issues


def check_dangerous_exec(node):
    issues = []

    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "exec":
            issues.append({
                "type": "Dangerous Function",
                "severity": "HIGH",
                "line": node.lineno,
                "message": "Use of exec() can execute arbitrary Python code.",
                "recommendation": "Avoid exec(). Use explicit program logic instead."
            })

    return issues


def check_os_system(node):
    issues = []

    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "os"
            and node.func.attr == "system"
        ):
            issues.append({
                "type": "Command Injection Risk",
                "severity": "HIGH",
                "line": node.lineno,
                "message": "os.system() can execute operating-system commands.",
                "recommendation": "Avoid os.system(). Use safer APIs and validate command arguments."
            })

    return issues


def check_dangerous_subprocess(node):
    issues = []

    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
        ):
            if node.func.attr in {
                "run",
                "Popen",
                "call",
                "check_call",
                "check_output",
            }:
                issues.append({
                    "type": "Dangerous Subprocess",
                    "severity": "HIGH",
                    "line": node.lineno,
                    "message": f"Use of subprocess.{node.func.attr}() may execute system commands.",
                    "recommendation": "Validate inputs carefully and avoid passing untrusted input to shell commands."
                })

    return issues


def check_weak_crypto(node):
    issues = []

    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "hashlib"
            and node.func.attr in {"md5", "sha1"}
        ):
            issues.append({
                "type": "Weak Cryptography",
                "severity": "MEDIUM",
                "line": node.lineno,
                "message": f"Use of hashlib.{node.func.attr}() is considered weak for security-sensitive hashing.",
                "recommendation": "Use SHA-256 or a stronger modern cryptographic algorithm where appropriate."
            })

    return issues


def check_unsafe_pickle(node):
    issues = []

    if isinstance(node, ast.Call):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "pickle"
            and node.func.attr in {"load", "loads"}
        ):
            issues.append({
                "type": "Unsafe Deserialization",
                "severity": "HIGH",
                "line": node.lineno,
                "message": "pickle.load()/pickle.loads() can execute malicious code when processing untrusted data.",
                "recommendation": "Avoid deserializing untrusted pickle data. Use a safer data format such as JSON."
            })

    return issues


def check_sql_injection(node):
    issues = []

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        if (
            isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
            and "select" in node.left.value.lower()
            and isinstance(node.right, ast.Name)
        ):
            issues.append({
                "type": "Possible SQL Injection",
                "severity": "HIGH",
                "line": node.lineno,
                "message": "SQL query is being constructed using string concatenation.",
                "recommendation": "Use parameterized SQL queries instead of string concatenation."
            })

    return issues