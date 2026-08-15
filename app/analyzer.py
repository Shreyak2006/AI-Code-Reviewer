import ast
import re

from app.services.ai_service import explain_finding

from app.rules import (
    check_hardcoded_secret,
    check_dangerous_eval,
    check_dangerous_exec,
    check_os_system,
    check_dangerous_subprocess,
    check_weak_crypto,
    check_unsafe_pickle,
    check_sql_injection,
)

from app.semgrep_service import run_semgrep


def get_issue_key(issue):
    line = issue.get("line")
    issue_type = issue.get("type", "").lower()
    message = issue.get("message", "").lower()
    rule = issue.get("rule", "").lower()

    text = f"{issue_type} {message} {rule}"

    if re.search(r"\beval\s*\(", text):
        return (line, "eval")

    if re.search(r"\bexec\s*\(", text):
        return (line, "exec")

    if "subprocess" in text:
        return (line, "subprocess")

    if "pickle" in text:
        return (line, "pickle")

    if "sql injection" in text:
        return (line, "sql")

    if "hardcoded secret" in text:
        return (line, "secret")

    if "os.system" in text or "command injection" in text:
        return (line, "os.system")

    if (
        "weak cryptography" in text
        or "md5" in text
        or "sha1" in text
    ):
        return (line, "weak_crypto")

    return (line, issue_type)


def deduplicate_issues(issues):
    unique_issues = []
    seen = set()

    for issue in issues:
        key = get_issue_key(issue)

        if key not in seen:
            seen.add(key)
            unique_issues.append(issue)

    return unique_issues


def analyze_code(code):
    # -----------------------------
    # Parse Python code
    # -----------------------------
    try:
        tree = ast.parse(code)

    except SyntaxError as error:
        return {
            "success": False,
            "error": "Invalid Python code",
            "line": error.lineno,
            "details": error.msg,
            "issues": []
        }

    issues = []

    # -----------------------------
    # AST security rules
    # -----------------------------
    for node in ast.walk(tree):
        issues.extend(check_hardcoded_secret(node))
        issues.extend(check_dangerous_eval(node))
        issues.extend(check_dangerous_exec(node))
        issues.extend(check_os_system(node))
        issues.extend(check_dangerous_subprocess(node))
        issues.extend(check_weak_crypto(node))
        issues.extend(check_unsafe_pickle(node))
        issues.extend(check_sql_injection(node))

    # -----------------------------
    # Semgrep security rules
    # -----------------------------
    try:
        issues.extend(run_semgrep(code))
    except Exception:
        # Analyzer should continue even if Semgrep is unavailable.
        pass

    # -----------------------------
    # Remove duplicate findings
    # -----------------------------
    issues = deduplicate_issues(issues)

    # -----------------------------
    # Generate AI explanations
    # -----------------------------
    for issue in issues:
        ai_result = explain_finding(issue)

        if ai_result.get("success"):
            issue["ai_explanation"] = ai_result.get("explanation")
            issue["ai_status"] = "available"
        else:
            issue["ai_explanation"] = None
            issue["ai_status"] = "unavailable"

    # -----------------------------
    # Summary
    # -----------------------------
    summary = {
        "total": len(issues),

        "high": sum(
            1
            for issue in issues
            if issue.get("severity", "").upper() == "HIGH"
        ),

        "medium": sum(
            1
            for issue in issues
            if issue.get("severity", "").upper() == "MEDIUM"
        ),

        "low": sum(
            1
            for issue in issues
            if issue.get("severity", "").upper() == "LOW"
        ),
    }

    # -----------------------------
    # Risk level
    # -----------------------------
    if summary["high"] > 0:
        risk_level = "HIGH RISK"

    elif summary["medium"] > 0:
        risk_level = "MEDIUM RISK"

    else:
        risk_level = "LOW RISK"

    # -----------------------------
    # Security score
    # -----------------------------
    security_score = (
        100
        - (summary["high"] * 20)
        - (summary["medium"] * 10)
        - (summary["low"] * 5)
    )

    security_score = max(0, min(100, security_score))

    # -----------------------------
    # Code statistics
    # -----------------------------
    functions = len([
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
    ])

    classes = len([
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef)
    ])

    imports = len([
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
    ])

    # -----------------------------
    # Final result
    # -----------------------------
    return {
        "success": True,
        "functions": functions,
        "classes": classes,
        "imports": imports,
        "security_rules": 8,
        "risk_level": risk_level,
        "security_score": security_score,
        "summary": summary,
        "issues": issues
    }
