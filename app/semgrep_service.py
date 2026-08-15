import json
import os
import subprocess
import tempfile


def normalize_severity(severity):
    severity = severity.upper()

    if severity in {"ERROR", "WARNING"}:
        return "HIGH"
    elif severity == "INFO":
        return "LOW"

    return "MEDIUM"


def run_semgrep(code):
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".py",
        delete=False,
        encoding="utf-8"
    ) as file:
        file.write(code)
        file_path = file.name

    try:
        result = subprocess.run(
    [
        "semgrep",
        "scan",
        "--config",
        "auto",
        "--json",
        file_path
    ],
    capture_output=True,
    text=True,
    encoding="utf-8",
    errors="replace"
)
       

        if not result.stdout:
            return []

        data = json.loads(result.stdout)

        findings = []

        for finding in data.get("results", []):
            raw_severity = finding.get("extra", {}).get(
                "severity",
                "MEDIUM"
            )

            findings.append({
                "type": "Semgrep Finding",
                "severity": normalize_severity(raw_severity),
                "line": finding.get("start", {}).get("line"),
                "message": finding.get("extra", {}).get("message", ""),
                "rule": finding.get("check_id", "")
            })

        return findings

    finally:
        if os.path.exists(file_path):
            os.remove(file_path)