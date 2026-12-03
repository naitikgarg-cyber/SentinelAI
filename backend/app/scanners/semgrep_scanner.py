import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.models import Finding, FindingType, Severity
from app.scanners.gitleaks_scanner import ScannerError

SEMGREP_TIMEOUT_SECONDS = 300
RULES_FILE = Path(__file__).resolve().parents[2] / "rules" / "dangerous-calls.yml"

SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


def find_semgrep() -> str | None:
    from_env = os.environ.get("SEMGREP_PATH")
    if from_env and Path(from_env).exists():
        return from_env
    on_path = shutil.which("semgrep")
    if on_path:
        return on_path
    fallback = Path.home() / "semgrep-env" / "Scripts" / "semgrep.exe"
    if fallback.exists():
        return str(fallback)
    return None


def parse_semgrep_report(data: dict, root: Path) -> list[Finding]:
    findings = []
    for item in data.get("results", []):
        file_path = item.get("path", "")
        try:
            file_path = Path(file_path).relative_to(root).as_posix()
        except ValueError:
            file_path = Path(file_path).as_posix()
        extra = item.get("extra", {})
        rule_id = item.get("check_id", "unknown")
        line = item.get("start", {}).get("line")
        findings.append(
            Finding(
                id=f"semgrep-{rule_id}-{file_path}-{line}",
                type=FindingType.CODE,
                severity=SEVERITY_MAP.get(extra.get("severity"), Severity.MEDIUM),
                title=rule_id.split(".")[-1].replace("-", " ").capitalize(),
                description=extra.get("message", "Insecure code pattern found."),
                file_path=file_path,
                line_number=line,
                tool="semgrep",
                rule_id=rule_id,
            )
        )
    return findings


def run_semgrep(repo_path: Path) -> list[Finding]:
    semgrep = find_semgrep()
    if semgrep is None:
        raise ScannerError("Semgrep was not found. Set SEMGREP_PATH or install it.")
    if not RULES_FILE.exists():
        raise ScannerError(f"Rules file missing: {RULES_FILE}")

    root = repo_path.resolve()
    env = {**os.environ, "PYTHONUTF8": "1"}
    with tempfile.TemporaryDirectory(prefix="sentinelai_report_") as report_dir:
        report = Path(report_dir) / "semgrep.json"
        try:
            subprocess.run(
                [
                    semgrep, "scan",
                    "--config", str(RULES_FILE),
                    "--metrics", "off",
                    "--disable-version-check",
                    "--quiet",
                    "--json", "-o", str(report),
                    ".",
                ],
                cwd=root,
                env=env,
                check=True,
                capture_output=True,
                text=True,
                timeout=SEMGREP_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            raise ScannerError("Semgrep took too long and was cancelled.")
        except subprocess.CalledProcessError as e:
            raise ScannerError(f"Semgrep failed: {e.stderr.strip()}")

        if not report.exists():
            return []
        data = json.loads(report.read_text(encoding="utf-8") or "{}")

    return parse_semgrep_report(data, root)