import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.models import Finding, FindingType, Severity

GITLEAKS_TIMEOUT_SECONDS = 120


class ScannerError(Exception):
    pass


def parse_gitleaks_report(items: list[dict], root: Path) -> list[Finding]:
    findings = []
    for item in items:
        file_path = item.get("File", "")
        try:
            file_path = Path(file_path).relative_to(root).as_posix()
        except ValueError:
            file_path = Path(file_path).as_posix()
        rule_id = item.get("RuleID", "unknown")
        line = item.get("StartLine")
        findings.append(
            Finding(
                id=f"gitleaks-{rule_id}-{file_path}-{line}",
                type=FindingType.SECRET,
                severity=Severity.HIGH,
                title=f"Exposed secret: {rule_id}",
                description=item.get(
                    "Description", "A possible hardcoded secret was found."
                ),
                file_path=file_path,
                line_number=line,
                tool="gitleaks",
                rule_id=rule_id,
            )
        )
    return findings


def run_gitleaks(repo_path: Path) -> list[Finding]:
    if shutil.which("gitleaks") is None:
        raise ScannerError("Gitleaks is not installed or not on PATH.")

    root = repo_path.resolve()
    with tempfile.TemporaryDirectory(prefix="sentinelai_report_") as report_dir:
        report = Path(report_dir) / "gitleaks.json"
        try:
            subprocess.run(
                [
                    "gitleaks", "dir", str(root),
                    "--no-banner",
                    "--redact",
                    "--exit-code", "0",
                    "--report-format", "json",
                    "--report-path", str(report),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=GITLEAKS_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            raise ScannerError("Gitleaks took too long and was cancelled.")
        except subprocess.CalledProcessError as e:
            raise ScannerError(f"Gitleaks failed: {e.stderr.strip()}")

        if not report.exists():
            return []
        items = json.loads(report.read_text(encoding="utf-8") or "[]")

    return parse_gitleaks_report(items, root)