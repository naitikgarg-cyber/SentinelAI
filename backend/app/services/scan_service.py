from pathlib import Path
from typing import Callable

from pydantic import BaseModel

from app.models import Finding, Severity
from app.scanners.gitleaks_scanner import ScannerError, run_gitleaks
from app.scanners.osv_scanner import run_osv
from app.scanners.semgrep_scanner import run_semgrep
from app.services.cloner import clone_repo, delete_folder

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

DEFAULT_SCANNERS: dict[str, Callable[[Path], list[Finding]]] = {
    "gitleaks": run_gitleaks,
    "semgrep": run_semgrep,
    "osv": run_osv,
}


class ScanResult(BaseModel):
    findings: list[Finding]
    errors: dict[str, str]


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    unique = []
    for f in findings:
        key = (f.tool, f.rule_id, f.file_path, f.line_number)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER[f.severity], f.file_path, f.line_number or 0),
    )


def scan_path(path: Path, scanners=None) -> ScanResult:
    scanners = scanners or DEFAULT_SCANNERS
    findings: list[Finding] = []
    errors: dict[str, str] = {}
    for name, run in scanners.items():
        try:
            findings += run(path)
        except ScannerError as e:
            errors[name] = str(e)
    return ScanResult(findings=sort_findings(dedupe(findings)), errors=errors)


def scan_repo(url: str, scanners=None) -> ScanResult:
    path = clone_repo(url)
    try:
        return scan_path(path, scanners)
    finally:
        delete_folder(path)