import json
import re
from pathlib import Path

import httpx

from app.models import Finding, FindingType, Severity
from app.scanners.gitleaks_scanner import ScannerError

OSV_QUERY_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
OSV_TIMEOUT_SECONDS = 30
MAX_PACKAGES = 300

REQ_LINE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)")


def parse_requirements(path: Path) -> list[tuple[str, str, str]]:
    """Return (ecosystem, name, version) for pinned lines like flask==2.0.1."""
    packages = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        match = REQ_LINE.match(line.strip())
        if match:
            packages.append(("PyPI", match.group(1), match.group(2)))
    return packages


def parse_package_lock(path: Path) -> list[tuple[str, str, str]]:
    """Return (ecosystem, name, version) from an npm package-lock.json."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return []
    packages = []
    for key, info in data.get("packages", {}).items():
        if not key.startswith("node_modules/") or "version" not in info:
            continue
        name = key.split("node_modules/")[-1]
        packages.append(("npm", name, info["version"]))
    return packages


def collect_packages(repo_path: Path) -> list[tuple[str, str, str, str]]:
    """Return (ecosystem, name, version, source_file) for supported files."""
    found = []
    for req in repo_path.rglob("requirements.txt"):
        if "node_modules" in req.parts:
            continue
        rel = str(req.relative_to(repo_path))
        found += [(*p, rel) for p in parse_requirements(req)]
    for lock in repo_path.rglob("package-lock.json"):
        if "node_modules" in lock.parts:
            continue
        rel = str(lock.relative_to(repo_path))
        found += [(*p, rel) for p in parse_package_lock(lock)]
    return found[:MAX_PACKAGES]


def severity_from_vuln(vuln: dict) -> Severity:
    label = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    return {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MODERATE": Severity.MEDIUM,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }.get(label, Severity.MEDIUM)


def build_findings(packages: list, results: list, details: dict) -> list[Finding]:
    findings = []
    for pkg, result in zip(packages, results):
        ecosystem, name, version, source = pkg
        for vuln in result.get("vulns", []):
            vid = vuln["id"]
            info = details.get(vid, {})
            findings.append(
                Finding(
                    id=f"osv-{vid}-{name}-{version}",
                    type=FindingType.DEPENDENCY,
                    severity=severity_from_vuln(info),
                    title=f"Vulnerable dependency: {name} {version}",
                    description=info.get("summary") or f"Known vulnerability {vid}.",
                    file_path=source,
                    line_number=None,
                    tool="osv",
                    rule_id=vid,
                )
            )
    return findings


def run_osv(repo_path: Path) -> list[Finding]:
    packages = collect_packages(repo_path.resolve())
    if not packages:
        return []

    queries = [
        {"package": {"name": n, "ecosystem": e}, "version": v}
        for e, n, v, _ in packages
    ]
    try:
        with httpx.Client(timeout=OSV_TIMEOUT_SECONDS) as client:
            resp = client.post(OSV_QUERY_URL, json={"queries": queries})
            resp.raise_for_status()
            results = resp.json().get("results", [])

            ids = {v["id"] for r in results for v in r.get("vulns", [])}
            details = {}
            for vid in list(ids)[:100]:
                r = client.get(OSV_VULN_URL.format(id=vid))
                if r.status_code == 200:
                    details[vid] = r.json()
    except httpx.HTTPError as e:
        raise ScannerError(f"OSV request failed: {e}")

    return build_findings(packages, results, details)