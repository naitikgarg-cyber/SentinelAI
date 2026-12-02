from app.models import FindingType, Severity
from app.scanners.osv_scanner import (
    build_findings,
    collect_packages,
    parse_package_lock,
    parse_requirements,
)


def test_parse_requirements_reads_pinned_lines(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("flask==0.12\n# comment\nrequests>=2.0\nPyYAML==5.1\n")
    assert parse_requirements(req) == [
        ("PyPI", "flask", "0.12"),
        ("PyPI", "PyYAML", "5.1"),
    ]


def test_parse_package_lock_reads_packages(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        '{"packages": {"": {}, "node_modules/lodash": {"version": "4.17.4"}}}'
    )
    assert parse_package_lock(lock) == [("npm", "lodash", "4.17.4")]


def test_collect_packages_records_source_file(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12\n")
    assert collect_packages(tmp_path) == [
        ("PyPI", "flask", "0.12", "requirements.txt")
    ]


def test_build_findings_converts_vulns():
    packages = [("PyPI", "flask", "0.12", "requirements.txt")]
    results = [{"vulns": [{"id": "GHSA-test"}]}]
    details = {
        "GHSA-test": {
            "summary": "Bad bug",
            "database_specific": {"severity": "HIGH"},
        }
    }
    findings = build_findings(packages, results, details)
    assert len(findings) == 1
    f = findings[0]
    assert f.type == FindingType.DEPENDENCY
    assert f.severity == Severity.HIGH
    assert f.file_path == "requirements.txt"
    assert f.line_number is None
    assert f.tool == "osv"