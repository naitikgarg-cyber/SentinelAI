from app.models import Finding, FindingType, Severity
from app.scanners.gitleaks_scanner import ScannerError
from app.services.scan_service import dedupe, scan_path, sort_findings


def make(severity, file="a.py", line=1, tool="t", rule="r"):
    return Finding(
        id=f"{tool}-{rule}-{file}-{line}",
        type=FindingType.CODE,
        severity=severity,
        title="x",
        description="x",
        file_path=file,
        line_number=line,
        tool=tool,
        rule_id=rule,
    )


def test_sort_puts_most_severe_first():
    result = sort_findings([make(Severity.LOW), make(Severity.CRITICAL), make(Severity.HIGH)])
    assert [f.severity for f in result] == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.LOW,
    ]


def test_dedupe_removes_identical_findings():
    assert len(dedupe([make(Severity.HIGH), make(Severity.HIGH)])) == 1


def test_failing_scanner_does_not_stop_others(tmp_path):
    def broken(_path):
        raise ScannerError("boom")

    def working(_path):
        return [make(Severity.HIGH)]

    result = scan_path(tmp_path, {"broken": broken, "working": working})
    assert len(result.findings) == 1
    assert result.errors == {"broken": "boom"}