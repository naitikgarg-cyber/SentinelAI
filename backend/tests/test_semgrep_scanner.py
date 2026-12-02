import pytest

from app.models import FindingType, Severity
from app.scanners.semgrep_scanner import (
    find_semgrep,
    parse_semgrep_report,
    run_semgrep,
)


def test_parse_converts_report_to_findings(tmp_path):
    data = {
        "results": [
            {
                "check_id": "os-system-call",
                "path": str(tmp_path / "bad.py"),
                "start": {"line": 4},
                "extra": {"message": "Danger", "severity": "ERROR"},
            }
        ]
    }
    findings = parse_semgrep_report(data, tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.type == FindingType.CODE
    assert f.severity == Severity.HIGH
    assert f.file_path == "bad.py"
    assert f.line_number == 4
    assert f.tool == "semgrep"


def test_parse_empty_report_gives_no_findings(tmp_path):
    assert parse_semgrep_report({"results": []}, tmp_path) == []


@pytest.mark.skipif(find_semgrep() is None, reason="semgrep not installed")
def test_real_semgrep_finds_dangerous_calls(tmp_path):
    (tmp_path / "bad.py").write_text(
        "import os\nuser_input = input()\neval(user_input)\nos.system('ls ' + user_input)\n"
    )
    findings = run_semgrep(tmp_path)
    assert len(findings) >= 2
    assert all(f.file_path == "bad.py" for f in findings)
    assert {f.line_number for f in findings} >= {3, 4}