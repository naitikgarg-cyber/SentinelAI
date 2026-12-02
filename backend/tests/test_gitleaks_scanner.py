import shutil

import pytest

from app.models import FindingType, Severity
from app.scanners.gitleaks_scanner import parse_gitleaks_report, run_gitleaks


def test_parse_converts_report_to_findings(tmp_path):
    items = [
        {
            "RuleID": "github-pat",
            "Description": "GitHub Personal Access Token",
            "StartLine": 12,
            "File": str(tmp_path / "config.py"),
            "Fingerprint": "abc123",
        }
    ]
    findings = parse_gitleaks_report(items, tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.type == FindingType.SECRET
    assert f.severity == Severity.HIGH
    assert f.file_path == "config.py"
    assert f.line_number == 12
    assert f.rule_id == "github-pat"
    assert f.tool == "gitleaks"


def test_parse_empty_report_gives_no_findings(tmp_path):
    assert parse_gitleaks_report([], tmp_path) == []


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_real_gitleaks_finds_fake_token(tmp_path):
    (tmp_path / "config.py").write_text(
        'GITHUB_TOKEN = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC2eF4hJ6"\n'
    )
    findings = run_gitleaks(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "github-pat"
    assert findings[0].file_path == "config.py"
    assert findings[0].line_number == 1