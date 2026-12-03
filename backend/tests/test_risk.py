from app.models import Finding, FindingType, Severity
from app.services.risk import risk_label, risk_score


def make(severity, type_=FindingType.CODE):
    return Finding(
        id="x",
        type=type_,
        severity=severity,
        title="x",
        description="x",
        file_path="a.py",
        tool="t",
    )


def test_no_findings_is_zero():
    assert risk_score([]) == 0
    assert risk_label(0) == "Clean"


def test_one_high_finding_scores_at_least_50():
    findings = [make(Severity.HIGH)]
    assert risk_score(findings) == 50
    assert risk_label(50) == "High"


def test_one_critical_finding_is_critical():
    findings = [make(Severity.CRITICAL)]
    assert risk_score(findings) >= 80
    assert risk_label(risk_score(findings)) == "Critical"


def test_one_medium_finding_is_medium():
    findings = [make(Severity.MEDIUM)]
    assert risk_score(findings) == 20
    assert risk_label(20) == "Medium"


def test_more_findings_score_higher():
    one = risk_score([make(Severity.HIGH)])
    five = risk_score([make(Severity.HIGH)] * 5)
    assert five > one


def test_score_is_capped_at_100():
    assert risk_score([make(Severity.CRITICAL)] * 10) == 100

def test_many_highs_stay_in_high_band():
    score = risk_score([make(Severity.HIGH)] * 20)
    assert 50 < score <= 79
    assert risk_label(score) == "High"