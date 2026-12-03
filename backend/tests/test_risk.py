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


def test_points_add_up():
    findings = [make(Severity.HIGH), make(Severity.MEDIUM)]
    assert risk_score(findings) == 14


def test_secrets_count_extra():
    assert risk_score([make(Severity.HIGH, FindingType.SECRET)]) == 15


def test_score_is_capped_at_100():
    assert risk_score([make(Severity.CRITICAL)] * 10) == 100


def test_labels():
    assert risk_label(5) == "Low"
    assert risk_label(30) == "Medium"
    assert risk_label(60) == "High"
    assert risk_label(90) == "Critical"

def test_label_never_below_worst_finding():
    findings = [make(Severity.HIGH)]
    assert risk_label(risk_score(findings), findings) == "High"
    critical = [make(Severity.CRITICAL)]
    assert risk_label(risk_score(critical), critical) == "Critical"