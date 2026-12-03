from app.models import Finding, FindingType, Severity
from app.services.remediation import (
    CODE_DEFAULT,
    DEPENDENCY_DEFAULT,
    SECRET_DEFAULT,
    guidance_for,
)


def make(type_, rule_id):
    return Finding(
        id="x",
        type=type_,
        severity=Severity.HIGH,
        title="x",
        description="x",
        file_path="a.py",
        tool="t",
        rule_id=rule_id,
    )


def test_known_rule_gets_specific_guide():
    g = guidance_for(make(FindingType.CODE, "os-system-call"))
    assert "subprocess" in g.fix


def test_semgrep_prefixed_rule_id_is_matched():
    g = guidance_for(make(FindingType.CODE, "rules.dangerous-eval-exec"))
    assert "eval" in g.meaning


def test_unknown_rules_fall_back_by_type():
    assert guidance_for(make(FindingType.SECRET, "nope")) == SECRET_DEFAULT
    assert guidance_for(make(FindingType.DEPENDENCY, "GHSA-1")) == DEPENDENCY_DEFAULT
    assert guidance_for(make(FindingType.CODE, None)) == CODE_DEFAULT