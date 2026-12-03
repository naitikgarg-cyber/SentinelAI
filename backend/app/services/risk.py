from app.models import Finding, FindingType, Severity

SEVERITY_POINTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SECRET_MULTIPLIER = 1.5


def risk_score(findings: list[Finding]) -> int:
    total = 0.0
    for f in findings:
        points = SEVERITY_POINTS[f.severity]
        if f.type == FindingType.SECRET:
            points *= SECRET_MULTIPLIER
        total += points
    return min(100, round(total))


def risk_label(score: int) -> str:
    if score == 0:
        return "Clean"
    if score < 20:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 80:
        return "High"
    return "Critical"