from app.models import Finding, FindingType, Severity

SEVERITY_POINTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

# Lowest and highest score a scan can have, based on its worst finding.
SEVERITY_MIN_SCORE = {
    Severity.CRITICAL: 80,
    Severity.HIGH: 50,
    Severity.MEDIUM: 20,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
SEVERITY_MAX_SCORE = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 79,
    Severity.MEDIUM: 49,
    Severity.LOW: 19,
    Severity.INFO: 0,
}

SECRET_MULTIPLIER = 1.5


def finding_points(f: Finding) -> float:
    points = SEVERITY_POINTS[f.severity]
    if f.type == FindingType.SECRET:
        points *= SECRET_MULTIPLIER
    return points


def risk_score(findings: list[Finding]) -> int:
    if not findings:
        return 0
    worst = max(findings, key=lambda f: SEVERITY_MIN_SCORE[f.severity])
    extra = sum(finding_points(f) for f in findings) - finding_points(worst)
    score = SEVERITY_MIN_SCORE[worst.severity] + round(extra)
    return min(SEVERITY_MAX_SCORE[worst.severity], score)


def risk_label(score: int, findings: list[Finding] | None = None) -> str:
    if score == 0:
        return "Clean"
    if score < 20:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 80:
        return "High"
    return "Critical"