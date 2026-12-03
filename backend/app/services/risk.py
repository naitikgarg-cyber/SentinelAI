from app.models import Finding, FindingType, Severity

SEVERITY_POINTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SECRET_MULTIPLIER = 1.5

LABELS = ["Clean", "Low", "Medium", "High", "Critical"]

# The scan label can never be lower than its worst finding.
SEVERITY_FLOOR = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Clean",
}


def risk_score(findings: list[Finding]) -> int:
    total = 0.0
    for f in findings:
        points = SEVERITY_POINTS[f.severity]
        if f.type == FindingType.SECRET:
            points *= SECRET_MULTIPLIER
        total += points
    return min(100, round(total))


def score_label(score: int) -> str:
    if score == 0:
        return "Clean"
    if score < 20:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 80:
        return "High"
    return "Critical"


def risk_label(score: int, findings: list[Finding] | None = None) -> str:
    label = score_label(score)
    for f in findings or []:
        floor = SEVERITY_FLOOR[f.severity]
        if LABELS.index(floor) > LABELS.index(label):
            label = floor
    return label