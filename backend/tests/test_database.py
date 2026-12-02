from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base, save_scan
from app.models import Finding, FindingType, Severity
from app.services.scan_service import ScanResult


def test_save_scan_stores_scan_and_findings():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()

    finding = Finding(
        id="f1",
        type=FindingType.SECRET,
        severity=Severity.HIGH,
        title="Exposed secret",
        description="A key",
        file_path="config.py",
        line_number=1,
        tool="gitleaks",
        rule_id="github-pat",
    )
    result = ScanResult(findings=[finding], errors={"osv": "offline"})

    scan = save_scan(db, "https://github.com/a/b", result)

    assert scan.id is not None
    assert scan.errors == {"osv": "offline"}
    assert len(scan.findings) == 1
    assert scan.findings[0].severity == "high"
    assert scan.findings[0].file_path == "config.py"