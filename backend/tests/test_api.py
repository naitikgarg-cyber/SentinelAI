import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.main as main
from app.database import Base
from app.models import Finding, FindingType, Severity
from app.services.scan_service import ScanResult
from app.services.cloner import CloneError


@pytest.fixture
def client(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestSession = sessionmaker(bind=engine)

    def override_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    def fake_scan_repo(url):
        return ScanResult(
            findings=[
                Finding(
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
            ],
            errors={},
        )

    monkeypatch.setattr(main, "scan_repo", fake_scan_repo)
    main.app.dependency_overrides[main.get_db] = override_db
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()


def test_create_scan_returns_findings(client):
    r = client.post("/scans", json={"repo_url": "https://github.com/a/b"})
    assert r.status_code == 200
    body = r.json()
    assert body["finding_count"] == 1
    assert body["findings"][0]["severity"] == "high"


def test_bad_url_gives_400(client, monkeypatch):
    def failing_scan(url):
        raise CloneError("Only https://github.com/owner/repo URLs are allowed.")

    monkeypatch.setattr(main, "scan_repo", failing_scan)
    r = client.post("/scans", json={"repo_url": "https://evil.com/x/y"})
    assert r.status_code == 400
    assert "github.com" in r.json()["detail"]


def test_list_scans_shows_history(client):
    client.post("/scans", json={"repo_url": "https://github.com/a/b"})
    client.post("/scans", json={"repo_url": "https://github.com/c/d"})
    r = client.get("/scans")
    assert r.status_code == 200
    assert len(r.json()) == 2
    assert r.json()[0]["repo_url"] == "https://github.com/c/d"


def test_missing_scan_gives_404(client):
    assert client.get("/scans/999").status_code == 404

def test_scan_includes_risk_score(client):
    r = client.post("/scans", json={"repo_url": "https://github.com/a/b"})
    body = r.json()
    assert body["risk_score"] == 50
    assert body["risk_label"] == "High"

def test_findings_include_guidance(client):
    r = client.post("/scans", json={"repo_url": "https://github.com/a/b"})
    guidance = r.json()["findings"][0]["guidance"]
    assert guidance["fix"]
    assert guidance["meaning"]
    assert guidance["attack"]