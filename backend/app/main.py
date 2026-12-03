from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import ScanRecord, SessionLocal, init_db, save_scan
from app.models import Finding
from app.services.cloner import CloneError
from app.services.remediation import Guidance, guidance_for
from app.services.risk import risk_label, risk_score
from app.services.scan_service import scan_repo


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="SentinelAI", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class ScanRequest(BaseModel):
    repo_url: str


class ScanSummary(BaseModel):
    id: int
    repo_url: str
    status: str
    created_at: datetime
    finding_count: int
    risk_score: int
    risk_label: str


class FindingWithGuidance(Finding):
    guidance: Guidance


class ScanDetail(ScanSummary):
    errors: dict
    findings: list[FindingWithGuidance]


def record_to_finding(r) -> Finding:
    return Finding(
        id=r.finding_id,
        type=r.type,
        severity=r.severity,
        title=r.title,
        description=r.description,
        file_path=r.file_path,
        line_number=r.line_number,
        tool=r.tool,
        rule_id=r.rule_id,
    )


def to_summary(scan: ScanRecord) -> ScanSummary:
    findings = [record_to_finding(r) for r in scan.findings]
    score = risk_score(findings)
    return ScanSummary(
        id=scan.id,
        repo_url=scan.repo_url,
        status=scan.status,
        created_at=scan.created_at,
        finding_count=len(findings),
        risk_score=score,
        risk_label=risk_label(score, findings),
    )


def to_detail(scan: ScanRecord) -> ScanDetail:
    findings = []
    for r in scan.findings:
        f = record_to_finding(r)
        findings.append(
            FindingWithGuidance(**f.model_dump(), guidance=guidance_for(f))
        )
    return ScanDetail(
        **to_summary(scan).model_dump(), errors=scan.errors or {}, findings=findings
    )


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scans", response_model=ScanDetail)
def create_scan(request: ScanRequest, db: Session = Depends(get_db)):
    url = request.repo_url.strip()
    try:
        result = scan_repo(url)
    except CloneError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return to_detail(save_scan(db, url, result))


@app.get("/scans", response_model=list[ScanSummary])
def list_scans(db: Session = Depends(get_db)):
    scans = db.scalars(select(ScanRecord).order_by(ScanRecord.id.desc())).all()
    return [to_summary(s) for s in scans]


@app.get("/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(ScanRecord, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return to_detail(scan)