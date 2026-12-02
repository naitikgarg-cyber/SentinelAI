from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)

DATABASE_URL = "sqlite:///sentinelai.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo_url: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default="completed")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    errors: Mapped[dict] = mapped_column(JSON, default=dict)
    findings: Mapped[list["FindingRecord"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class FindingRecord(Base):
    __tablename__ = "findings"

    pk: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    finding_id: Mapped[str] = mapped_column(String)
    type: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String)
    title: Mapped[str] = mapped_column(String)
    description: Mapped[str] = mapped_column(String)
    file_path: Mapped[str] = mapped_column(String)
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tool: Mapped[str] = mapped_column(String)
    rule_id: Mapped[str | None] = mapped_column(String, nullable=True)
    scan: Mapped[ScanRecord] = relationship(back_populates="findings")


def init_db() -> None:
    Base.metadata.create_all(engine)


def save_scan(db: Session, repo_url: str, result) -> ScanRecord:
    scan = ScanRecord(repo_url=repo_url, errors=result.errors)
    for f in result.findings:
        scan.findings.append(
            FindingRecord(
                finding_id=f.id,
                type=f.type.value,
                severity=f.severity.value,
                title=f.title,
                description=f.description,
                file_path=f.file_path,
                line_number=f.line_number,
                tool=f.tool,
                rule_id=f.rule_id,
            )
        )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan