from enum import Enum

from pydantic import BaseModel


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    CODE = "code"
    SECRET = "secret"
    DEPENDENCY = "dependency"


class Finding(BaseModel):
    id: str
    type: FindingType
    severity: Severity
    title: str
    description: str
    file_path: str
    line_number: int | None = None
    tool: str
    rule_id: str | None = None