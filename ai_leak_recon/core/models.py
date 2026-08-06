from __future__ import annotations
from dataclasses import field
from datetime import datetime
from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field
import hashlib

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class Ownership(str, Enum):
    OWN = "own"
    THIRD_PARTY = "third_party"
    UNKNOWN = "unknown"

class FindingState(str, Enum):
    NEW = "new"
    TRIAGED = "triaged"
    ROTATING = "rotating"
    ROTATED = "rotated"
    REMOVED_FROM_SOURCE = "removed_from_source"
    ARCHIVED_STILL_PUBLIC = "archived_still_public"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"

class ChannelStatus(str, Enum):
    COMPLETE = "complete"
    QUOTA_EXHAUSTED = "quota_exhausted"
    SKIPPED = "skipped"
    ERROR = "error"
    TRUNCATED = "truncated"

class Seed(BaseModel):
    model_config = ConfigDict(extra="allow")
    domains: list[str] = []
    orgs: list[str] = []
    people: list[str] = []
    handles: list[str] = []
    keywords: list[str] = []
    codenames: list[str] = []
    status: str = "approved"
    source: str = "scope"

class Query(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str = ""
    channel: str = ""
    engine: str = ""
    raw: str = ""
    native: str = ""
    time_slice: Optional[str] = None
    generation: int = 0
    query_hash: str = ""

    def compute_hash(self) -> str:
        return hashlib.sha256(f"{self.channel}:{self.engine}:{self.native}".encode()).hexdigest()[:16]

class Hit(BaseModel):
    model_config = ConfigDict(extra="allow")
    url: str
    url_norm: str = ""
    platform: str = "unknown"
    channel: str = ""
    engine: str = ""
    title: str = ""
    snippet: str = ""
    query_id: str = ""
    generation: int = 0
    discovered_at: datetime = Field(default_factory=datetime.utcnow)

class Document(BaseModel):
    model_config = ConfigDict(extra="allow")
    url: str
    resolved_via: str = "html"  # api | html | js | archive
    platform: str = "unknown"
    content_type: str = "text/html"
    text: str = ""
    sha256: str = ""
    artifacts: list[str] = []
    extracted_from: Optional[str] = None
    decode_chain: list[str] = []
    fetched_at: datetime = Field(default_factory=datetime.utcnow)
    archive_ref: Optional[str] = None
    still_public_via_archive: bool = False
    raw_path: Optional[str] = None

    def compute_sha256(self) -> str:
        return hashlib.sha256(self.text.encode()).hexdigest()

class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str = ""
    rule_id: str = ""
    label: str = ""
    severity: Severity = Severity.MEDIUM
    ownership: Ownership = Ownership.UNKNOWN
    match_redacted: str = ""
    secret_hash: str = ""
    context_redacted: str = ""
    entropy: float = 0.0
    charset: str = ""
    validator_passed: bool = False
    checksum_ok: Optional[bool] = None
    confidence: float = 0.0
    line_no: int = 0
    source_urls: list[str] = []
    first_seen_public: Optional[datetime] = None
    exposure_days: Optional[int] = None
    in_common_crawl: bool = False
    archived_copies: int = 0
    key_scope: Optional[str] = None
    state: FindingState = FindingState.NEW
    ticket_ref: Optional[str] = None
    first_run_id: Optional[str] = None
    last_seen_run_id: Optional[str] = None

class ChannelCoverage(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    status: ChannelStatus = ChannelStatus.COMPLETE
    queries: int = 0
    unique_hits: int = 0
    truncated: bool = False
    reason: Optional[str] = None

class Coverage(BaseModel):
    model_config = ConfigDict(extra="allow")
    run_id: str = ""
    generations: int = 0
    saturated: bool = False
    channels: list[ChannelCoverage] = []
    estimated_coverage: str = "unknown"
    truncated_channels: int = 0

    def has_truncation(self) -> bool:
        return any(c.truncated for c in self.channels)

class RunStats(BaseModel):
    model_config = ConfigDict(extra="allow")
    hits: int = 0
    documents: int = 0
    findings: int = 0
    findings_by_severity: dict[str, int] = {}
    false_positives_filtered: int = 0
    duration_seconds: float = 0.0

class Run(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str = ""
    started_at: datetime = Field(default_factory=datetime.utcnow)
    ended_at: Optional[datetime] = None
    scope_hash: str = ""
    coverage_ref: Optional[str] = None
    stats: RunStats = Field(default_factory=RunStats)

class Report(BaseModel):
    model_config = ConfigDict(extra="allow")
    run_id: str = ""
    target: str = ""
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    coverage: Optional[Coverage] = None
    stats: RunStats = Field(default_factory=RunStats)
    findings: list[Finding] = []
    dorks_used: list[str] = []
    audit_ref: Optional[str] = None
    diff_summary: Optional[str] = None
