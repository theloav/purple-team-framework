from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, computed_field


class TechniqueResult(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    simulated: bool
    sim_status: str  # "success" | "failed" | "not_run"
    detection_fired: bool = False
    alert_id: str | None = None
    alert_name: str | None = None
    fired_at: datetime | None = None
    gap: bool = False
    notes: str = ""

    def model_post_init(self, __context: object) -> None:
        self.gap = self.simulated and not self.detection_fired


class OperationResult(BaseModel):
    operation_id: str
    operation_name: str
    adversary_profile: str
    started_at: datetime
    finished_at: datetime | None = None
    technique_results: list[TechniqueResult] = Field(default_factory=list)
    total_techniques: int = 0
    simulated_count: int = 0
    detected_count: int = 0
    missed_count: int = 0
    detection_rate_pct: float = 0.0

    def compute_stats(self) -> None:
        self.total_techniques = len(self.technique_results)
        self.simulated_count = sum(1 for t in self.technique_results if t.simulated)
        self.detected_count = sum(1 for t in self.technique_results if t.detection_fired)
        self.missed_count = self.simulated_count - self.detected_count
        self.detection_rate_pct = (
            (self.detected_count / self.simulated_count * 100)
            if self.simulated_count > 0
            else 0.0
        )


class TacticCoverage(BaseModel):
    tactic: str
    total_techniques: int = 0
    simulated: int = 0
    detected: int = 0
    coverage_pct: float = 0.0
    gaps: list[str] = Field(default_factory=list)


class CoverageReport(BaseModel):
    generated_at: datetime
    operation_results: list[OperationResult]
    overall_coverage_pct: float
    by_tactic: dict[str, TacticCoverage]
    critical_gaps: list[TechniqueResult]
    trending_up: list[str] = Field(default_factory=list)
    trending_down: list[str] = Field(default_factory=list)


class AdversaryProfile(BaseModel):
    name: str
    description: str
    threat_actor: str
    techniques: list[dict]  # list of {id, name, tactic, caldera_ability_search}
    caldera_profile_id: str | None = None

    def technique_ids(self) -> list[str]:
        return [t["id"] for t in self.techniques]
