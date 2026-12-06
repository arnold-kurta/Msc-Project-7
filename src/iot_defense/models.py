"""Shared contracts; evaluation metadata never crosses an agent boundary."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from typing import Any

EVENT_TYPES = ("normal", "sensor_fault", "communication_failure", "traffic_spike", "false_alarm")
THREATS = ("none", "sensor_fault", "communication_failure", "traffic_spike")

@dataclass(frozen=True)
class Telemetry:
    event_id: str
    scenario: str
    device_id: str
    temperature_c: float | None
    humidity_pct: float | None
    packets_per_sec: float | None
    loss_pct: float | None
    online: bool | None
    # Training and evaluation labels are excluded from public agent inputs.
    truth_anomaly: bool = False
    truth_threat: str = "none"
    features: dict[str, float] = field(default_factory=dict)
    source: str = "synthetic"

    def public(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("truth_anomaly")
        data.pop("truth_threat")
        # Scenario names encode the target class and would leak the label.
        data.pop("scenario")
        data.pop("source")
        return data

@dataclass(frozen=True)
class Detection:
    anomalous: bool
    findings: tuple[str, ...]
    score: float

@dataclass(frozen=True)
class Assessment:
    threat: str
    severity: str
    rationale: str

@dataclass(frozen=True)
class Recommendation:
    action: str
    explanation: str
    requires_approval: bool = True
    executed: bool = False

@dataclass
class Result:
    event: Telemetry
    detection: Detection
    assessment: Assessment
    recommendation: Recommendation
    messages: int
    bytes_sent: int
    response_ms: float
    failed_agents: list[str] = field(default_factory=list)
    degraded: bool = False
    mode: str = "decentralized"
    recovery: dict[str, Any] | None = None
    diagnostics: dict[str, Any] = field(default_factory=dict)

    def as_record(self) -> dict[str, Any]:
        record = {
            "scenario": self.event.scenario,
            "data_source": "project_simulator",
            "input": self.event.public(),
            "ground_truth": {"anomaly": self.event.truth_anomaly, "threat": self.event.truth_threat},
            "detected_event": {"anomalous": self.detection.anomalous, "findings": list(self.detection.findings), "score": self.detection.score},
            "ai_decision": asdict(self.assessment),
            "response_proposal": asdict(self.recommendation),
            "metrics": {"response_ms": round(self.response_ms, 4), "messages": self.messages, "bytes_sent": self.bytes_sent,
                        "containment_ms": None, "containment_status": "not_executed_approval_required",
                        "degraded": self.degraded, "failed_agents": self.failed_agents},
            "mode": self.mode,
            "diagnostics": self.diagnostics,
        }
        if self.recovery is not None:
            record["metrics"].update(self.recovery)
        return record
