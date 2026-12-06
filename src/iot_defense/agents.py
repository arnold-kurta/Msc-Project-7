"""Deterministic telemetry, anomaly, threat assessment and response agents."""
from __future__ import annotations
from dataclasses import dataclass
import math
from .models import Assessment, Detection, Recommendation, Telemetry

class TelemetryAgent:
    name = "telemetry"

    def collect(self, event: Telemetry) -> dict:
        # Never forward ground-truth labels to decision-making agents.
        return event.public()

@dataclass(frozen=True)
class Thresholds:
    temperature_low: float = -10
    temperature_high: float = 75
    loss_pct: float = 20
    packets_per_sec: float = 200

    def __post_init__(self):
        values = (self.temperature_low, self.temperature_high, self.loss_pct, self.packets_per_sec)
        if not all(math.isfinite(v) for v in values):
            raise ValueError("Thresholds must be finite")
        if self.temperature_low >= self.temperature_high or not 0 <= self.loss_pct <= 100 or self.packets_per_sec <= 0:
            raise ValueError("Invalid detector thresholds")


class AnomalyAgent:
    name = "anomaly"

    def __init__(self, thresholds: Thresholds | None = None):
        self.thresholds = thresholds or Thresholds()

    def detect(self, data: dict) -> Detection:
        findings: list[str] = []
        t = self.thresholds
        if all(data.get(key) is None for key in ("temperature_c", "online", "loss_pct", "packets_per_sec")):
            raise ValueError("Telemetry contains no supported sensor or network measurements")
        if data.get("temperature_c") is not None and (data["temperature_c"] > t.temperature_high or data["temperature_c"] < t.temperature_low):
            findings.append("temperature_out_of_range")
        if data.get("online") is False or (data.get("loss_pct") is not None and data["loss_pct"] > t.loss_pct):
            findings.append("connectivity_failure")
        if data.get("packets_per_sec") is not None and data["packets_per_sec"] > t.packets_per_sec:
            findings.append("unusual_traffic")
        return Detection(bool(findings), tuple(findings), round(min(len(findings) / 3, 1), 3))

class ThreatAgent:
    name = "threat"

    def assess(self, detected: Detection) -> Assessment:
        findings = set(detected.findings)
        for finding in detected.findings:
            if finding.startswith("ml:"):
                return Assessment(finding[3:], "medium", "Standardized nearest-centroid model prediction")
        if "connectivity_failure" in findings:
            return Assessment("communication_failure", "high", "Connectivity threshold exceeded")
        if "temperature_out_of_range" in findings:
            return Assessment("sensor_fault", "medium", "Sensor value outside plausible range")
        if "unusual_traffic" in findings:
            return Assessment("traffic_spike", "medium", "Traffic threshold exceeded; verify scheduled bursts")
        return Assessment("none", "none", "No anomaly finding")

class ResponseAgent:
    name = "response"
    ACTIONS = {
        "none": ("observe", "No intervention proposed."),
        "sensor_fault": ("inspect_sensor", "Check calibration and compare with neighboring sensors."),
        "communication_failure": ("inspect_connectivity", "Check link status and consider a change request for isolation only after review."),
        "traffic_spike": ("review_traffic", "Inspect traffic source, then submit any rate-limit proposal for approval."),
        "unknown": ("manual_review", "Automated analysis unavailable; request operator review."),
    }

    def propose(self, assessment: Assessment) -> Recommendation:
        action, explanation = self.ACTIONS[assessment.threat]
        return Recommendation(action, explanation, requires_approval=True, executed=False)

class CoordinatorAgent:
    """Coordinator role; routing behavior is defined by the orchestrator."""
    name = "coordinator"
