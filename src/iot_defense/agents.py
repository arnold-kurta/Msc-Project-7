"""Specialized, deterministic logical agents. No external LLM or unsafe actuator."""
from __future__ import annotations
from .models import Assessment, Detection, Recommendation, Telemetry

class TelemetryAgent:
    name = "telemetry"

    def collect(self, event: Telemetry) -> dict:
        # Never forward ground-truth labels to decision-making agents.
        return event.public()

class AnomalyAgent:
    name = "anomaly"

    def detect(self, data: dict) -> Detection:
        findings: list[str] = []
        if data["temperature_c"] > 75 or data["temperature_c"] < -10:
            findings.append("temperature_out_of_range")
        if not data["online"] or data["loss_pct"] > 20:
            findings.append("connectivity_failure")
        if data["packets_per_sec"] > 200:
            findings.append("unusual_traffic")
        return Detection(bool(findings), tuple(findings), round(min(len(findings) / 3, 1), 3))

class ThreatAgent:
    name = "threat"

    def assess(self, detected: Detection) -> Assessment:
        findings = set(detected.findings)
        if "connectivity_failure" in findings:
            return Assessment("communication_failure", "high", "Device offline or packet loss above 20%")
        if "temperature_out_of_range" in findings:
            return Assessment("sensor_fault", "medium", "Sensor value outside plausible range")
        if "unusual_traffic" in findings:
            return Assessment("traffic_spike", "medium", "Traffic above 200 packets/sec; verify scheduled bursts")
        return Assessment("none", "none", "No rule threshold exceeded")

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
    name = "coordinator"
    # Implemented by orchestration class; no mutable hidden state.
