"""Centralized vs decentralized logical message passing with failure injection."""
from __future__ import annotations
import json
import time
from dataclasses import asdict
from typing import Any
from .agents import AnomalyAgent, ResponseAgent, TelemetryAgent, ThreatAgent
from .models import Assessment, Detection, Recommendation, Result, Telemetry

class TransportMeter:
    """Application-level serialized JSON payload sizes; no real network sockets."""
    def __init__(self):
        self.messages = 0
        self.bytes_sent = 0

    def send(self, payload: Any) -> None:
        self.messages += 1
        self.bytes_sent += len(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8"))

class Orchestrator:
    def __init__(self, mode: str = "decentralized", failed_agents: set[str] | None = None,
                 detector=None, threat_agent=None, transport=None):
        if mode not in ("centralized", "decentralized"):
            raise ValueError("Mode must be centralized or decentralized")
        self.mode = mode
        self.failed_agents = failed_agents or set()
        if self.failed_agents - {"telemetry", "anomaly", "threat", "response", "coordinator"}:
            raise ValueError("Unknown failed agent")
        self.telemetry = TelemetryAgent()
        self.anomaly = detector or AnomalyAgent()
        self.threat = threat_agent or ThreatAgent()
        self.response = ResponseAgent()
        self.transport_factory = transport or TransportMeter

    def process(self, event: Telemetry) -> Result:
        started = time.perf_counter_ns()
        meter = self.transport_factory()
        failures = sorted(self.failed_agents)
        degraded = bool(failures)
        if hasattr(self.threat, "client"):
            self.threat.client.last_metadata = {}
        # Single logical controller has a single point of failure in this model.
        if "coordinator" in self.failed_agents and self.mode == "centralized":
            detected, assessment = Detection(False, ("analysis_unavailable",), 0), Assessment("unknown", "unknown", "Coordinator unavailable")
            proposal = self.response.propose(assessment)
            # No communication is possible from the failed controller; safe, local fallback only.
            return Result(event, detected, assessment, proposal, 0, 0,
                          (time.perf_counter_ns()-started)/1e6, failures, True, self.mode)

        # Independent agents continue in decentralized mode after coordinator failure.
        if "telemetry" in self.failed_agents:
            data = None
        else:
            data = self.telemetry.collect(event)
            meter.send(data)
        if data is None or "anomaly" in self.failed_agents:
            detected = Detection(False, ("analysis_unavailable",), 0)
            assessment = Assessment("unknown", "unknown", "Telemetry or anomaly agent unavailable")
        else:
            detected = self.anomaly.detect(data)
            meter.send(asdict(detected))
            if "threat" in self.failed_agents:
                assessment = Assessment("unknown", "unknown", "Threat assessment unavailable")
            else:
                if getattr(self.threat, "needs_telemetry", False):
                    assessment = self.threat.assess(detected, data)
                else:
                    assessment = self.threat.assess(detected)
                meter.send(asdict(assessment))
        if "response" in self.failed_agents:
            proposal = Recommendation("manual_review", "Response agent unavailable: notify a human operator.")
        else:
            proposal = self.response.propose(assessment)
            meter.send(asdict(proposal))
        # Centralized uses additional coordination envelopes for each of the four stages.
        # This is an explicit simulation assumption, not a measured network protocol cost.
        if self.mode == "centralized":
            for stage in ("telemetry", "anomaly", "threat", "response"):
                if "coordinator" not in self.failed_agents:
                    meter.send({"route": "coordinator", "stage": stage})
        result = Result(event, detected, assessment, proposal,
                      meter.messages, meter.bytes_sent,
                      (time.perf_counter_ns()-started)/1e6, failures, degraded or assessment.threat == "unknown", self.mode)
        if hasattr(self.threat, "client"):
            result.diagnostics = dict(self.threat.client.last_metadata)
        return result
