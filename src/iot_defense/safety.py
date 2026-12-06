"""Audited human decisions and a pure Python digital twin; no OS/network actuator."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from .models import Result, Telemetry

ALLOWED_ACTIONS = {"inspect_sensor", "inspect_connectivity", "review_traffic"}


def twin_transition(event: Telemetry, action: str) -> dict:
    """State transitions depend on observed symptoms, never ground-truth labels."""
    if event.source != "synthetic" or event.features:
        raise ValueError("Only synthetic test devices can be actuated")
    if action not in ALLOWED_ACTIONS:
        raise ValueError("Action is not on the test actuator allowlist")
    before = {k: event.public()[k] for k in ("temperature_c", "online", "loss_pct", "packets_per_sec")}
    contained = dict(before)
    after = dict(before)
    if action == "inspect_sensor":
        contained["sensor_quarantined"] = True
    elif action == "inspect_connectivity":
        contained["link_quarantined"] = True
    else:
        contained["packets_per_sec"] = min(float(before["packets_per_sec"]), 100.0)
    containment_success = (
        (contained.get("sensor_quarantined", False) or -10 <= contained["temperature_c"] <= 75)
        and (contained.get("link_quarantined", False) or (contained["online"] is True and contained["loss_pct"] <= 20))
        and contained["packets_per_sec"] <= 200
    )
    contained_at_ns = time.time_ns()
    if action == "inspect_sensor":
        after["temperature_c"] = 24.0
    elif action == "inspect_connectivity":
        after.update(online=True, loss_pct=0.5)
    else:
        after["packets_per_sec"] = 40.0
    # Independent health criteria, separate from tunable detector thresholds.
    healthy = (after["online"] is True and after["loss_pct"] <= 20
               and -10 <= after["temperature_c"] <= 75 and after["packets_per_sec"] <= 200)
    return {"before": before, "contained": contained, "after": after,
            "containment_success": containment_success,
            "recovery_success": healthy, "service_available": after["online"] is True,
            "contained_at_ns": contained_at_ns, "recovered_at_ns": time.time_ns()}


class ApprovalStore:
    """Local trusted-operator CLI workflow, with transactional single execution.

    SQLite is an audit/state store, not a multi-user authentication service.
    """
    def __init__(self, path: str | Path, environment: str = "test"):
        if environment != "test":
            raise ValueError("The actuator is restricted to the test environment")
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS requests (
                id TEXT PRIMARY KEY, payload TEXT NOT NULL, digest TEXT NOT NULL,
                status TEXT NOT NULL, reviewer TEXT, created_ns INTEGER NOT NULL,
                expires_ns INTEGER NOT NULL, decided_ns INTEGER, outcome TEXT)""")

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def request(self, result: Result, ttl_seconds: float = 3600) -> str:
        if not 0 < ttl_seconds <= 86400:
            raise ValueError("Approval expiry must be in (0, 86400] seconds")
        if result.event.source != "synthetic" or result.recommendation.action not in ALLOWED_ACTIONS:
            raise ValueError("Only actionable synthetic test proposals can be queued")
        payload = json.dumps({"event": asdict(result.event), "proposal": asdict(result.recommendation)}, sort_keys=True)
        request_id, now = uuid.uuid4().hex, time.time_ns()
        with self.connect() as db:
            db.execute("INSERT INTO requests VALUES (?, ?, ?, 'pending', NULL, ?, ?, NULL, NULL)",
                       (request_id, payload, hashlib.sha256(payload.encode()).hexdigest(), now, now + int(ttl_seconds * 1e9)))
        return request_id

    def list(self) -> list[dict]:
        with self.connect() as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute("SELECT * FROM requests ORDER BY created_ns")]

    def decide(self, request_id: str, approve: bool, reviewer: str):
        if not reviewer.strip():
            raise ValueError("A reviewer name is required")
        now = time.time_ns()
        with self.connect() as db:
            changed = db.execute("UPDATE requests SET status=?, reviewer=?, decided_ns=? WHERE id=? AND status='pending' AND expires_ns>?",
                                 ("approved" if approve else "rejected", reviewer, now, request_id, now)).rowcount
            if changed != 1:
                raise ValueError("Unknown, expired or already decided request")

    def execute(self, request_id: str) -> dict:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if row is None or row["status"] != "approved" or row["expires_ns"] <= time.time_ns():
                raise ValueError("A current, approved and unexecuted request is required")
            if hashlib.sha256(row["payload"].encode()).hexdigest() != row["digest"]:
                raise ValueError("Proposal integrity check failed")
            payload = json.loads(row["payload"])
            event = Telemetry(**payload["event"])
            started = time.time_ns()
            state = twin_transition(event, payload["proposal"]["action"])
            contained_at = state["contained_at_ns"]
            recovered_at = state["recovered_at_ns"]
            outcome = {"request_id": request_id, "environment": "test", "executed": True,
                       "clock": "wall_clock_local_digital_twin", "state": state,
                       "approval_wait_ms": (row["decided_ns"] - row["created_ns"]) / 1e6,
                       "containment_ms": (contained_at - row["created_ns"]) / 1e6 if state["containment_success"] else None,
                       "recovery_ms": (recovered_at - row["created_ns"]) / 1e6 if state["recovery_success"] else None,
                       "actuator_ms": (recovered_at - started) / 1e6,
                       "recovery_success": state["recovery_success"]}
            db.execute("UPDATE requests SET status='executed', outcome=? WHERE id=?", (json.dumps(outcome), request_id))
        return outcome


def simulate_approved_recovery(result: Result, approval_delay_ms: float = 500,
                               containment_delay_ms: float = 50, recovery_delay_ms: float = 100) -> dict:
    """Evaluate benchmark recovery with a simulated reviewer and virtual clock."""
    if min(approval_delay_ms, containment_delay_ms, recovery_delay_ms) < 0:
        raise ValueError("Delays must be non-negative")
    base = {"clock": "virtual_test_environment", "approval_kind": "simulated_reviewer",
            "containment_ms": None, "recovery_ms": None, "recovery_success": None,
            "containment_success": None, "actuator_executed": False,
            "containment_status": "not_actionable", "unnecessary_intervention": False}
    if result.event.source != "synthetic":
        return {**base, "containment_status": "unsupported_device_source"}
    if result.recommendation.action not in ALLOWED_ACTIONS:
        return base
    state = twin_transition(result.event, result.recommendation.action)
    # Virtual experiments must be reproducible and contain no wall-clock state.
    state.pop("contained_at_ns")
    state.pop("recovered_at_ns")
    return {**base, "containment_ms": result.response_ms + approval_delay_ms + containment_delay_ms if state["containment_success"] else None,
            "recovery_ms": result.response_ms + approval_delay_ms + containment_delay_ms + recovery_delay_ms if state["recovery_success"] else None,
            "containment_status": "simulated_action_executed", "actuator_executed": True,
            "containment_success": state["containment_success"], "recovery_success": state["recovery_success"],
            "unnecessary_intervention": not result.event.truth_anomaly,
            "state": state}
