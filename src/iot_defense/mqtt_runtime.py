"""Real MQTT transport and independently runnable agent processes.

QoS 1, subscription acknowledgements, run-scoped result topics, bounded duplicate
cache and safe timeout fallback. Delay/drop injection is at application level.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import queue
import random
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import asdict, dataclass

from .agents import AnomalyAgent, ResponseAgent, ThreatAgent
from .models import Assessment, Detection, Recommendation, Result, Telemetry

ROLES = ("telemetry", "anomaly", "threat", "response", "coordinator")
NEXT = {"telemetry": "anomaly", "anomaly": "threat", "threat": "response", "response": "result"}


@dataclass(frozen=True)
class NetworkProfile:
    delay_ms: float = 0
    jitter_ms: float = 0
    drop_rate: float = 0
    seed: int = 42

    def __post_init__(self):
        if (not all(math.isfinite(x) for x in (self.delay_ms, self.jitter_ms, self.drop_rate))
                or min(self.delay_ms, self.jitter_ms) < 0 or not 0 <= self.drop_rate <= 1):
            raise ValueError("Invalid network profile")

    def sample(self, event_id: str, link: str) -> tuple[float, bool]:
        digest = hashlib.sha256(f"{self.seed}:{event_id}:{link}".encode()).digest()
        rng = random.Random(int.from_bytes(digest[:8], "big"))
        return max(0, self.delay_ms + rng.uniform(-self.jitter_ms, self.jitter_ms)), rng.random() < self.drop_rate


class DelayedMeter:
    """Offline virtual delay accounting; never presented as network timing."""
    def __init__(self, profile: NetworkProfile, event_id: str):
        from .orchestrator import TransportMeter
        self.meter = TransportMeter()
        self.profile, self.event_id, self.delay_ms = profile, event_id, 0.0

    @property
    def messages(self):
        return self.meter.messages

    @property
    def bytes_sent(self):
        return self.meter.bytes_sent

    def send(self, payload):
        delay, dropped = self.profile.sample(self.event_id, str(self.messages))
        self.delay_ms += delay
        self.meter.send(payload)
        if dropped:
            raise TimeoutError("Virtual application message dropped")


class MQTTConnection:
    def __init__(self, host: str, port: int, subscriptions: list[str], timeout: float = 10):
        try:
            import paho.mqtt.client as mqtt
        except ImportError as error:
            raise RuntimeError("Install MQTT support: python -m pip install -e '.[mqtt]'") from error
        self.inbox: queue.Queue = queue.Queue(maxsize=10000)
        self.ready = threading.Event()
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="iot-" + uuid.uuid4().hex)

        def on_connect(client, userdata, flags, reason, properties):
            self.ready.clear()
            if not reason.is_failure:
                client.subscribe([(topic, 1) for topic in subscriptions])

        def on_subscribe(client, userdata, mid, reasons, properties):
            if reasons and not any(code.is_failure for code in reasons):
                self.ready.set()

        def on_message(client, userdata, message):
            if len(message.payload) > 1_000_000:
                return
            try:
                payload = json.loads(message.payload)
                if not isinstance(payload, dict):
                    raise ValueError("MQTT message must be a JSON object")
                self.inbox.put_nowait((message.topic, payload))
            except (ValueError, queue.Full):
                logging.warning("Dropped malformed message or full input queue")

        self.client.on_connect = on_connect
        self.client.on_subscribe = on_subscribe
        self.client.on_message = on_message
        self.client.on_disconnect = lambda *args: self.ready.clear()
        self.client.connect(host, port, keepalive=30)
        self.client.loop_start()
        if not self.ready.wait(timeout):
            self.close()
            raise TimeoutError("MQTT subscription was not acknowledged")

    def publish(self, topic: str, payload: dict):
        info = self.client.publish(topic, json.dumps(payload, allow_nan=False, separators=(",", ":")), qos=1)
        info.wait_for_publish(timeout=10)
        if not info.is_published():
            raise TimeoutError("MQTT publish was not acknowledged")

    def close(self):
        self.client.disconnect()
        self.client.loop_stop()


def stage_process(role: str, envelope: dict, detector, threat_agent) -> dict:
    """Pure stage operation, shared by actual worker processes and tests."""
    data = envelope["telemetry"]
    if not isinstance(data, dict):
        raise ValueError("Telemetry must be an object")
    if role == "telemetry":
        allowed = {"event_id", "device_id", "temperature_c", "humidity_pct", "packets_per_sec", "loss_pct", "online", "features"}
        envelope["telemetry"] = {key: value for key, value in data.items() if key in allowed}
    elif role == "anomaly":
        envelope["detection"] = asdict(detector.detect(data))
        envelope.setdefault("diagnostics", {})["detector"] = type(detector).__name__
    elif role == "threat":
        detection = Detection(**envelope["detection"])
        assessment = (threat_agent.assess(detection, data) if getattr(threat_agent, "needs_telemetry", False)
                      else threat_agent.assess(detection))
        envelope["assessment"] = asdict(assessment)
        envelope.setdefault("diagnostics", {})["threat_agent"] = type(threat_agent).__name__
        if hasattr(threat_agent, "client"):
            envelope["diagnostics"].update(threat_agent.client.last_metadata)
    elif role == "response":
        envelope["proposal"] = asdict(ResponseAgent().propose(Assessment(**envelope["assessment"])))
    else:
        raise ValueError("Unknown processing role")
    envelope["completed_stage"] = role
    return envelope


def route(mode: str, role: str, envelope: dict) -> str:
    if mode not in ("centralized", "decentralized"):
        raise ValueError("Invalid routing mode")
    if role == "coordinator":
        return NEXT[envelope["completed_stage"]]
    return "coordinator" if mode == "centralized" else NEXT[role]


def run_worker(role: str, host: str = "localhost", port: int = 1883, mode: str = "decentralized",
               profile: NetworkProfile | None = None, detector=None, threat_agent=None,
               prefix: str = "iot-defense/test"):
    if role not in ROLES or mode not in ("centralized", "decentralized"):
        raise ValueError("Invalid role or mode")
    profile, detector, threat_agent = profile or NetworkProfile(), detector or AnomalyAgent(), threat_agent or ThreatAgent()
    root = f"{prefix}/{mode}"
    conn = MQTTConnection(host, port, [f"{root}/{role}"])
    seen: OrderedDict = OrderedDict()
    logging.info("Ready: %s (%s)", role, mode)
    try:
        while True:
            _, envelope = conn.inbox.get()
            try:
                if envelope.get("kind") == "probe":
                    conn.publish(envelope["reply_topic"], {"ready": role})
                    continue
                key = (envelope["run_id"], envelope["event_id"], envelope.get("completed_stage"))
                if key in seen:
                    continue
                if role != "coordinator":
                    stage_process(role, envelope, detector, threat_agent)
                target = route(mode, role, envelope)
                delay, dropped = profile.sample(envelope["event_id"], f"{role}:{envelope.get('completed_stage')}")
                time.sleep(delay / 1000)
                seen[key] = True
                if len(seen) > 10000:
                    seen.popitem(last=False)
                if dropped:
                    continue
                topic = envelope["reply_topic"] if target == "result" else f"{root}/{target}"
                envelope["trace"].append({"sender": role, "target": target, "injected_delay_ms": delay})
                # Counts application JSON bytes; MQTT/TCP headers and ACKs are excluded.
                size = len(json.dumps(envelope, allow_nan=False, separators=(",", ":")).encode())
                envelope["payload_bytes"] += size
                conn.publish(topic, envelope)
            except (ValueError, KeyError, TypeError) as error:
                logging.warning("Rejected invalid stage input (%s)", type(error).__name__)
    except KeyboardInterrupt:
        pass
    finally:
        conn.close()


class MQTTOrchestrator:
    def __init__(self, host="localhost", port=1883, mode="decentralized", timeout=10,
                 prefix="iot-defense/test", allow_missing: bool = False):
        if mode not in ("centralized", "decentralized") or not 0 < timeout <= 600:
            raise ValueError("Invalid mode or timeout")
        self.mode, self.timeout = mode, timeout
        self.root = f"{prefix}/{mode}"
        self.run_id = uuid.uuid4().hex
        self.reply_topic = f"{self.root}/results/{self.run_id}"
        self.conn = MQTTConnection(host, port, [self.reply_topic])
        required = set(ROLES) - ({"coordinator"} if mode == "decentralized" else set())
        try:
            deadline = time.monotonic() + min(timeout, 10)
            next_probe = 0.0
            while required and time.monotonic() < deadline:
                now = time.monotonic()
                if now >= next_probe:
                    for role in sorted(required):
                        self.conn.publish(f"{self.root}/{role}", {"kind": "probe", "reply_topic": self.reply_topic})
                    next_probe = now + .25
                try:
                    wait = min(deadline, next_probe) - time.monotonic()
                    _, reply = self.conn.inbox.get(timeout=max(.001, wait))
                    required.discard(reply.get("ready"))
                except queue.Empty:
                    continue
            self.missing = sorted(required)
            if required and not allow_missing:
                raise TimeoutError("Agents not ready: " + ", ".join(self.missing))
        except Exception:
            self.close()
            raise

    def process(self, event: Telemetry) -> Result:
        started = time.perf_counter()
        envelope = {"run_id": self.run_id, "event_id": event.event_id, "telemetry": event.public(),
                    "reply_topic": self.reply_topic, "trace": [{"sender": "collector", "target": "telemetry"}], "payload_bytes": 0}
        envelope["payload_bytes"] = len(json.dumps(envelope, separators=(",", ":")).encode())
        self.conn.publish(f"{self.root}/telemetry", envelope)
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                _, reply = self.conn.inbox.get(timeout=max(.001, deadline - time.monotonic()))
            except queue.Empty:
                break
            if reply.get("event_id") != event.event_id or reply.get("run_id") != self.run_id:
                continue
            assessed = Assessment(**reply["assessment"])
            return Result(event, Detection(**reply["detection"]), assessed, Recommendation(**reply["proposal"]),
                          len(reply["trace"]), reply["payload_bytes"], (time.perf_counter() - started) * 1000,
                          self.missing, bool(self.missing) or assessed.threat == "unknown", self.mode,
                          diagnostics={"transport": "mqtt", "trace": reply["trace"], **reply.get("diagnostics", {})})
        return Result(event, Detection(False, ("analysis_unavailable",), 0),
                      Assessment("unknown", "unknown", "MQTT pipeline timeout; no action executed"),
                      Recommendation("manual_review", "Check worker and broker availability"),
                      1, envelope["payload_bytes"], (time.perf_counter() - started) * 1000,
                      self.missing, True, self.mode,
                      diagnostics={"transport": "mqtt", "timeout": True, "accounting": "collector_only_partial_trace"})

    def close(self):
        self.conn.close()
