"""Deterministic, synthetic test telemetry: not a real dataset or MQTT feed."""
from __future__ import annotations
import random
from .models import Telemetry

SCENARIOS = ("normal", "sensor_fault", "communication_failure", "traffic_spike", "false_alarm")

def make_event(scenario: str, index: int, rng: random.Random) -> Telemetry:
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario}")
    temperature = round(rng.uniform(19, 29), 2)
    humidity = round(rng.uniform(35, 65), 2)
    pps = rng.randint(8, 70)
    loss = round(rng.uniform(0, 1.9), 2)
    online = True
    truth = "none"
    if scenario == "sensor_fault":
        temperature = round(rng.uniform(85, 110), 2)
        truth = "sensor_fault"
    elif scenario == "communication_failure":
        loss = round(rng.uniform(28, 75), 2)
        online = False
        truth = "communication_failure"
    elif scenario == "traffic_spike":
        pps = rng.randint(350, 700)
        truth = "traffic_spike"
    elif scenario == "false_alarm":
        # Legitimate short burst (not malicious); deliberately tests specificity.
        pps = rng.randint(220, 275)
    return Telemetry(f"ev-{index:05d}", scenario, f"sensor-{index % 8:02d}",
                     temperature, humidity, pps, loss, online, truth != "none", truth)

def make_dataset(per_scenario: int = 20, seed: int = 42) -> list[Telemetry]:
    if per_scenario <= 0:
        raise ValueError("per_scenario must be positive")
    rng = random.Random(seed)
    events = [make_event(s, i * len(SCENARIOS) + j, rng)
              for i in range(per_scenario) for j, s in enumerate(SCENARIOS)]
    rng.shuffle(events)
    return events
