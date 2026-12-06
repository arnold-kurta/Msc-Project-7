"""Validate MQTT processing, coordinator failures and message impairments in Docker."""
import argparse
import json
import os
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", default="results/docker-validation/report.json")
    parser.add_argument("--per-scenario", type=int, default=2)
    args = parser.parse_args()
    if args.per_scenario < 1:
        parser.error("--per-scenario must be positive")
    root = Path(__file__).resolve().parents[1]
    project = "iot-defense-validation-" + uuid.uuid4().hex[:8]
    env = {**os.environ, "COMPOSE_PROFILES": "", "IOT_MQTT_PORT": "0", "IOT_DROP_RATE": "0",
           "IOT_DELAY_MS": "0", "IOT_JITTER_MS": "0", "IOT_SIMULATION_SEED": "20",
           "IOT_PER_SCENARIO": str(args.per_scenario)}
    checks = []
    experiments = {}
    report_path = (root / args.report).resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)

    def compose(*arguments, capture=False):
        return subprocess.run(["docker", "compose", "-p", project, *arguments], cwd=root,
                              env=env, check=True, text=True, capture_output=capture)

    def check(name, timeout=False, minimum_delay=0):
        compose("run", "--rm", "--no-deps", "-v", f"{root / 'tests'}:/tests:ro",
                "-e", "IOT_MQTT_TEST_HOST=broker", "-e", f"IOT_EXPECT_TIMEOUT={int(timeout)}",
                "-e", f"IOT_EXPECT_MIN_DELAY={minimum_delay}", "--entrypoint", "python", "telemetry",
                "-m", "unittest", "discover", "-s", "/tests", "-p", "test_mqtt_integration.py", "-v")
        checks.append({"check": name, "passed": True})

    def collect(name, source):
        destination = report_path.parent / "mqtt" / name
        destination.mkdir(parents=True, exist_ok=True)
        compose("cp", f"simulator:/results/{source}/.", str(destination))
        summary = json.loads((destination / "summary.json").read_text(encoding="utf-8"))
        records = [json.loads(line) for line in (destination / "events.jsonl").read_text(encoding="utf-8").splitlines()]
        if len(records) != 5 * args.per_scenario:
            raise AssertionError("Unexpected event count")
        for record in records:
            required = {"scenario", "data_source", "input", "ground_truth", "detected_event", "ai_decision", "response_proposal", "metrics"}
            if not required.issubset(record) or record["response_proposal"]["executed"]:
                raise AssertionError("Incomplete event record or unapproved execution")
        if name == "recovery" and not summary["metrics"]["containment_time_ms"]:
            raise AssertionError("Test-environment containment was not recorded")
        experiments[name] = summary

    def record(name, timeout=False, recovery=False):
        command = ["run", "--rm", "--no-deps", "simulator", "mqtt-experiment",
                   "--host", "broker", "--port", "1883", "--output", f"/results/{name}",
                   "--seed", "20", "--per-scenario", str(args.per_scenario), "--timeout", "1" if timeout else "10"]
        if timeout:
            command.append("--allow-missing")
        if recovery:
            command.append("--simulate-approval")
        compose(*command, capture=True)
        collect(name, name)

    try:
        env["IOT_MODE"] = "decentralized"
        compose("--profile", "demo", "up", "-d", "--build")
        compose("wait", "simulator")
        collect("decentralized_healthy", "demo")
        checks.append({"check": "docker_simulator_completed", "passed": True})
        check("decentralized_healthy")
        compose("stop", "coordinator")
        check("decentralized_coordinator_stopped")
        record("decentralized_coordinator_stopped")
        env.update(IOT_MODE="centralized", IOT_DELAY_MS="20", IOT_JITTER_MS="5")
        compose("up", "-d")
        check("centralized_with_injected_delay", minimum_delay=120)
        record("centralized_with_injected_delay")
        compose("stop", "coordinator")
        check("centralized_coordinator_stopped", timeout=True)
        record("centralized_coordinator_stopped", timeout=True)
        env.update(IOT_MODE="decentralized", IOT_DELAY_MS="0", IOT_JITTER_MS="0")
        compose("up", "-d")
        compose("stop", "threat")
        check("decentralized_threat_stopped", timeout=True)
        record("decentralized_threat_stopped", timeout=True)
        env.update(IOT_MODE="decentralized", IOT_DROP_RATE="1", IOT_DELAY_MS="0", IOT_JITTER_MS="0")
        compose("up", "-d")
        check("decentralized_all_application_messages_dropped", timeout=True)
        record("decentralized_all_application_messages_dropped", timeout=True)
        env["IOT_DROP_RATE"] = "0"
        compose("up", "-d")
        record("recovery", recovery=True)
        checks.append({"check": "simulated_recovery_metrics", "passed": True})
    finally:
        compose("down", "--remove-orphans", "--volumes")
    report = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "checks": checks,
              "scope": "Project-generated telemetry, a Docker simulator, Mosquitto and five agent services",
              "experiments": experiments}
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
