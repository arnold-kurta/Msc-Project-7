"""Command line interface: python -m iot_defense.cli ..."""
import argparse
import json
import logging
import os
from pathlib import Path
from .agents import AnomalyAgent
from .experiment import run_experiments
from .orchestrator import Orchestrator
from .simulation import make_dataset
from .intelligence import CentroidDetector, CentralizedLLM, LLMClient, LLMThreatAgent
from .mqtt_runtime import MQTTOrchestrator, NetworkProfile, ROLES, run_worker
from .safety import ApprovalStore, simulate_approved_recovery
from .study import run_study

def main():
    parser = argparse.ArgumentParser(description="Safe simulated IoT multi-agent defense")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="Show one event and a response proposal")
    demo.add_argument("--mode", choices=["centralized", "decentralized"], default="decentralized")
    demo.add_argument("--scenario", choices=["normal", "sensor_fault", "communication_failure", "traffic_spike", "false_alarm"], default="traffic_spike")
    demo.add_argument("--backend", choices=["rules", "ml", "llm"], default="rules")
    demo.add_argument("--llm-model", default=os.getenv("IOT_LLM_MODEL"))
    demo.add_argument("--queue-db", help="Queue the test proposal for human approval")
    exp = sub.add_parser("experiment", help="Run reproducible experiments")
    exp.add_argument("--output", default="results")
    exp.add_argument("--seed", type=int, default=20)
    exp.add_argument("--per-scenario", type=int, default=30)
    study = sub.add_parser("study", help="Paired multi-seed ablations and sensitivity experiments")
    study.add_argument("--output", default="results/study")
    study.add_argument("--seeds", nargs="+", type=int, default=[20, 42, 100])
    study.add_argument("--per-scenario", type=int, default=30)
    study.add_argument("--thresholds", nargs="+", type=float, default=[150, 200, 300])
    study.add_argument("--fault-rates", nargs="+", type=float, default=[0, .1, .3])
    study.add_argument("--delays", nargs="+", type=float, default=[0, 20, 100])
    study.add_argument("--simulate-approval", action="store_true", help="Evaluate recovery with a simulated reviewer and virtual clock")
    study.add_argument("--llm-model", help="Enable real LLM ablations using the configured endpoint")
    worker = sub.add_parser("worker", help="Run one independent MQTT agent process")
    worker.add_argument("--role", choices=ROLES, required=True)
    worker.add_argument("--ml-model", help="Fitted centroid model JSON for anomaly role")
    worker.add_argument("--llm-model", help="Use real LLM assessment in the threat role")
    worker.add_argument("--delay-ms", type=float, default=float(os.getenv("IOT_DELAY_MS", "0")))
    worker.add_argument("--jitter-ms", type=float, default=float(os.getenv("IOT_JITTER_MS", "0")))
    worker.add_argument("--drop-rate", type=float, default=float(os.getenv("IOT_DROP_RATE", "0")))
    worker.add_argument("--network-seed", type=int, default=int(os.getenv("IOT_NETWORK_SEED", "42")))
    mqtt = sub.add_parser("mqtt-experiment", help="Replay telemetry through the real MQTT workers")
    mqtt.add_argument("--output", default="results/mqtt")
    mqtt.add_argument("--seed", type=int, default=20)
    mqtt.add_argument("--per-scenario", type=int, default=2)
    mqtt.add_argument("--timeout", type=float, default=10)
    mqtt.add_argument("--allow-missing", action="store_true", help="Run fault experiments despite unavailable agents")
    mqtt.add_argument("--queue-db")
    mqtt.add_argument("--simulate-approval", action="store_true", help="Measure recovery in the test twin with a simulated reviewer")
    for command in (worker, mqtt):
        command.add_argument("--host", default=os.getenv("IOT_MQTT_HOST", "localhost"))
        command.add_argument("--port", type=int, default=int(os.getenv("IOT_MQTT_PORT", "1883")))
        command.add_argument("--mode", choices=["centralized", "decentralized"], default=os.getenv("IOT_MODE", "decentralized"))
    approvals = sub.add_parser("approvals", help="Local operator decisions and test-only execution")
    approvals.add_argument("operation", choices=["list", "approve", "reject", "execute"])
    approvals.add_argument("--db", default="results/approvals.sqlite")
    approvals.add_argument("--id")
    approvals.add_argument("--reviewer")
    approvals.add_argument("--environment", choices=["test"], default="test")
    args = parser.parse_args()
    try:
        execute(args)
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(2, f"{type(error).__name__}: {error}\n")


def execute(args):
    if args.command == "demo":
        event = next(x for x in make_dataset(1) if x.scenario == args.scenario)
        if args.backend == "llm":
            runner = CentralizedLLM(LLMClient(args.llm_model))
        else:
            detector = CentroidDetector.fit(make_dataset(40, 1000045)) if args.backend == "ml" else None
            runner = Orchestrator(args.mode, detector=detector)
        result = runner.process(event)
        record = result.as_record()
        if args.queue_db:
            record["approval_id"] = ApprovalStore(args.queue_db).request(result)
        print(json.dumps(record, indent=2, ensure_ascii=False))
    elif args.command == "experiment":
        report = run_experiments(args.output, args.per_scenario, args.seed)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.command == "study":
        report = run_study(args.output, args.seeds, args.per_scenario, args.thresholds,
                           args.fault_rates, args.delays, args.simulate_approval, args.llm_model)
        print(json.dumps({"summary": str(Path(args.output) / "summary.json"), "aggregate": report["aggregate"]}, indent=2))
    elif args.command == "worker":
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        detector = CentroidDetector(json.loads(Path(args.ml_model).read_text())) if args.ml_model else AnomalyAgent()
        threat = LLMThreatAgent(LLMClient(args.llm_model)) if args.llm_model else None
        run_worker(args.role, args.host, args.port, args.mode,
                   NetworkProfile(args.delay_ms, args.jitter_ms, args.drop_rate, args.network_seed), detector, threat)
    elif args.command == "mqtt-experiment":
        from .experiment import summarize
        dataset = make_dataset(args.per_scenario, args.seed)
        metadata = {"name": "project_simulator", "seed": args.seed, "per_scenario": args.per_scenario}
        path = Path(args.output)
        path.mkdir(parents=True, exist_ok=True)
        store = ApprovalStore(args.queue_db) if args.queue_db else None
        runner = MQTTOrchestrator(args.host, args.port, args.mode, args.timeout, allow_missing=args.allow_missing)
        results = []
        try:
            with (path / "events.jsonl").open("w", encoding="utf-8") as handle:
                for event in dataset:
                    result = runner.process(event)
                    if args.simulate_approval:
                        result.recovery = simulate_approved_recovery(result)
                    results.append(result)
                    record = result.as_record()
                    if store and result.recommendation.action in ("inspect_sensor", "inspect_connectivity", "review_traffic"):
                        record["approval_id"] = store.request(result)
                    handle.write(json.dumps(record) + "\n")
        finally:
            runner.close()
        report = {"experiment": {"transport": "mqtt", "mode": args.mode, "dataset": metadata,
                                 "approval": "simulated_reviewer" if args.simulate_approval else "human_required"},
                  "metrics": summarize(results)}
        (path / "summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
    elif args.command == "approvals":
        store = ApprovalStore(args.db, args.environment)
        if args.operation == "list":
            print(json.dumps(store.list(), indent=2))
        else:
            if not args.id:
                raise ValueError("--id is required")
            if args.operation == "execute":
                print(json.dumps(store.execute(args.id), indent=2))
            else:
                if not args.reviewer:
                    raise ValueError("--reviewer is required")
                store.decide(args.id, args.operation == "approve", args.reviewer)
                print(json.dumps({"id": args.id, "status": "approved" if args.operation == "approve" else "rejected"}))

if __name__ == "__main__":
    main()
