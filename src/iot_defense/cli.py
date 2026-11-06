"""Command line interface: python -m iot_defense.cli ..."""
import argparse
import json
from .experiment import run_experiments
from .orchestrator import Orchestrator
from .simulation import make_dataset

def main():
    parser = argparse.ArgumentParser(description="Safe simulated IoT multi-agent defense")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="Show one event and a response proposal")
    demo.add_argument("--mode", choices=["centralized", "decentralized"], default="decentralized")
    demo.add_argument("--scenario", choices=["normal", "sensor_fault", "communication_failure", "traffic_spike", "false_alarm"], default="traffic_spike")
    exp = sub.add_parser("experiment", help="Run reproducible experiments")
    exp.add_argument("--output", default="results")
    exp.add_argument("--seed", type=int, default=42)
    exp.add_argument("--per-scenario", type=int, default=20)
    args = parser.parse_args()
    if args.command == "demo":
        event = next(x for x in make_dataset(1) if x.scenario == args.scenario)
        print(json.dumps(Orchestrator(args.mode).process(event).as_record(), indent=2, ensure_ascii=False))
    else:
        report = run_experiments(args.output, args.per_scenario, args.seed)
        print(json.dumps(report, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
