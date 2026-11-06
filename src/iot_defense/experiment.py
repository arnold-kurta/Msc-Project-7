"""Repeatable offline experiment runner and transparent metrics."""
from __future__ import annotations
import json
from collections import Counter
from pathlib import Path
from statistics import mean, median
from .models import Result
from .orchestrator import Orchestrator
from .simulation import make_dataset

def safe_div(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None

def summarize(results: list[Result]) -> dict:
    n = len(results)
    tp = sum(r.event.truth_anomaly and r.detection.anomalous for r in results)
    tn = sum(not r.event.truth_anomaly and not r.detection.anomalous for r in results)
    fp = sum(not r.event.truth_anomaly and r.detection.anomalous for r in results)
    fn = sum(r.event.truth_anomaly and not r.detection.anomalous for r in results)
    valid_threat = [r for r in results if r.event.truth_anomaly]
    threat_correct = sum(r.assessment.threat == r.event.truth_threat for r in valid_threat)
    return {
        "events": n,
        "confusion_matrix": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "anomaly_accuracy": safe_div(tp+tn, n),
        "precision": safe_div(tp, tp+fp),
        "recall_detection_rate": safe_div(tp, tp+fn),
        "false_alarms": fp,
        "false_positive_rate": safe_div(fp, fp+tn),
        "threat_classification_accuracy_on_true_incidents": safe_div(threat_correct, len(valid_threat)),
        "response_ms_mean": round(mean(r.response_ms for r in results), 4) if n else None,
        "response_ms_median": round(median(r.response_ms for r in results), 4) if n else None,
        "messages_total": sum(r.messages for r in results),
        "messages_per_event": round(mean(r.messages for r in results), 2) if n else None,
        "bytes_total": sum(r.bytes_sent for r in results),
        "bytes_per_event": round(mean(r.bytes_sent for r in results), 2) if n else None,
        "graceful_fallback_rate": safe_div(sum(r.recommendation.action == "manual_review" or r.assessment.threat != "unknown" for r in results), n),
        "containment_time_ms": None,
        "containment_reason": "No containment was executed; all recommendations require human approval.",
    }

def run_experiments(output_dir: str | Path, per_scenario: int = 20, seed: int = 42) -> dict:
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    dataset = make_dataset(per_scenario, seed)
    variants = {
        "decentralized": Orchestrator("decentralized"),
        "centralized": Orchestrator("centralized"),
        "decentralized_coordinator_failure": Orchestrator("decentralized", {"coordinator"}),
        "centralized_coordinator_failure": Orchestrator("centralized", {"coordinator"}),
        "decentralized_threat_failure": Orchestrator("decentralized", {"threat"}),
    }
    summary: dict = {"experiment": {"seed": seed, "per_scenario": per_scenario, "events_per_variant": len(dataset), "dataset": "synthetic"}, "variants": {}}
    with (path / "events.jsonl").open("w", encoding="utf-8") as out:
        for name, runner in variants.items():
            results = [runner.process(e) for e in dataset]
            summary["variants"][name] = summarize(results)
            summary["variants"][name]["by_scenario"] = {
                key: {"events": value, "detected": sum(r.detection.anomalous for r in results if r.event.scenario == key)}
                for key, value in sorted(Counter(r.event.scenario for r in results).items())
            }
            for item in results:
                record = item.as_record()
                record["variant"] = name
                out.write(json.dumps(record, ensure_ascii=False) + "\n")
    (path / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary
