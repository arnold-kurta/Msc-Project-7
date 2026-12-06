"""Repeatable offline experiment runner and transparent metrics."""
from __future__ import annotations
import json
from pathlib import Path
from statistics import mean, median
from .models import Result
from .orchestrator import Orchestrator
from .simulation import make_dataset

def safe_div(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = (len(ordered) - 1) * q
    low = int(index)
    high = min(low + 1, len(ordered) - 1)
    return round(ordered[low] + (ordered[high] - ordered[low]) * (index - low), 4)

def summarize(results: list[Result]) -> dict:
    n = len(results)
    tp = sum(r.event.truth_anomaly and r.detection.anomalous for r in results)
    tn = sum(not r.event.truth_anomaly and not r.detection.anomalous for r in results)
    fp = sum(not r.event.truth_anomaly and r.detection.anomalous for r in results)
    fn = sum(r.event.truth_anomaly and not r.detection.anomalous for r in results)
    valid_threat = [r for r in results if r.event.truth_anomaly]
    threat_correct = sum(r.assessment.threat == r.event.truth_threat for r in valid_threat)
    labels = sorted({r.event.truth_threat for r in results})
    macro_scores = []
    for label in labels:
        correct = sum(r.event.truth_threat == label and r.assessment.threat == label for r in results)
        wrong_positive = sum(r.event.truth_threat != label and r.assessment.threat == label for r in results)
        missed = sum(r.event.truth_threat == label and r.assessment.threat != label for r in results)
        macro_scores.append(safe_div(2 * correct, 2 * correct + wrong_positive + missed) or 0)
    executed = [r for r in results if r.recovery and r.recovery.get("actuator_executed")]
    contained = [r for r in executed if r.recovery.get("containment_ms") is not None]
    recovered = [r for r in executed if r.recovery.get("recovery_ms") is not None]
    incident_recoveries = [r for r in executed if r.event.truth_anomaly]
    by_scenario = {}
    for scenario in sorted({r.event.scenario for r in results}):
        items = [r for r in results if r.event.scenario == scenario]
        by_scenario[scenario] = {
            "events": len(items),
            "detected": sum(r.detection.anomalous for r in items),
            "false_alarms": sum(not r.event.truth_anomaly and r.detection.anomalous for r in items),
            "response_ms_mean": round(mean(r.response_ms for r in items), 4),
        }
    return {
        "events": n,
        "confusion_matrix": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "anomaly_accuracy": safe_div(tp+tn, n),
        "precision": safe_div(tp, tp+fp),
        "f1": safe_div(2 * tp, 2 * tp + fp + fn),
        "threat_macro_f1": round(mean(macro_scores), 4) if macro_scores else None,
        "recall_detection_rate": safe_div(tp, tp+fn),
        "false_alarms": fp,
        "false_positive_rate": safe_div(fp, fp+tn),
        "threat_classification_accuracy_on_true_incidents": safe_div(threat_correct, len(valid_threat)),
        "response_ms_mean": round(mean(r.response_ms for r in results), 4) if n else None,
        "response_ms_median": round(median(r.response_ms for r in results), 4) if n else None,
        "response_ms_p95": percentile([r.response_ms for r in results], .95),
        "task_completion_rate": safe_div(sum(r.assessment.threat != "unknown" and r.recommendation.action != "manual_review" for r in results), n),
        "messages_total": sum(r.messages for r in results),
        "messages_per_event": round(mean(r.messages for r in results), 2) if n else None,
        "bytes_total": sum(r.bytes_sent for r in results),
        "bytes_per_event": round(mean(r.bytes_sent for r in results), 2) if n else None,
        "graceful_fallback_rate": safe_div(sum(r.recommendation.action == "manual_review" or r.assessment.threat != "unknown" for r in results), n),
        "containment_time_ms": round(mean(r.recovery["containment_ms"] for r in contained), 4) if contained else None,
        "containment_reason": "Virtual test actuator with simulated reviewer" if executed else "No containment action was executed",
        "recovery_ms_mean": round(mean(r.recovery["recovery_ms"] for r in recovered), 4) if recovered else None,
        "actuator_attempts": len(executed),
        "containment_success_rate_on_attempts": safe_div(len(contained), len(executed)),
        "recovery_success_on_attempted_incidents": safe_div(sum(bool(r.recovery.get("recovery_success")) for r in incident_recoveries), len(incident_recoveries)),
        "incident_recovery_rate": safe_div(sum(bool(r.recovery.get("recovery_success")) for r in incident_recoveries), len(valid_threat)) if any(r.recovery and r.event.source == "synthetic" for r in results) else None,
        "unnecessary_interventions": sum(bool(r.recovery.get("unnecessary_intervention")) for r in executed),
        "llm_calls": sum(r.diagnostics.get("calls", 0) for r in results),
        "llm_total_tokens": sum(r.diagnostics.get("usage", {}).get("total_tokens", 0) for r in results),
        "by_scenario": by_scenario,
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
            for item in results:
                record = item.as_record()
                record["variant"] = name
                out.write(json.dumps(record, ensure_ascii=False) + "\n")
    (path / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary
