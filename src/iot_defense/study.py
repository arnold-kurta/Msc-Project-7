"""Paired multi-seed ablations, bootstrap intervals and fault/threshold studies."""
from __future__ import annotations

import itertools
import json
import random
from pathlib import Path
from statistics import mean

from .agents import AnomalyAgent, Thresholds
from .experiment import percentile, summarize
from .intelligence import CentroidDetector, CentralizedLLM, LLMClient, LLMThreatAgent, PROMPT_VERSION
from .mqtt_runtime import DelayedMeter, NetworkProfile, ROLES
from .orchestrator import Orchestrator
from .safety import simulate_approved_recovery
from .simulation import make_dataset


def paired_statistics(left: list[float], right: list[float], seed: int = 0, draws: int = 2000) -> dict:
    if len(left) != len(right) or not left:
        raise ValueError("Paired samples must have equal, positive length")
    differences = [a - b for a, b in zip(left, right)]
    rng = random.Random(seed)
    bootstrap = [mean(rng.choices(differences, k=len(differences))) for _ in range(draws)]
    observed = abs(mean(differences))
    if len(differences) <= 16:
        null = [abs(mean(d * sign for d, sign in zip(differences, signs)))
                for signs in itertools.product((-1, 1), repeat=len(differences))]
        p = sum(value >= observed - 1e-12 for value in null) / len(null)
        method = "exact_paired_sign_flip"
    else:
        extreme = sum(abs(mean(d * rng.choice((-1, 1)) for d in differences)) >= observed - 1e-12 for _ in range(draws))
        p = (extreme + 1) / (draws + 1)
        method = "monte_carlo_paired_sign_flip"
    return {"n_pairs": len(differences), "mean_difference": mean(differences),
            "bootstrap_95_ci": [percentile(bootstrap, .025), percentile(bootstrap, .975)],
            "p_value_two_sided": p, "method": method,
            "warning": "Exploratory; no multiple-comparison correction; small seed counts have low power"}


def run_study(output: str | Path, seeds=(20, 42, 100), per_scenario=30,
              thresholds=(150.0, 200.0, 300.0), fault_rates=(0.0, .1, .3),
              delays=(0.0, 20.0, 100.0), simulate_approval=False, llm_model: str | None = None) -> dict:
    seeds = tuple(seeds)
    if len(seeds) < 2 or len(set(seeds)) != len(seeds):
        raise ValueError("Use at least two distinct seeds")
    if per_scenario < 1:
        raise ValueError("per_scenario must be positive")
    for threshold in thresholds:
        Thresholds(packets_per_sec=threshold)
    for rate in fault_rates:
        NetworkProfile(drop_rate=rate)
    for delay in delays:
        NetworkProfile(delay_ms=delay)
    path = Path(output)
    path.mkdir(parents=True, exist_ok=True)
    dataset_info = {"name": "project_simulator", "training": "separate seed + 1000003"}
    config = {"seeds": seeds, "per_scenario": per_scenario, "dataset": dataset_info,
              "thresholds_pps": thresholds, "agent_failure_rates": fault_rates, "delays_ms": delays,
              "transport": "logical_with_virtual_delay", "approval": "simulated_reviewer" if simulate_approval else "none",
              "llm_model": llm_model, "prompt_version": PROMPT_VERSION if llm_model else None,
              "llm_budget": "256 output tokens per call; detector-gated variants may use fewer calls",
              "statistics_unit": "seed"}
    report = {"experiment": config, "runs": [], "comparisons": {}}
    per_variant: dict[str, list[dict]] = {}
    with (path / "events.jsonl").open("w", encoding="utf-8") as log:
        for seed in seeds:
            training = make_dataset(max(per_scenario, 40), seed + 1000003)
            dataset = make_dataset(per_scenario, seed)
            ml = CentroidDetector.fit(training)
            (path / f"model-{seed}.json").write_text(json.dumps(ml.model, indent=2), encoding="utf-8")
            # One-factor-at-a-time sensitivity avoids confounding fault and threshold changes.
            variants = []
            for mode in ("decentralized", "centralized"):
                variants.append((f"{mode}_ml", mode, "ml", 200.0, None, 0, 0, False))
                variants.append((f"{mode}_rules", mode, "rules", 200.0, None, 0, 0, False))
                for agent in ROLES:
                    for rate in fault_rates:
                        if rate:
                            variants.append((f"{mode}_failure_{agent}_{rate:g}", mode, "ml", 200.0, agent, rate, 0, False))
                for delay in delays:
                    if delay:
                        variants.append((f"{mode}_delay_{delay:g}", mode, "ml", 200.0, None, 0, delay, False))
                for threshold in thresholds:
                    if threshold != 200:
                        variants.append((f"{mode}_threshold_{threshold:g}", mode, "rules", threshold, None, 0, 0, False))
            if llm_model:
                variants.append(("centralized_llm", "centralized", "llm", 200, None, 0, 0, False))
                variants.append(("ml_llm", "decentralized", "ml", 200, None, 0, 0, True))
                variants.append(("rules_llm", "decentralized", "rules", 200, None, 0, 0, True))
            for name, mode, kind, threshold, fault_agent, rate, delay, use_llm_threat in variants:
                rng = random.Random(seed)
                results = []
                central_llm = CentralizedLLM(LLMClient(llm_model, seed=seed)) if kind == "llm" else None
                threat = LLMThreatAgent(LLMClient(llm_model, seed=seed)) if use_llm_threat else None
                for event in dataset:
                    failures = {fault_agent} if fault_agent and rng.random() < rate else set()
                    meter = DelayedMeter(NetworkProfile(delay, delay / 2, seed=seed), event.event_id)
                    runner = Orchestrator(mode, failures, detector=ml if kind == "ml" else AnomalyAgent(Thresholds(packets_per_sec=threshold)),
                                          threat_agent=threat, transport=lambda: meter)
                    result = central_llm.process(event) if central_llm else runner.process(event)
                    result.diagnostics.update(local_processing_ms=result.response_ms, virtual_network_ms=meter.delay_ms,
                                              latency_clock="local_processing_plus_virtual_transport")
                    result.response_ms += meter.delay_ms
                    if simulate_approval:
                        result.recovery = simulate_approved_recovery(result)
                    results.append(result)
                    record = result.as_record()
                    record.update(variant=name, seed=seed)
                    log.write(json.dumps(record, ensure_ascii=False) + "\n")
                stats = summarize(results)
                per_variant.setdefault(name, []).append(stats)
                report["runs"].append({"seed": seed, "variant": name, "metrics": stats})
    primary = "decentralized_ml"
    for name, runs in per_variant.items():
        if name != primary:
            report["comparisons"][f"{primary}_minus_{name}"] = paired_statistics(
                [r["f1"] or 0 for r in per_variant[primary]], [r["f1"] or 0 for r in runs])
    report["aggregate"] = {name: {metric: mean(r[metric] for r in runs if r[metric] is not None)
                                 if any(r[metric] is not None for r in runs) else None
                                 for metric in ("f1", "threat_macro_f1", "task_completion_rate", "response_ms_mean", "incident_recovery_rate")}
                           for name, runs in per_variant.items()}
    (path / "summary.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report
