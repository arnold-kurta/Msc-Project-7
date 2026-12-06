import io
import json
import random
import queue
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from iot_defense.agents import AnomalyAgent, Thresholds, ThreatAgent
from iot_defense.experiment import summarize
from iot_defense.intelligence import CentroidDetector, CentralizedLLM, LLMClient, LLMThreatAgent
from iot_defense.mqtt_runtime import MQTTOrchestrator, NetworkProfile, route, stage_process
from iot_defense.orchestrator import Orchestrator
from iot_defense.safety import ApprovalStore, simulate_approved_recovery, twin_transition
from iot_defense.simulation import make_dataset, make_event
from iot_defense.study import paired_statistics, run_study


def event(scenario="traffic_spike"):
    return make_event(scenario, 1, random.Random(42))


class ResearchTests(unittest.TestCase):
    def test_scenario_and_truth_never_reach_agents(self):
        public = event().public()
        self.assertFalse({"scenario", "truth_anomaly", "truth_threat", "source"} & public.keys())
        model = CentroidDetector.fit(make_dataset(40, 1000))
        original = model.detect(public)
        altered = replace(event(), scenario="normal", truth_anomaly=False, truth_threat="none").public()
        self.assertEqual(original, model.detect(altered))

    def test_ml_generalizes_to_separate_synthetic_seed(self):
        model = CentroidDetector.fit(make_dataset(40, 1000))
        stats = summarize([Orchestrator(detector=model).process(e) for e in make_dataset(10, 4)])
        self.assertGreater(stats["f1"], .9)
        self.assertEqual(CentroidDetector(json.loads(json.dumps(model.model))).detect(event().public()), model.detect(event().public()))

    def test_bad_ml_inputs_are_rejected(self):
        model = CentroidDetector.fit(make_dataset(4, 1))
        with self.assertRaises(ValueError):
            model.detect({"features": {"x": float("nan")}})
        with self.assertRaises(ValueError):
            model.detect({"features": {"different_schema": 1}})
        with self.assertRaises(ValueError):
            CentroidDetector.fit([event("normal")])

    def test_threshold_sensitivity_is_real(self):
        data = event("false_alarm").public()
        self.assertTrue(AnomalyAgent().detect(data).anomalous)
        self.assertFalse(AnomalyAgent(Thresholds(packets_per_sec=300)).detect(data).anomalous)
        for kwargs in ({"packets_per_sec": 0}, {"temperature_low": 100}, {"loss_pct": float("nan")}):
            with self.assertRaises(ValueError):
                Thresholds(**kwargs)

    def test_network_profiles_are_seeded_and_validated(self):
        p = NetworkProfile(20, 10, .1, 42)
        self.assertEqual(p.sample("ev1", "anomaly"), p.sample("ev1", "anomaly"))
        self.assertTrue(10 <= p.sample("ev1", "anomaly")[0] <= 30)
        self.assertTrue(NetworkProfile(drop_rate=1).sample("e", "a")[1])
        for kwargs in ({"delay_ms": -1}, {"drop_rate": 2}, {"jitter_ms": float("inf")}):
            with self.assertRaises(ValueError):
                NetworkProfile(**kwargs)

    def test_mqtt_stages_and_routing(self):
        envelope = {"telemetry": {**event().public(), "truth_threat": "traffic_spike", "scenario": "traffic_spike"}}
        for role in ("telemetry", "anomaly", "threat", "response"):
            stage_process(role, envelope, AnomalyAgent(), ThreatAgent())
            self.assertEqual(route("centralized", role, envelope), "coordinator")
            self.assertEqual(route("decentralized", role, envelope), route("centralized", "coordinator", envelope))
        self.assertEqual(envelope["assessment"]["threat"], "traffic_spike")
        self.assertNotIn("truth_threat", envelope["telemetry"])
        self.assertNotIn("scenario", envelope["telemetry"])
        self.assertFalse(envelope["proposal"]["executed"])

    def test_readiness_recovers_from_probes_sent_before_workers_subscribe(self):
        class StartingWorkers:
            def __init__(self):
                self.inbox = queue.Queue()
                self.probes = {}

            def publish(self, topic, payload):
                role = topic.rsplit("/", 1)[1]
                self.probes[role] = self.probes.get(role, 0) + 1
                if self.probes[role] >= 2:
                    self.inbox.put(("reply", {"ready": role}))

            def close(self):
                pass

        connection = StartingWorkers()
        with patch("iot_defense.mqtt_runtime.MQTTConnection", return_value=connection):
            runner = MQTTOrchestrator(timeout=1)
            self.addCleanup(runner.close)
        self.assertEqual(runner.missing, [])
        self.assertEqual(set(connection.probes), {"telemetry", "anomaly", "threat", "response"})
        self.assertTrue(all(attempts >= 2 for attempts in connection.probes.values()))

    def test_paired_statistics_known_exact_case(self):
        equal = paired_statistics([1, 1], [1, 1], draws=100)
        self.assertEqual(equal["bootstrap_95_ci"], [0, 0])
        self.assertEqual(equal["p_value_two_sided"], 1)
        different = paired_statistics([1] * 6, [0] * 6, draws=100)
        self.assertEqual(different["p_value_two_sided"], 2 / 64)
        self.assertEqual(different["mean_difference"], 1)

    def test_study_emits_paired_runs_and_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_study(directory, seeds=(1, 2), per_scenario=1,
                               thresholds=(300,), fault_rates=(1,), delays=(20,), simulate_approval=True)
            self.assertEqual(result["aggregate"]["centralized_failure_coordinator_1"]["task_completion_rate"], 0)
            self.assertEqual(result["aggregate"]["decentralized_failure_coordinator_1"]["task_completion_rate"], 1)
            self.assertEqual(result["aggregate"]["decentralized_failure_response_1"]["task_completion_rate"], 0)
            records = [json.loads(line) for line in (Path(directory) / "events.jsonl").read_text().splitlines()]
            healthy = next(r for r in records if r["variant"] == "decentralized_ml" and r["ground_truth"]["anomaly"])
            self.assertEqual(healthy["metrics"]["clock"], "virtual_test_environment")
            self.assertTrue(healthy["metrics"]["recovery_success"])
            with self.assertRaises(ValueError):
                run_study(directory, seeds=(1, 1))


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = ApprovalStore(Path(self.directory.name) / "audit.sqlite")
        self.result = Orchestrator().process(event())
        self.request_id = self.store.request(self.result)

    def test_approval_is_required_and_execution_is_single_use(self):
        with self.assertRaises(ValueError):
            self.store.execute(self.request_id)
        self.store.decide(self.request_id, True, "human-operator")
        outcome = self.store.execute(self.request_id)
        self.assertTrue(outcome["recovery_success"])
        self.assertGreaterEqual(outcome["recovery_ms"], outcome["containment_ms"])
        self.assertGreaterEqual(outcome["containment_ms"], outcome["approval_wait_ms"])
        with self.assertRaises(ValueError):
            self.store.execute(self.request_id)

    def test_rejection_and_expiration(self):
        self.store.decide(self.request_id, False, "human")
        with self.assertRaises(ValueError):
            self.store.execute(self.request_id)
        expired = self.store.request(self.result)
        with self.store.connect() as db:
            db.execute("UPDATE requests SET expires_ns=0 WHERE id=?", (expired,))
        with self.assertRaises(ValueError):
            self.store.decide(expired, True, "human")

    def test_proposal_tampering_is_rejected(self):
        self.store.decide(self.request_id, True, "human")
        with self.store.connect() as db:
            db.execute("UPDATE requests SET payload='{}' WHERE id=?", (self.request_id,))
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.store.execute(self.request_id)

    def test_concurrent_execution_happens_once(self):
        self.store.decide(self.request_id, True, "human")
        def attempt(_):
            try:
                self.store.execute(self.request_id)
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt, range(2))), 1)

    def test_only_allowlisted_synthetic_test_devices(self):
        with self.assertRaises(ValueError):
            ApprovalStore(Path(self.directory.name) / "other.sqlite", "production")
        with self.assertRaises(ValueError):
            twin_transition(replace(event(), source="external_device"), "review_traffic")
        with self.assertRaises(ValueError):
            twin_transition(event(), "run_shell")
        with self.assertRaises(ValueError):
            self.store.request(Orchestrator().process(event("normal")))

    def test_recovery_does_not_consult_ground_truth(self):
        original = twin_transition(event("sensor_fault"), "inspect_sensor")
        changed = twin_transition(replace(event("sensor_fault"), truth_threat="none", truth_anomaly=False), "inspect_sensor")
        self.assertEqual(original["after"], changed["after"])
        self.assertFalse(twin_transition(event("sensor_fault"), "review_traffic")["recovery_success"])

    def test_virtual_reviewer_is_explicit_and_false_intervention_counted(self):
        result = Orchestrator().process(event("false_alarm"))
        result.recovery = simulate_approved_recovery(result)
        self.assertEqual(result.recovery["approval_kind"], "simulated_reviewer")
        self.assertTrue(result.recovery["unnecessary_intervention"])
        self.assertEqual(summarize([result])["unnecessary_interventions"], 1)


class LLMTests(unittest.TestCase):
    def response(self, **changes):
        decision = {"anomalous": True, "threat": "traffic_spike", "severity": "medium", "rationale": "High packet rate"}
        decision.update(changes)
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(decision)}}],
                                     "usage": {"total_tokens": 30}}).encode())

    def test_valid_llm_response_and_no_metadata_leakage(self):
        with patch("urllib.request.urlopen", return_value=self.response()) as call:
            result = CentralizedLLM(LLMClient("test-model")).process(event())
        self.assertEqual(result.assessment.threat, "traffic_spike")
        sent = json.loads(call.call_args.args[0].data)
        telemetry = json.loads(sent["messages"][1]["content"])
        self.assertFalse({"scenario", "truth_anomaly", "truth_threat", "device_id", "event_id", "source"} & telemetry.keys())
        self.assertFalse(result.recommendation.executed)
        self.assertEqual(result.diagnostics["usage"]["total_tokens"], 30)

    def test_invalid_or_unavailable_llm_falls_back(self):
        for decision in ({"anomalous": "true"}, {"threat": "run_shell"}, {"extra": "execute"}, {"severity": "none"}):
            with patch("urllib.request.urlopen", return_value=self.response(**decision)):
                result = CentralizedLLM(LLMClient("test-model")).process(event())
            self.assertTrue(result.degraded)
            self.assertEqual(result.recommendation.action, "manual_review")
        with patch("urllib.request.urlopen", side_effect=TimeoutError("secret provider response")):
            result = CentralizedLLM(LLMClient("test-model")).process(event())
        self.assertNotIn("secret", json.dumps(result.as_record()))

    def test_gated_llm_skips_normal_events(self):
        with patch("urllib.request.urlopen") as call:
            runner = Orchestrator(threat_agent=LLMThreatAgent(LLMClient("test-model")))
            result = runner.process(event("normal"))
            call.assert_not_called()
        self.assertEqual(result.diagnostics["calls"], 0)

    def test_failed_stage_does_not_reuse_prior_token_usage(self):
        runner = Orchestrator(threat_agent=LLMThreatAgent(LLMClient("test-model")))
        with patch("urllib.request.urlopen", return_value=self.response()):
            self.assertEqual(runner.process(event()).diagnostics["calls"], 1)
        runner.failed_agents = {"threat"}
        result = runner.process(event())
        self.assertEqual(result.diagnostics.get("calls", 0), 0)

    def test_invalid_json_and_truncated_results_fall_back(self):
        for raw in (b'{broken', b'[]', b'{"choices": []}', b'{"choices": [1]}',
                    b'{"choices": [{"message": null}]}',
                    b'{"choices": [{"finish_reason": "length"}]}'):
            with patch("urllib.request.urlopen", return_value=io.BytesIO(raw)):
                result = CentralizedLLM(LLMClient("test-model")).process(event())
            self.assertEqual(result.recommendation.action, "manual_review")


if __name__ == "__main__":
    unittest.main()
