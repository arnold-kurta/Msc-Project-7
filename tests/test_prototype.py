import random
import unittest
from iot_defense.simulation import make_dataset, make_event
from iot_defense.orchestrator import Orchestrator
from iot_defense.experiment import summarize

class PrototypeTests(unittest.TestCase):
    def test_scenarios(self):
        for scenario in ("normal", "sensor_fault", "communication_failure", "traffic_spike", "false_alarm"):
            result = Orchestrator().process(make_event(scenario, 1, random.Random(42)))
            self.assertEqual(result.detection.anomalous, scenario != "normal")
            self.assertFalse(result.recommendation.executed)
            self.assertTrue(result.recommendation.requires_approval)

    def test_ground_truth_not_leaked(self):
        event = make_event("sensor_fault", 1, random.Random(0))
        self.assertNotIn("truth_anomaly", event.public())
        self.assertNotIn("truth_threat", event.public())
        self.assertNotIn("scenario", event.public())
        record = Orchestrator().process(event).as_record()
        self.assertEqual(record["scenario"], "sensor_fault")
        self.assertEqual(record["data_source"], "project_simulator")

    def test_failure_degradation(self):
        ev = make_event("traffic_spike", 1, random.Random(1))
        centralized = Orchestrator("centralized", {"coordinator"}).process(ev)
        decentralized = Orchestrator("decentralized", {"coordinator"}).process(ev)
        self.assertEqual(centralized.assessment.threat, "unknown")
        self.assertEqual(decentralized.assessment.threat, "traffic_spike")
        self.assertTrue(decentralized.degraded)

    def test_failure_never_triggers_action(self):
        ev = make_event("traffic_spike", 1, random.Random(1))
        for agent in ("telemetry", "anomaly", "threat", "response", "coordinator"):
            for mode in ("centralized", "decentralized"):
                record = Orchestrator(mode, {agent}).process(ev)
                self.assertFalse(record.recommendation.executed)
                self.assertTrue(record.recommendation.requires_approval)

    def test_summary_and_dataset(self):
        events = make_dataset(3, 42)
        self.assertEqual(len(events), 15)
        stats = summarize([Orchestrator().process(e) for e in events])
        self.assertEqual(stats["confusion_matrix"], {"TP": 9, "TN": 3, "FP": 3, "FN": 0})
        self.assertIsNone(stats["containment_time_ms"])
        self.assertEqual(stats["by_scenario"]["false_alarm"]["false_alarms"], 3)

if __name__ == "__main__":
    unittest.main()
