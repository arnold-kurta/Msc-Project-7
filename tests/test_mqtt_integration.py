"""Opt-in real broker/worker tests; the CI Compose job enables these."""
import os
import random
import unittest

from iot_defense.mqtt_runtime import MQTTOrchestrator
from iot_defense.simulation import make_event


@unittest.skipUnless(os.getenv("IOT_MQTT_TEST_HOST"), "Requires running MQTT worker services")
class MQTTIntegrationTests(unittest.TestCase):
    def test_real_pipeline_or_injected_outage(self):
        mode = os.getenv("IOT_MODE", "decentralized")
        outage = os.getenv("IOT_EXPECT_TIMEOUT") == "1"
        runner = MQTTOrchestrator(os.environ["IOT_MQTT_TEST_HOST"], mode=mode,
                                  timeout=1 if outage else 10, allow_missing=outage)
        self.addCleanup(runner.close)
        for index, scenario in enumerate(("normal", "sensor_fault", "communication_failure", "traffic_spike", "false_alarm")):
            result = runner.process(make_event(scenario, index, random.Random(42)))
            self.assertFalse(result.recommendation.executed)
            if outage:
                self.assertEqual(result.assessment.threat, "unknown")
                self.assertEqual(result.recommendation.action, "manual_review")
                self.assertTrue(result.diagnostics["timeout"])
            else:
                self.assertEqual(result.detection.anomalous, scenario != "normal")
                self.assertEqual(result.messages, 9 if mode == "centralized" else 5)
                self.assertEqual(result.diagnostics["transport"], "mqtt")
                injected = sum(hop.get("injected_delay_ms", 0) for hop in result.diagnostics["trace"])
                self.assertGreaterEqual(injected, float(os.getenv("IOT_EXPECT_MIN_DELAY", "0")))
                self.assertGreaterEqual(result.response_ms, injected)


if __name__ == "__main__":
    unittest.main()
