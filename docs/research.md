# Experiment methodology

## Data source and evaluation boundaries

All experimental telemetry originates in the project's fixed-seed IoT simulator. There is no imported dataset, hardware measurement or third-party training corpus in the default experiment. The optional nearest-centroid detector is fitted only on independently generated simulator readings.

Each seed generates a balanced shuffled holdout shared across variants. ML training uses evaluation seed + 1000003 with at least 40 events per scenario. Labels train the classifier on training rows and score test rows; they never drive test-time decisions. Scenario names are also excluded from agent inputs because they encode the target class.

The scenarios cover normal operation, sensor faults, disconnection/packet loss, traffic spikes and legitimate bursts. Partial-agent failure is a configuration applied to those same events, not a separate ground-truth threat class. Legitimate bursts intentionally reveal the rule detector's false-positive behavior.

## Fault and transport experiments

The offline fault RNG restarts for each variant, matching per-event masks across modes and roles at the same failure rate. Such failures model per-event unavailability. Docker validation separately stops real coordinator and threat services.

Sensitivity changes one factor at a time: traffic threshold, selected failed agent/rate, or transport delay. Offline delays have ±50% uniform jitter. MQTT supports configurable jitter and application-message drop rate. Healthy variants cover zero-rate/zero-delay cases.

Decentralized routing removes coordinator dependence. It does not provide redundancy for the other four required roles. MQTT timeout results record an unavailable assessment and manual-review proposal; retained intermediate state in an offline failure run must not be interpreted as a completed distributed result.

## Metrics

| Metric | Definition / interpretation |
|---|---|
| Accuracy | (TP + TN) / N |
| Precision, recall, F1 | Standard binary anomaly metrics; absent denominator yields null |
| False alarms | FP count and FP / (FP + TN) |
| Threat accuracy | Correct threat / all true incidents; unknown is incorrect |
| Threat macro-F1 | Mean class F1 over ground-truth classes present, including benign; unknown incurs false negatives |
| Task completion | Known assessment and response other than manual review / all events |
| Latency | Local offline elapsed time; plus labelled virtual delay in study; actual collector round-trip for MQTT |
| p50/p95 | Linear-interpolated percentiles |
| Messages/bytes | Application-message count and estimated JSON payload bytes, excluding protocol overhead and retransmissions |
| Containment | Successful test-twin containment from queue creation in operator workflow; response + virtual approval + containment delay in recovery experiments |
| Recovery | Successful restored-state time from the same origin |
| Recovery on attempts | Successful true-incident restorations / attempted true incidents |
| Incident recovery rate | Successful true-incident restorations / all true incidents, including misses |
| Unnecessary interventions | Executed test actions on benign-labelled events |

Default advisory runs retain null containment/recovery times. Failed actions also retain null latency. Approval alone does not establish recovery: after-state must satisfy fixed temperature/link/traffic health criteria. Those criteria do not follow the threshold being tuned. Original proposals and later actuator outcomes are distinct.

Virtual approval (500 ms), containment (50 ms) and recovery (100 ms) are configured assumptions. MQTT response time is measured; adding virtual actuation delays does not create a measurement of physical containment. The trusted-operator workflow timestamps actual transitions of the Python test twin from proposal creation, including approval wait.

## Reproduction and recorded results

Run the baseline, study and Docker validation commands in the README. results/course/baseline contains offline event logs and aggregates. results/course/docker-report.json summarizes actual service experiments; its mqtt subdirectory contains scenario-labelled inputs, assessments, proposals and metrics for every run. Results originate exclusively from the simulator.

The Docker suite starts the simulator without a host package installation, verifies both routing modes, stops the coordinator and a required threat service, injects network delay and complete application-message loss, and evaluates explicitly enabled test recovery. It exports its results before removing its temporary containers and volume.

Healthy rule-based variants should have 80% anomaly accuracy, 100% recall and 100% threat accuracy on true incidents. Their false positives are the legitimate-burst group. A centralized coordinator outage yields incomplete processing; accuracy from correctly labelling benign events is not evidence of successful incident handling.

## Statistical analysis and limitations

The seed is the statistical unit. Study compares paired F1 differences between decentralized ML and other variants, using 2,000 seed-level bootstrap samples for percentile 95% intervals. The two-sided sign-flip test enumerates all assignments for up to 16 seeds, otherwise uses 2,000 Monte Carlo draws with a +1 correction. Its null assumes symmetric/exchangeable paired differences.

Comparisons are exploratory and have no multiple-comparison correction. Three seeds provide low power and coarse p-values. Degenerate intervals on deterministic synthetic rules do not imply real-world certainty. The separated synthetic value ranges and balanced classes limit conclusions about unseen threats and realistic incident frequencies.

The test twin models one event and has no long-lived state, recurrent attacks or physical devices. Worker redundancy, broker failover and service restoration are not implemented. Results describe the selected prototype and failure assumptions.

## Optional LLM extension

The course pipeline runs without an LLM. A separately configured OpenAI-compatible local model can enable the centralized LLM baseline and detector-gated rule/LLM and ML/LLM variants. Classification performance has not yet been evaluated with a live model.

Reproducible LLM experiments require model ID, revision/quantization, runtime version, hardware, prompt version, seed, token usage and latency. The client uses strict JSON schema, temperature 0 and a 256-token output cap. Gated variants make fewer calls, so quality comparisons must account for inference calls and tokens. Controlled-response tests verify contracts, label isolation and fallback behavior only.
