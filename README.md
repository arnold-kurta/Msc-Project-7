# Self-Healing and Self-Defending Multi-Agent Architecture for Resilient IoT Network Protection

**MSc project prototype | v0.1 | Python 3.10+ | synthetic data**

## 1\. Current project status

This repository contains a **working, testable minimum viable prototype**, not merely documentation. Implemented components include a synthetic IoT telemetry simulator, a telemetry collection agent, threshold-based anomaly detection, rule-based threat assessment, an approval-gated recommendation agent, a logical coordinator, two simulated coordination modes, fault injection, experiment evaluation, unit tests, and a GitHub Actions CI workflow.

**Not implemented:** a real LLM, MQTT integration, Docker deployment, automatic interventions, physical network isolation, or service recovery. “Self-healing” remains a **research objective**, not a delivered recovery mechanism.

## 2\. Environment selection and rationale

**Selected environment: a built-in Python IoT simulator**, rather than Docker, Kubernetes, MQTT, or physical IoT hardware. This choice provides minimal setup requirements, no hardware/cloud dependencies, reproducible events under a fixed random seed, no risk of real-world interventions, and straightforward simulation of partial agent failure.

**Limitations:** the generated behavior is synthetic. It does not establish effectiveness against real network threats, IoT protocol security, or real-time performance. A future milestone is to integrate a Mosquitto MQTT broker, Docker Compose, and realistic network delays.

## 3\. Installation and execution

Run the following commands from the project root on Windows, Linux, or macOS with Python 3.10 or newer:

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell (run this command instead of the line above):
# .venv\\\\Scripts\\\\Activate.ps1
python -m pip install -e .
python -m iot\\\_defense.cli demo --scenario traffic\\\_spike
python -m iot\\\_defense.cli demo --scenario sensor\\\_fault --mode centralized
python -m iot\\\_defense.cli experiment --output results --seed 42 --per-scenario 20
python -m unittest discover -s tests -v
```

Installation may require the `setuptools` build dependency. Runtime operation requires no third-party dependencies, API key, or internet connection. The experiment writes aggregate metrics to `results/summary.json` and per-event records to `results/events.jsonl`. The bundled results were generated using the experiment command shown above.

## 4\. Processing pipeline and agents

```mermaid
flowchart TD
  I\\\[IoT Simulator] --> T\\\[Telemetry Agent]
  T --> D\\\[Anomaly Detection Agent]
  D --> H\\\[Threat Assessment Agent]
  H --> R\\\[Response Recommendation Agent]
  R --> P\\\[Human Review: No Execution]
  C\\\[Coordinator Agent] -. Logical supervision .-> T
  C -. Additional messages in centralized mode .-> D
  C -. Additional messages in centralized mode .-> H
  C -. Additional messages in centralized mode .-> R
```

See [docs/architecture.md](docs/architecture.md) for agent responsibilities and communication details. **Centralized and decentralized coordination are logical routing and failure models simulated within a single Python process**; they do not represent physically distributed deployments.

### A closer look at the main components

I have kept the first version relatively small on purpose. The main idea was to get the complete detection-to-recommendation workflow running before introducing external services or more complex AI models. Each component has one clear responsibility, which makes it easier to understand the result of an event and to test what happens when one part of the system is unavailable.

**IoT simulator — `src/iot\\\_defense/simulation.py`**  
The simulator is the starting point of the pipeline. It generates readings that resemble basic sensor and network telemetry: temperature, humidity, packet rate, packet loss, and device connectivity. In addition to normal activity, it creates sensor faults, connection failures, and traffic spikes. I also included legitimate traffic bursts that can look suspicious to a simple detector. This matters because detecting every unusual value is not the same as identifying an actual security incident. Since the generated events have known labels, I can evaluate the detection results without having to manually classify every record. A fixed random seed keeps the test input reproducible.

**Data models — `src/iot\\\_defense/models.py`**  
The data models define what is passed from one processing stage to the next. Instead of exchanging loosely structured values everywhere, the project uses specific objects for telemetry, detections, threat assessments, response recommendations, and final results. This gives the pipeline a consistent format and makes it easier to inspect individual decisions. One important detail is that the simulator's ground-truth labels are kept for evaluation; they are not included in the telemetry sent to the detection agents.

**Telemetry Agent — `src/iot\\\_defense/agents.py`**  
This is the entry point for the agent workflow. Its job is to take an event from the simulator and expose the telemetry fields required by the next stage. In this version, collection is deliberately simple: it does not connect to real sensors, subscribe to MQTT topics, or perform device discovery. That keeps the prototype focused on the processing pipeline. Later, the same role could be extended to receive and validate telemetry from an MQTT broker.

**Anomaly Detection Agent — `src/iot\\\_defense/agents.py`**  
The detection agent checks incoming telemetry against a small set of predefined thresholds. It looks for unrealistic temperature readings, connectivity problems, and unusually high packet rates. Its output is a detection decision with the triggered findings and a basic score based on the number of matched rules. I chose a rule-based approach here because its decisions are easy to trace and it gives me a clear baseline for future machine learning experiments. The trade-off is that it cannot understand context very well: for example, a legitimate increase in traffic can still produce a false alarm. The thresholds are project assumptions rather than device-specific operating limits.

**Threat Assessment Agent — `src/iot\\\_defense/agents.py`**  
Once an anomaly has been detected, this component interprets the findings and assigns a main event category and severity. The current categories are sensor fault, communication failure, and traffic spike. If several rules are triggered at once, the agent follows a fixed priority order instead of trying to diagnose multiple incidents independently. This is enough for the initial experiment, but a more realistic version would need richer context and possibly multiple concurrent assessments. It is also worth separating an *anomaly* from a confirmed *attack*: the current assessment classifies unusual behavior, not attacker intent.

**Response Recommendation Agent — `src/iot\\\_defense/agents.py`**  
The response agent converts the assessment into a suggested next step, such as checking sensor calibration, inspecting connectivity, or reviewing the source of a traffic spike. I intentionally limited this part to recommendations. Every result is marked as requiring human approval and no action is executed. This is particularly important in IoT environments, where disconnecting the wrong device or changing a network rule can disrupt legitimate operations. If the analysis cannot be completed, the safer outcome is a manual-review recommendation rather than a guessed action.

**Coordinator and orchestration — `src/iot\\\_defense/orchestrator.py`**  
The orchestrator connects the individual stages and defines how they behave under different failure conditions. It supports a centralized and a decentralized *logical* coordination mode. For the first comparison, both run inside the same Python process and use the same agents; the main differences are the modeled coordination messages and what happens if the coordinator is unavailable. In centralized mode, a coordinator failure prevents analysis and produces a safe fallback. In decentralized mode, the remaining processing chain can still run. Other failures, such as losing the threat assessment stage, are also modeled. This gives me an initial way to explore resilience, although it is not yet a test of real distributed services.

The orchestrator also includes a small transport meter. It counts logical messages and estimates their serialized JSON size. I use these values to compare coordination overhead, but they should not be confused with measured network bandwidth or MQTT traffic.

**Experiment runner and result files — `src/iot\\\_defense/experiment.py` and `results/`**  
The experiment runner applies the same synthetic event set to several system configurations, including selected agent-failure cases. It records how many anomalies were correctly detected, how many false alerts occurred, whether threat categories were assigned correctly, how long local processing took, and how many logical messages were counted. The detailed event logs are written to `results/events.jsonl`, while `results/summary.json` contains the aggregated metrics. Using the same input across configurations is important for a fair first comparison. At this stage, the results describe the behavior of the simulator and its failure assumptions, not production IoT performance.

**Command-line interface and tests — `src/iot\\\_defense/cli.py`, `tests/`, and `.github/workflows/test.yml`**  
The CLI is a lightweight way to demonstrate one scenario or run a full experiment without setting up a web interface. The automated tests check the main workflow and important safety assumptions, such as keeping recommendations non-executable. The GitHub Actions workflow runs the test suite after repository updates. Together, these make the prototype easier to reproduce and provide a starting point for future changes.

### Why I separated the components this way

I wanted to avoid putting data collection, detection, classification, and response logic into one large controller. With the responsibilities separated, I can replace the detector with an ML model or the threat assessment with an LLM later without having to redesign the entire workflow. It also allows failures to be introduced at specific stages, which is central to the research question. The limitation is that modular code alone does not make the application a distributed system; real independence will require separate services and an actual message transport layer.

## 5\. Data sources, normal operation, and anomalies

All telemetry is generated by `src/iot\\\_defense/simulation.py` using `random.Random(seed)`. **There is no real-world data collection.** Each record includes `device\\\_id`, `temperature\\\_c`, `humidity\\\_pct`, `packets\\\_per\\\_sec`, `loss\\\_pct`, `online`, and an event identifier. Ground-truth fields (`truth\\\_anomaly` and `truth\\\_threat`) are used exclusively for evaluation and are not passed to decision-making agents.

|Scenario|Synthetic input|Ground truth|Expected recommendation|
|-|-|-|-|
|Normal operation|19–29 °C, 8–70 packets/s, 0–1.9% loss|Normal|Observe|
|Sensor fault|85–110 °C|Anomaly: `sensor\\\_fault`|Inspect sensor|
|Communication failure|Device offline, 28–75% packet loss|Anomaly: `communication\\\_failure`|Inspect connectivity|
|Unusual traffic|350–700 packets/s|Anomaly: `traffic\\\_spike`|Review traffic source|
|False-alarm test|Legitimate traffic burst, 220–275 packets/s|**Normal**|Threshold detector may issue a false alarm|
|Partial agent failure|Coordinator or threat agent unavailable|Depends on the underlying scenario|Degrade safely and request review|

The detector flags temperatures above 75 °C or below −10 °C, packet loss over 20% or an offline device, and traffic above 200 packets/s. These are illustrative thresholds, **not standardized IoT safety limits**. The false-alarm scenario is intentionally included because traffic spikes alone do not prove malicious activity.

## 6\. Evaluation methodology

Each configuration processes the same balanced set of synthetic events (default: 5 scenarios × 20 events = 100 events, seed 42). Configurations are `decentralized`, `centralized`, `decentralized\\\_coordinator\\\_failure`, `centralized\\\_coordinator\\\_failure`, and `decentralized\\\_threat\\\_failure`.

* **Anomaly detection accuracy:** `(TP + TN) / N`. **Recall:** `TP / (TP + FN)`. **False alarms:** FP count and false-positive rate `FP / (FP + TN)`.
* **Threat classification accuracy:** correctly classified threat categories among actual anomalous events, divided by all actual anomalous events. `unknown` counts as an incorrect classification.
* **Response latency:** local `perf\\\_counter\\\_ns` processing time per event in milliseconds. This does not include network communication or LLM inference latency; it depends on the host machine.
* **Communication overhead:** the count of logical JSON messages and their UTF-8 payload sizes in bytes. These values are not measured TCP/IP traffic; coordination overhead is modeled.
* **Partial failure resilience:** whether correct event processing continues after coordinator failure, comparing centralized and decentralized modes. When a required agent is unavailable, the system returns `unknown` or `manual\\\_review`; it **never executes an intervention**.
* **Containment time:** `null` because **no containment action is performed**. An approval or intervention timestamp must not be fabricated; containment latency can only be measured after implementing a controlled simulated actuator.
* **Recovery quality:** not measurable in v0.1, as there is no recovery subsystem. Candidate future metrics include recovery success rate and time to recovery.

**Experimental validity limitation:** the same rules are applied in both architectures. Their present differences are modeled message accounting and predefined fault behavior, rather than independent deployed services. These results cannot establish that decentralized LLM agents outperform a centralized LLM controller in production. Stronger conclusions require separate services, realistic failures, multiple random seeds, confidence intervals, and a competitive centralized LLM baseline.

## 7\. Safety and human approval

Every recommendation has `requires\\\_approval=true` and `executed=false`. **There is no actuator, firewall command, service shutdown, or network access.** Human approval would be required before disconnecting a device, changing network or firewall policies, stopping a service, editing device configurations, or initiating restoration. The current prototype has **no executor even after an approval**. Inputs are synthetic, outputs are advisory, and the `manual\\\_review` fallback is not an automatic defensive action.

## 8\. Experiments and results

Verify the table below against `results/summary.json`. Detailed records are in `results/events.jsonl`. Each record contains the input, ground truth, detection output, threat assessment, recommendation, measurements, and injected faults.

|Configuration|Anomaly accuracy|Recall|False positives|Threat accuracy|Messages/event|Containment|
|-|-:|-:|-:|-:|-:|-|
|Decentralized, healthy|80%|100%|20|100%|4|Not performed|
|Centralized, healthy|80%|100%|20|100%|8|Not performed|
|Decentralized, coordinator failure|80%|100%|20|100%|4|Not performed|
|Centralized, coordinator failure|40%|0%|0|0%|0|Not performed|
|Decentralized, threat-agent failure|80%|100%|20|0%|3|Not performed|

*These are deterministic classification outcomes expected under the defined synthetic generator. Latency (ms) and message bytes are included in the generated JSON files, and exact summaries are produced by the program. The 40% anomaly accuracy during centralized coordinator failure means only the two normal-labeled scenario groups are classified correctly; it is not evidence of effective defense.*

## 9\. Completed features and outstanding work

* \[x] Reproducible IoT simulator and ground-truth event labels
* \[x] Five logical agent roles and a safe processing pipeline
* \[x] Two coordination modes and logical message accounting
* \[x] Partial-failure scenarios and event-level experiment logs
* \[x] Automated tests and a GitHub Actions CI workflow
* \[ ] Real MQTT/Docker services and a separate process per agent
* \[ ] Centralized LLM baseline and ablation experiments involving LLM/ML agents
* \[ ] Real IoT datasets and varying network delays
* \[ ] Human approval workflow and a simulated actuator restricted to a test environment
* \[ ] Measurement of containment time and recovery quality
* \[ ] Multiple seeds, statistical testing, and fault/threshold sensitivity studies





## 10. Next steps

**Hypothesis:** specialized agents that tolerate coordinator failures may preserve task continuity better than a single coordinating controller, at the cost of higher communication overhead and coordination complexity. The current experiment does not prove this claim in real systems: it provides a **reproducible baseline** for future studies.

A suitable follow-up experiment would run independently deployed agents communicating through a containerized MQTT broker, emulate network latency and packet loss, and compare against a centralized LLM controller under matched telemetry and prompt budgets. Planned measures include incident-detection F1, threat macro-F1, p50/p95 processing latency, bytes per incident, task completion under partial failures, and human-approved simulated recovery outcomes.

