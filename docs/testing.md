# Testing walkthrough

This guide verifies the simulator, Docker/MQTT pipeline, fault behavior and approval workflow. All readings come from the project's own simulator. The default configuration uses rule-based agents and requires no dataset download, model service or API key.

Commands use PowerShell and run from the repository root. Docker commands also work on Linux/macOS; replace PowerShell environment assignments with the shell's equivalent, such as `export IOT_MODE=centralized`.

## 1. Prepare the environment

Install Git and Docker Engine with Compose, or Docker Desktop using Linux containers. Python 3.10+ is needed only for the local unit-test and automated-validation commands in section 9. The initial image build needs access to the image and Python package registries.

For a fresh checkout:

```powershell
git clone --branch feature/docker-compose-and-mqtt https://github.com/arnold-kurta/Msc-Project-7.git iot-multi-agent-defense
Set-Location iot-multi-agent-defense
```

If the repository is already open, use its existing root directory. Check Docker:

```powershell
docker version
docker compose version
docker info
```

Expected: the client can reach the Docker server. Start Docker Desktop if the server is unavailable.

Use the same terminal for the remaining steps so environment settings persist:

```powershell
$env:IOT_MODE = "decentralized"
$env:IOT_SIMULATION_SEED = "20"
$env:IOT_PER_SCENARIO = "2"
$env:IOT_DELAY_MS = "0"
$env:IOT_JITTER_MS = "0"
$env:IOT_DROP_RATE = "0"
$env:IOT_NETWORK_SEED = "42"
$env:IOT_MQTT_PORT = "1883"
docker compose -p iot-course --profile demo --profile recovery config --quiet
```

The explicit project name `iot-course` keeps this walkthrough's containers and result volume together. Two events per scenario produce ten events per experiment. Keep these settings when comparing the expected counts below.

## 2. Start the complete Docker pipeline

```powershell
docker compose -p iot-course --profile demo up -d --build
docker compose -p iot-course wait simulator
docker compose -p iot-course ps -a
docker compose -p iot-course logs --no-log-prefix simulator
```

Expected:

- Mosquitto is running and its health check passes.
- Telemetry, anomaly, threat, response and coordinator are separate running containers.
- The simulator exits successfully after publishing and collecting ten events.
- The simulator log contains the experiment summary.

This background setup leaves the broker and agents running for subsequent failure tests. A simulator container in `Exited (0)` state is expected: the experiment is finite.

To inspect worker startup messages:

```powershell
docker compose -p iot-course logs --tail 20 telemetry anomaly threat response coordinator
```

Worker logs identify their role and coordination mode. Decisions and measurements are stored in the experiment files.

## 3. Export and inspect the results

```powershell
docker compose -p iot-course cp simulator:/results/. results/validation-walkthrough
$summary = Get-Content -Raw results/validation-walkthrough/demo/summary.json | ConvertFrom-Json
$summary.metrics | Select-Object events, anomaly_accuracy, recall_detection_rate, false_alarms, false_positive_rate, threat_classification_accuracy_on_true_incidents, task_completion_rate, messages_per_event, containment_time_ms | Format-List
$summary.metrics.confusion_matrix | Format-List
```

Expected for the healthy default rule-based run:

| Metric | Expected value |
|---|---:|
| Events | 10 |
| TP / TN / FP / FN | 6 / 2 / 2 / 0 |
| Anomaly accuracy | 0.8 |
| Recall | 1.0 |
| False alarms | 2 |
| False-positive rate | 0.5 |
| Threat accuracy on true incidents | 1.0 |
| Task completion | 1.0 |
| Messages per event | 5 |
| Containment time | null |

The false-positive rate is 2/4 because four records are benign. Latency and byte counts can vary; use the generated values rather than expecting an exact duration. Null containment is correct for an advisory run.

Read a complete sensor-fault record and its real MQTT route:

```powershell
$events = Get-Content results/validation-walkthrough/demo/events.jsonl | ForEach-Object { $_ | ConvertFrom-Json }
$sensorEvent = $events | Where-Object scenario -eq "sensor_fault" | Select-Object -First 1
$sensorEvent | ConvertTo-Json -Depth 12
$sensorEvent.diagnostics.trace | Format-Table sender, target, injected_delay_ms
```

The record contains `scenario`, `data_source`, `input`, `ground_truth`, `detected_event`, `ai_decision`, `response_proposal` and `metrics`. The `input` object excludes the scenario and ground-truth labels sent only to evaluation. The trace shows collector → telemetry → anomaly → threat → response → result; the result target is the collector's private reply topic.

## 4. Check all input scenarios

Use the exported events to find one example of each case:

```powershell
$events | Select-Object scenario, detected_event, ai_decision, response_proposal | Format-List
```

| Scenario | Evidence to inspect | Expected default result |
|---|---|---|
| normal | Plausible temperature, low traffic/loss, online | No anomaly; `observe` |
| sensor_fault | Temperature above 75 °C | `sensor_fault`; `inspect_sensor` |
| communication_failure | Offline device and high loss | `communication_failure`; `inspect_connectivity` |
| traffic_spike | More than 200 packets/s | `traffic_spike`; `review_traffic` |
| false_alarm | Benign ground truth with a legitimate traffic burst | Anomaly detected incorrectly; false positive |

In every advisory record, `response_proposal.requires_approval` is true and `response_proposal.executed` is false. The `ai_decision` field holds the rule-based assessment in this configuration.

## 5. Test coordinator failure in both modes

### 5.1. Decentralized mode

```powershell
docker compose -p iot-course stop coordinator
docker compose -p iot-course ps -a
docker compose -p iot-course run --rm --no-deps simulator mqtt-experiment --host broker --mode decentralized --seed 20 --per-scenario 2 --output /results/decentralized-coordinator-down
```

Expected: ten events complete, anomaly accuracy remains 0.8, task completion remains 1.0, and messages per event remain 5. The direct processing chain does not require the coordinator.

Use `--no-deps` when testing a stopped service. Without it, Compose can start dependencies and invalidate the outage experiment.

### 5.2. Centralized mode

Set the mode and recreate the workers before running the collector:

```powershell
$env:IOT_MODE = "centralized"
docker compose -p iot-course up -d
docker compose -p iot-course run --rm --no-deps simulator mqtt-experiment --host broker --mode centralized --seed 20 --per-scenario 2 --output /results/centralized-healthy
```

Expected: healthy classification matches the decentralized baseline, with 9 application messages per event. The coordinator now routes the intermediate results.

Stop it and allow the collector to record the failure:

```powershell
docker compose -p iot-course stop coordinator
docker compose -p iot-course run --rm --no-deps simulator mqtt-experiment --host broker --mode centralized --seed 20 --per-scenario 1 --allow-missing --timeout 1 --output /results/centralized-coordinator-down
```

Expected: five timeout results, `unknown` assessments, `manual_review` proposals, task completion 0 and anomaly accuracy 0.4. The 0.4 comes from benign records and does not indicate successful incident handling. Timeout communication counters contain only the collector's partial trace; do not compare them with the complete 5/9-message routes.

## 6. Test failure of a required agent

Return to decentralized mode and recreate the workers:

```powershell
$env:IOT_MODE = "decentralized"
docker compose -p iot-course up -d
docker compose -p iot-course stop threat
docker compose -p iot-course run --rm --no-deps simulator mqtt-experiment --host broker --mode decentralized --seed 20 --per-scenario 1 --allow-missing --timeout 1 --output /results/threat-down
docker compose -p iot-course start threat
```

Expected: the missing threat stage prevents completion. The collector returns manual review after bounded timeouts and executes no intervention. This demonstrates that coordinator independence does not provide redundancy for every agent.

## 7. Check human approval and the test twin

Create one sensor-fault proposal:

```powershell
docker compose -p iot-course run --rm --no-deps simulator demo --scenario sensor_fault --queue-db /results/walkthrough-approvals.sqlite
docker compose -p iot-course run --rm --no-deps simulator approvals list --db /results/walkthrough-approvals.sqlite
```

The `demo` command runs the logical pipeline inside one container. This step tests approval and persistence; the earlier `mqtt-experiment` steps test the distributed route.

Inspect the payload and copy the new `approval_id`:

```powershell
$requestId = "PASTE_APPROVAL_ID"
docker compose -p iot-course run --rm --no-deps simulator approvals execute --db /results/walkthrough-approvals.sqlite --id $requestId --environment test
$LASTEXITCODE
```

Expected: execution is rejected and the exit code is 2 because the request is still pending. This is the intended safety check.

Approve the reviewed request, then execute it:

```powershell
docker compose -p iot-course run --rm --no-deps simulator approvals approve --db /results/walkthrough-approvals.sqlite --id $requestId --reviewer presenter
docker compose -p iot-course run --rm --no-deps simulator approvals execute --db /results/walkthrough-approvals.sqlite --id $requestId --environment test
```

Expected: `environment=test`, `executed=true`, and `recovery_success=true`. Compare `state.before`, `state.contained` and `state.after`: the sensor is quarantined in the test model and its temperature is restored to 24 °C. These are Python state transitions, not physical device changes.

Repeat the execution command. It must fail with exit code 2 because a request is single-use. `approvals list` shows the stored decision and outcome after the containers have exited. To test rejection, create a fresh proposal and use `approvals reject`; an executed request cannot be reused for this test.

The recorded containment/recovery times include the real wait between request creation and the operator's decision. Reviewer names are audit fields, not authenticated user identities.

### Simulated approval experiment

```powershell
docker compose -p iot-course run --rm recovery-experiment
```

The first invocation can build the recovery image before printing the experiment summary. Exported measurements are in `recovery/summary.json` and `recovery/events.jsonl` within the results volume.

Expected: finite containment/recovery metrics for successful test actions, incident recovery rate 1.0, and two unnecessary interventions with the two-events-per-scenario setting. Those interventions come from the legitimate-burst false positives.

This command explicitly enables a simulated reviewer. Each event labels its virtual clock and approval kind. Its 500/50/100 ms approval/containment/recovery delays are assumptions added to measured MQTT response time. Keep these results separate from the human-approval measurements above.

## 8. Optional delay and message-loss checks

Apply delay while keeping the mode decentralized:

```powershell
$env:IOT_MODE = "decentralized"
$env:IOT_DELAY_MS = "20"
$env:IOT_JITTER_MS = "5"
$env:IOT_DROP_RATE = "0"
docker compose -p iot-course up -d
docker compose -p iot-course run --rm --no-deps simulator mqtt-experiment --host broker --mode decentralized --per-scenario 2 --output /results/delayed
```

Expected: classification remains unchanged; traces record injected delays. The four worker-to-next-stage hops contribute 60–100 ms of injected delay per event. Observed latency includes other processing/transport costs and varies by host.

Then drop every application message:

```powershell
$env:IOT_DROP_RATE = "1"
docker compose -p iot-course up -d
docker compose -p iot-course run --rm --no-deps simulator mqtt-experiment --host broker --mode decentralized --per-scenario 1 --timeout 1 --output /results/dropped
```

Expected: readiness probes succeed, but event processing times out and produces manual review. This is application-message loss after broker delivery, not IP-level packet loss.

Restore the default configuration:

```powershell
$env:IOT_DELAY_MS = "0"
$env:IOT_JITTER_MS = "0"
$env:IOT_DROP_RATE = "0"
docker compose -p iot-course up -d
```

## 9. Run the automated tests

### Local unit tests

On Windows, invoke the virtual environment directly so activation is unnecessary:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Expected in the default configuration: 27 tests discovered, 26 pass, and the real-MQTT integration test is skipped because it requires running services and an explicit test host. The Docker suite enables that test separately. On Linux/macOS, use `.venv/bin/python` in place of the Windows executable path.

### Full Docker validation

```powershell
python scripts/validate_docker.py --report results/validation-walkthrough/automated/docker-report.json
```

This command uses only the host Python standard library and Docker; it does not require installing the project package on the host. It creates a separate temporary Compose project, performs eight checks, exports seven experiment runs, and removes its own containers and volume.

Expected: successful exit, eight `passed=true` checks, and scenario records under `results/validation-walkthrough/automated/mqtt/`. The cases include both coordination modes, coordinator and threat outages, delay, complete message loss and simulated recovery. GitHub Actions performs the unit tests on Python 3.10/3.12/3.14 and runs this Docker suite on Linux.

The optional `study` command adds ML, seed, threshold and fault-rate comparisons. See the [README](../README.md#8-experiments-and-results) and [methodology](research.md). It is not necessary for the basic live demonstration.

## 10. Export the remaining runs and stop the lab

The original completed simulator container shares the result volume with subsequent runs:

```powershell
docker compose -p iot-course cp simulator:/results/. results/validation-walkthrough
docker compose -p iot-course --profile demo --profile recovery down --remove-orphans
```

Export before removing the simulator container. The named volume is retained, including approval history. The automatic validator uses a different project and removes its temporary volume after exporting.

The exported approval database is a trusted-local audit file; JSON logs and summaries are sufficient for presenting the measurements. The committed examples under `results/course/` remain available for comparison.

## Troubleshooting

| Symptom | Check or correction |
|---|---|
| Docker server unavailable | Start Docker Desktop or Docker Engine; retry `docker info`. |
| Port 1883 already allocated | Set `IOT_MQTT_PORT=1884` and recreate the lab. Container-to-container MQTT still uses port 1883. |
| Simulator shows `Exited (0)` | This is normal after a finite run. Worker services should remain running in this walkthrough. |
| Agents not ready | Check `ps -a` and worker logs; verify that workers and collector use the same mode. |
| A stopped service unexpectedly starts | Include `--no-deps` on fault-experiment runs. |
| Every event becomes manual review | Check missing workers, coordination mode, drop rate and timeout. |
| No containment time | Default runs are advisory; use explicit approval or the simulated recovery experiment. |
| Approval fails | Use the same database path, a fresh unexpired request and the correct ID. A consumed request cannot execute again. |
| No source container for `compose cp` | Export before `down`; rerun the demo profile to create its simulator container if needed. |
| `No module named iot_defense` locally | Install the project using the same virtual-environment Python used to run it. |
| `compose wait` is unavailable | Use a Compose version supporting `wait`; the automated validator also requires this command. |
