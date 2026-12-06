# Architecture

The selected environment combines the project-owned IoT simulator, Docker Compose and Mosquitto MQTT. Each processing role runs as an independent service. All data is generated locally by the simulator.

```mermaid
flowchart LR
  S[Simulator and collector] -->|MQTT via Mosquitto| T[Telemetry service]
  T --> A[Anomaly service]
  A --> H[Threat service]
  H --> R[Response service]
  R --> S
  S --> E[Event logs and metrics]
  S --> Q[SQLite approval queue]
  Q --> U[Human operator]
  U --> X[Allowlisted test twin]
  C[Coordinator service] -. Centralized routing .-> T
  C -. Routing .-> A
  C -. Routing .-> H
  C -. Routing .-> R
```

## Services and contracts

The simulator service generates a balanced labelled dataset and collects replies. Its named results volume persists summaries, event records and optional approval requests. Demo and recovery profiles are finite experiments; the five worker services remain independently runnable.

Telemetry.public() removes ground-truth labels, scenario and source. Those fields remain available to the evaluator. Detection, Assessment and Recommendation define stage outputs. The response agent maps known assessments to approval-required proposals. Rules are the default detector/assessor; the optional ML detector trains on separate simulator seeds. The optional LLM adapter requires an external local model service.

## MQTT routing

Topics use iot-defense/test/MODE/ROLE. Random run IDs and private result topics isolate concurrent collectors. The topology requires one active worker per role and coordination mode.

- Decentralized: collector → telemetry → anomaly → threat → response → collector.
- Centralized: collector → telemetry → coordinator → anomaly → coordinator → threat → coordinator → response → coordinator → collector.

Healthy MQTT runs publish 5/9 event messages. Logical simulation counts 4/8 because it excludes collector ingress. Their measurement boundaries differ.

Paho uses callback API v2, QoS 1, subscription/publication acknowledgements and reconnection subscriptions. Worker processing runs outside the network callback thread. A 10,000-entry duplicate cache suppresses repeated deliveries within a worker lifetime. Restart can repeat a recommendation; approved execution has separate transactional single-use protection.

Readiness probes retry while workers subscribe and are excluded from event counts. The collector refuses missing required roles unless --allow-missing enables timeout studies. The coordinator is optional in decentralized mode. Timeouts mark accounting as collector-only/partial because no complete worker trace returned.

NetworkProfile samples seeded per-hop delay/jitter and application-message drops. MQTT workers wait for the sampled delays; offline studies account for virtual delays. JSON counters estimate application payload volume and exclude protocol headers, ACKs, readiness traffic and retransmissions.

## Failure behavior

A stopped coordinator interrupts centralized routing while the decentralized processing chain continues. Stopping telemetry, anomaly, threat or response interrupts the MQTT chain and causes a bounded collector timeout and manual-review proposal. No replacement worker is created. The offline model can retain intermediate detections when a later stage fails; that is a different measurement boundary from a timed-out MQTT run.

## Approval and test recovery

SQLite stores payload/digest, expiry, decision, reviewer and execution outcome. The operator separately reviews and executes. BEGIN IMMEDIATE serializes execution; expired, rejected or consumed requests fail. Filesystem access is trusted; no user authentication is provided.

Only synthetic events and three allowlisted actions can reach the test twin. Quarantine/calibration, reconnect and traffic-limit operations modify dictionaries and persist an outcome. Ground truth scores unnecessary interventions; fixed health criteria evaluate containment/recovery independently of detector thresholds. A wrong action can leave the incident unresolved.

The default pipeline is advisory. The recovery experiment explicitly uses a simulated reviewer and labelled virtual actuation delays. Physical network rules, service control and real device restoration are outside the actuator's interface.
