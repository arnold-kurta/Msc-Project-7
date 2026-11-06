# Architecture (v0.1)

```mermaid
flowchart LR
  SIM[Synthetic IoT Simulator] --> T[Telemetry Agent]
  T --> A[Anomaly Detection Agent]
  A --> H[Threat Assessment Agent]
  H --> R[Response Recommendation Agent]
  R --> G{Human Approval}
  G -->|v0.1: No executor| STOP[Logging and Recommendations Only]
  C[Coordinator Agent] -. Routing in centralized mode .-> T
  C -. Coordination .-> A
  C -. Coordination .-> H
  C -. Coordination .-> R
```

**Decentralized mode:** stages communicate directly at the logical level; coordinator failure does not halt the processing pipeline. **Centralized mode:** the same detection rules apply, but modeled coordinator routing adds message overhead. A coordinator failure results in manual review rather than further processing.

**Important:** both modes run in one Python process as logical agents. They are not independent containerized agents communicating over a network. The communication counter reports estimated application-level JSON message sizes, not measured network traffic.

| Agent | Input | Responsibility | Output |
|---|---|---|---|
| Telemetry | Simulated event | Forward telemetry without ground-truth labels | JSON telemetry |
| Anomaly Detection | Telemetry | Evaluate threshold rules | Anomaly flag and findings |
| Threat Assessment | Detection output | Determine event category and severity | Threat assessment |
| Response Recommendation | Assessment | Suggest a non-executable response | Approval-required recommendation |
| Coordinator | Logical message flow | Model coordination mode and failure behavior | Routing and status |

Version 0.1 contains no LLM, external API, MQTT broker, or active firewall control. The field representing an “AI decision” is a deterministic, rule-based assessment, **not** a neural model prediction.
