# AEGIS — An MCP Security Gateway

**AEGIS** is a protocol-level security proxy placed between an LLM agent (MCP host) and external MCP servers[cite: 6, 8]. It defends against **tool poisoning** attacks by inspecting every tool descriptor before it reaches the model's context, combining heuristic analysis, machine learning classification, and deterministic policy enforcement[cite: 6, 8, 9].

---

## Key Features

* **Complete Mediation (Reference Monitor):** Acts as a transparent MCP proxy, ensuring no network or protocol path bypasses inspection[cite: 9, 15, 16].
* **Hybrid Detection Pipeline:** Evaluates `tools/list` descriptors using a two-stage pipe-and-filter pipeline (deterministic heuristics for explainability + ML classifier for semantic coverage)[cite: 9, 14].
* **Deterministic Policy Enforcement (PEP/PDP):** Separates detection verdicts (`benign`, `suspicious`, `malicious`) from access decisions (`allow`, `deny`, `quarantine`), defaulting to **fail-closed** on errors or timeouts[cite: 9, 15, 17].
* **Low-Latency Verdict Cache:** Caches decisions by canonical descriptor hash (Cache-Aside) to keep inspection overhead off the `tools/call` execution path[cite: 15, 19].
* **Tamper-Evident Audit Log:** Records every decision in an append-only, hash-chained log for full traceability[cite: 9, 16, 20].
* **Reproducible Evaluation Harness:** Single-command deployment and benchmark replay via Docker Compose[cite: 12, 20, 21].

---

## Architecture Overview

AEGIS adopts a **Hexagonal (Ports & Adapters)** core paired with a **Service-Based** control plane deployed across three isolated Docker networks (`edge`, `backend`, and `control`)[cite: 14, 15, 18]:

```text
[LLM Agent] <--(edge)--> [AEGIS Gateway (Go)] <--(backend)--> [MCP Servers]
                                │
                            (control)
              ┌─────────────────┼─────────────────┐
              ▼                 ▼                 ▼
     [Detection Service]  [Policy Engine]    [Audit Log]
        (Python / ML)      (OPA / Rego)      (Hash-Chain)
