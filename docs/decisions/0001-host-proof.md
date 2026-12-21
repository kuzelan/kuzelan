---
title: Decision 0001 · Prove the read on the host first
type: decision
status: accepted
tags:
  - architecture
  - rust
  - formal-verification
milestones:
  - M1
  - M3
  - M4
  - M5
---

# Decision 0001 · Prove the read on the host first

**Accepted for [M1](../milestones/M1.md).**

## Question

How can we tell whether the data service enforces a tenant-bound read before choosing a kernel target or guest runtime?

## Decision

Use a fixed-size Rust store, synthetic trusted context and a single allocation-free read. Run that body in the CLI and tests and attach an independent Verus contract to it. Change the successful row selection in a disposable copy to check that both the test and verifier detect the violation.

## Alternatives and consequences

Booting first would answer startup and driver questions while leaving the read policy open. Proving a separate model would leave the executable lookup unchecked. The host approach makes a wrong-row regression cheap to reproduce and keeps the policy independent of I/O.

We pay for that simplicity by assuming correct issuance and an honest in-process fixture. Use [M3 inspection](../milestones/M3.md) in [M4](../milestones/M4.md) and [M5](../milestones/M5.md) to replace those assumptions with explicit endpoint and permission evidence where possible. Revisit the decision if a target requires a different read body or data representation. Run the proof against the changed path before reusing the claim.
