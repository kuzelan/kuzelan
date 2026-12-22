---
title: Decision 0007 · Use one milestone sequence
type: decision
status: accepted
tags: [documentation, research, formal-verification]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Decision 0007 · Use one milestone sequence

**20 December 2026** · [Roadmap](../ROADMAP.md) · [Milestone history](../research/milestone-history.md) · [Verification matrix](../verification/placement.md)

## Decision

Give each experiment one home in the milestone sequence. Cite the relevant acceptance IDs when recording evidence. This supersedes the parallel numbering in [Decision 0006](0006-placement.md). That plan kept machine layout visible, but contributors had to consult two sequences to identify the next experiment and where to record its result.

Keep K0 and the existing M1 through M2.7 evidence intact. Start with [M3 inspection](../milestones/M3.md), then test a relay between VMs and compare it with local endpoints. Give each later change of workload, trust boundary or resource ownership its own milestone. Use the [same comparison method](../research/placement.md) wherever a service changes layout.

## Consequences

A strict requirement to finish every proof in order would stall independent research. Models and synthetic experiments may proceed under explicit assumptions. The [assumption rule](../verification/README.md#assumption-rule) governs dependent acceptance. Missing observations stay open. In particular, the [inspection prerequisite](0003-verification-architecture.md#conditions-for-m3) still applies before IPC and physical claims still require a named board.

The cost of renumbering is ambiguity in earlier references. Qualify old IDs with their source snapshot. Use the current milestone for new evidence and record each configuration separately. No change of ID promotes a claim or selects a deployment design.
