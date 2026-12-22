---
title: Verification title
type: template
status: draft
tags:
  - documentation
milestones: []
---

# Verification title

## Claim and scope

Link the milestone and relevant assumptions. State the precise property, implementation and classification.

## Reproduce

Give the revision or digest, target, toolchain, procedure and expected failure control.

## Placement and assumptions

Give the current acceptance ID, [execution layout](../research/placement.md), trust boundary and dependency versions. Apply the [assumption rule](../verification/README.md#assumption-rule). For each premise name its owner, supported range, failure control and affected acceptance IDs. Record the proof or removal of design premises, the external gaps and the evidence needed to unblock any counterexample. Link the [matrix](../verification/placement.md) and distinguish a conditional model result from observations on the running system.

## Observations

| Acceptance ID | Expected | Observed | Exit | Evidence |
| --- | --- | --- | --- | --- |
| Replace | Required outcome | Record result | Record code | Link evidence |

## Review and limits

Separate lead and independent reruns. Record fixes, retests, unresolved risks, verdict and strongest unsupported conclusion.
