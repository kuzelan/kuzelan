---
title: Kuzelan charter
type: vision
status: active
tags: [architecture, isolation, sel4]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Kuzelan charter

## Build a system from components you can check

We want people to be able to assemble an operating environment for hardware they control. A developer could choose a pre-built service by reading its [behaviour and required permissions](decisions/0010-permission-contract.md), checking a machine-verified result and seeing which conditions the deployment must satisfy. An operator could then test what happens when a component fails or is replaced.

Three strands of work meet here. We build on seL4's verified kernel configurations, investigate reusable services with precise behavioural guarantees and explore [WebAssembly](architecture/guest-runtime.md) as a way to run ordinary, potentially hostile application code. The choice of runtime remains open.

Consider a service that never delivers a response twice. It could satisfy that rule by dropping every response. Its contract must also describe successful delivery under stated conditions, what cancellation means and what an observer can learn on failure. The [verification guide](verification/README.md#evidence-for-a-pre-built-component) explains how to inspect such a claim.

## What should survive a compromise?

An organisation runs a document service on a server it owns. An attacker takes control of the thumbnail converter. We want the operator to be able to establish which document it can read, where it can send a result and why it cannot obtain a signing key or open a socket. The same questions apply to locally developed applications and third-party code.

Our aim is to make ordinary applications usable without proving each one correct. Specialised services should be small enough to specify, test and, where practical, verify. If a legitimate service can be tricked into acting on someone else's behalf, the boundary has failed even if memory is perfectly separated.

## Where seL4 fits

Build on the [seL4 research community](https://sel4.systems/Research/), capability-based access control and the [published kernel proofs](https://sel4.systems/Verification/). Start with an unchanged kernel. For each proposed component, first ask what already exists, what its evidence covers and which assumptions the rest of the system must satisfy. Prefer contributing reusable improvements upstream.

The kernel can enforce an excessively broad grant. Our work includes checking the initial configuration, delegated authority, service behaviour, revocation and deployment changes. We want independent reviewers to replay the evidence for the exact configuration an operator uses.

## What we want others to reproduce

Our goal is open-source research that an independent developer can inspect, repeat and challenge. After checking [safe initialisation and handover](verification/M3-single.md), installed permissions, [how they are enforced](verification/M3-enforcement.md) and caller identity, we ask another developer to [reuse the same service in a second workload](milestones/M6.md). Next, [connect a broker](milestones/M7.md) and deliberately supply the wrong identity. A reader should be able to see which contract still holds and which assumption failed. The [converter experiment](milestones/M9.md) applies that reasoning to a hostile application.

The [research method](ROADMAP.md#research-method) treats reproducible negative findings as useful results. The [source review](research/provenance.md) records what must be settled before distribution.

## Does placement change the guarantee?

A caller should be able to ask for the same operation whether the service runs on a shared core, inside a dedicated virtual machine or across a changing set of workers. The [comparison method](research/placement.md) tests this hypothesis. When a worker moves, can the former owner still read its state or deliver a late response? We can reason about the handoff under explicit assumptions while the platform evidence is incomplete. The [matrix](verification/placement.md) records where the conclusion stops.

## How we decide

Maintainers document consequential choices, alternatives and unresolved objections in decision records. Independent reviewers should be able to falsify a claim with a counterexample. A failing control, a proof gap or an unobserved critical permission stays visible. The [assumption rule](verification/README.md#assumption-rule) requires us to prove or eliminate dependencies introduced by our design. A known counterexample blocks dependent acceptance until resolved. The project welcomes research questions and reproducibility reports under the [community guidelines](https://github.com/kuzelan/.github/blob/main/CODE_OF_CONDUCT.md).

The [roadmap](ROADMAP.md) starts with a small read contract and separate boot experiments. The [partition study](research/partitions.md) compares a single kernel with multiple instances. We have selected no production hardware or hosting model. Timing, fault containment, resource exhaustion and confidentiality are different properties and need separate evidence.
