---
title: Milestone verification matrix
type: verification
status: partial
tags: [formal-verification, research, testing, sel4]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Milestone verification matrix

**22 December 2026 · Evidence review.** [K0](../milestones/K0.md#acceptance-record) is complete. One host read has an implementation proof. The classic Pi 4B reference kernel proofs were independently replayed. The two Arm virt guests have startup evidence. [E1](M2-followup.md#pi-boot) tests the reference kernel on a local 8 GiB Pi model. None runs the read service. There is no accepted proof of end-to-end isolation.

[Roadmap](../ROADMAP.md) · [Evidence labels](README.md#how-to-classify-a-claim) · [Comparison method](../research/placement.md) · [Threat model](../security/THREAT-MODEL.md) · [Review status](../STATUS.md)

## Coverage by milestone

Read across one row for the evidence behind a claim. **Open** means unverified for the named scope. A dash means that kind of proof is outside the stated experiment. The assumed column names dependencies to check, including proposed assumptions for future research. A test count cannot measure the percentage of a system proved.

| Milestone | Tested | Model-proved | Implementation-proved | Assumed | Open question or next check |
| --- | --- | --- | --- | --- | --- |
| [K0 · Foundations](../milestones/K0.md) | **Complete** · [Local checks](../STATUS.md#last-checked-snapshot), independent review and [source review](../research/provenance.md#source-release-check) passed | — | — | Existing host and cached classic builder | Reproduce on a separate machine and observe hosted CI |
| [M1 · Host read](M1.md) | Correct reads, denial and wrong-row control | — | **Read result** for the verified Rust body | Caller identity and grants | Who establishes those inputs outside the fixture? |
| [M2 · Boot](M2.md) | Microkit debug startup, missing marker and rebuild | — | Open | Host and observer | Inspect installed rights in M3 |
| [M2.5 · Proof scope](M2.5.md) | Image substitution detected with identical serial bytes. Changed traces rejected | — | Open | Trusted host and reference image | Bind observations to the running system |
| [M2.6 · Classic comparison](M2.6.md) | Classic debug startup. Separate Pi build rejects missing or changed C and header measurements | — | Open | Builder and observer | [E1](M2-followup.md#root-task-memory) tested allocation and an occupied-slot rejection. Full workload capacity remains open |
| [M2.7 · Reference replay](M2.7.md#historical-replay) | **Achieved** · 14 sessions, five facts, HOL controls 0/1/0 | Access control and information flow under stated assumptions | Classic BCM2711 C refinement, including fastpath | [Kernel assumptions](M2.7.md#which-claims-the-sessions-address), proof tools and original host | [AWS proof replay passed](M2.7.md#current-worker-attempt) · full local replay open |
| [M3 · Installed rights](../milestones/M3.md) | Open | Open | Open | Initialiser and observer visibility | Recover the one-task graph and detect an added right |
| [M4 · Separate VMs](../milestones/M4.md) | Open | Open | Open | Host, relay binding and restart identity | Swap ports and reject a pre-restart reply |
| [M5 · Shared core](../milestones/M5.md) | Open | Open | Open | Local badges and scheduler budgets | Detect a forbidden mapping and check peer progress |
| [M6 · Reuse](../milestones/M6.md) | Open | Open | Open | Adapter and build provenance | Rebuild independently and reject an incompatible binding |
| [M7 · Composition](../milestones/M7.md) | Open | Open | Open | Broker identity and route ownership | Detect a misbinding even when the read is correct |
| [M8 · Guest](../milestones/M8.md) | Open | Open | Open | Runtime enforcement and host accounting | Check stale handles, late replies and exhaustion |
| [M9 · Converter](../milestones/M9.md) | Open | Open | Open | Document adapter, limits and observation points | Check cross-document access and egress under compromise |
| [M10 · Kernel comparison](../milestones/M10.md) | Open | Open | Open | Comparable policies and budgets | Measure converter and privileged faults separately |
| [M11 · Hardware](../milestones/M11.md) | Open | Open | Open | Firmware, boot and device ownership | Observe physical boot, interrupts and forbidden DMA |
| [M12 · Physical partitions](../milestones/M12.md) | Open | Open | Open | RAM, devices, reset and mailbox separation | If justified, check a forbidden transfer and independent reset |
| [M13 · Multicore service](../milestones/M13.md) | Open | Open | Open | Unique owners or synchronised shared state | Interrupt a retry and count actual deliveries |
| [M14 · Pools](../milestones/M14.md) | Open | Open | Open | Revocation and memory clearing | Interrupt reassignment, check stale access and reconcile budgets |
| [M15 · Deployment](../milestones/M15.md) | Open | Open | Open | Build, update and measurement authority | Detect substitution and recheck every permitted transition |

## Checking a configuration

For M3–M15 record **kernel proof coverage, installed authority, caller identity and replies, resource limits and fault isolation** separately for each relevant configuration. All of these system claims remain open. M2 and M2.6 supply the startup observations for M3 only. Keep VM and shared-core evidence separate, even when their traces match. M13 needs separate records for workers and shared-memory SMP.

While a dependency lacks a proof, model its contract and challenge the assumption. For example, check M4 loss and cancellation with a bounded queue, compare M5 schedules under load or interrupt each M14 allocation step. A model of cancellation cannot establish that the VM relay rejects stale replies. A failure of the relay must remain visible alongside any conditional theorem.

## Related evidence and its limits

| Source | Supported conclusion | Where the evidence stops |
| --- | --- | --- |
| [M1](M1.md) and [read contract](../milestones/M1.md) | **Implementation-proved** for the returned status and value of one immutable read. Identity and grant issuance are **assumed**. | Recheck the body used in each service. Transport, concurrency and installed bindings remain outside this theorem. |
| [M2](M2.md) and [M2.5](M2.5.md) | **Tested** on QEMU virt AArch64, Microkit 2.4.0 debug with MCS. A priority change produced a different image with identical serial bytes. | This establishes neither the running priority nor the installed graph. Repeating a VM does not establish a channel between VMs. |
| [M2.6](M2.6.md) and [M2.7](M2.7.md#historical-replay) | The Pi 4B C and configuration header match the completed reference replay. The classic QEMU debug boot is a separate test. | No binary correspondence, physical boot, multicore or system isolation result. The interrupted attempt remains unsuccessful. |
| [M2.7 tooling](M2.7.md#reproduce) | Offline checks reject incorrect release, runtime and run ID. The [archived AWS result](M2.7.md#rechecking-the-archived-result) was rechecked with its original file layout. The [six-fact audit](M2-followup.md#proof-records) passed five HOL controls locally and on AWS. | The four-thread local profile still needs a fresh replay and independent review. |
| [Optional AWS worker](aws.md) | [All 14 sessions and six audit facts passed](M2.7.md#current-worker-attempt). Verified expiry, recovery after login loss, archive integrity and cleanup. | The cloud host is trusted. Deliberate interruption has synthetic coverage only. No seL4 deployment on EC2 was tested. |
| [Upstream configuration matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) and [assumptions](https://sel4.systems/Verification/assumptions.html) | Listed AArch64 configurations include the Pi 4B and describe C correctness, access control and information flow under their assumptions. | The E1 reference boot uses matching kernel inputs. Its emulator and loader remain trusted. Boot, debug printing and device address translation fall outside that coverage. Match the revision, theorem, options and platform before claiming any part. |
| [Microkit manual](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md) and [seL4 roadmap](https://sel4.systems/roadmap.html) | Microkit 2.4.0 documents protection domains and separate SMP configurations. Upstream lists AArch64 MCS and multikernel verification as ongoing work. | Support for SMP does not establish a per-core multikernel proof. A future upstream result still needs a configuration match and cannot prove Kuzelan's relay, workers or allocator. |

## Updating the matrix

Use the [research method](../ROADMAP.md#research-method) and [verification record](../templates/verification.md). Keep a dated row per configuration when alternatives diverge. Link the milestone acceptance ID, exact property, revision or digest, kernel options, workload, theorem or test, independent check and remaining assumptions. Use **model-proved** only for the stated abstraction and **implementation-proved** only for the verified executable scope. Record counterexamples and blocked checks explicitly. Preserve earlier rows with their dates when evidence changes.

Reassess the affected cells when a dependency, placement, policy or proof assumption changes. Apply the [kernel replay policy](README.md#kernel-replay-policy) to kernel results. Leave any unsupported claim open and continue independent work under named assumptions.
