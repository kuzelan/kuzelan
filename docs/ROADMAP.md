---
title: Kuzelan roadmap
type: roadmap
status: active
tags: [architecture, research, deployment, testing]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Kuzelan roadmap

**K0 complete · 21 December 2026.** The maintainer approved the [initial research baseline](milestones/K0.md#acceptance-record). All five [foundation experiments](../experiments/README.md) have results. M2.7 achieved its reference replay objective. M1, M2, M2.5 and M2.6 remain partial.

**Next · [M3](milestones/M3.md)** will inspect the Rust task’s installed permissions before adding communication between tasks. M3–M15 remain proposed.

## Phase 1 · Foundations

| Milestone | Status | Result |
| --- | --- | --- |
| [K0 · Open research foundations](milestones/K0.md) | **Complete** | Local checks and the [source-only review](research/provenance.md#source-release-check) passed. Both independent review findings were fixed and retested. |
| [M1 · Host read](milestones/M1.md) | Partial | **[Read contract proved](verification/M1.md#claim-boundary).** Changing another tenant’s row cannot change the caller’s result. Swapping rows broke both the test and the proof. |
| [M2 · Rust boot](milestones/M2.md) | Partial | **[Rust started on seL4](verification/M2.md#reproduction-and-results)** in QEMU. The checker rejected a missing ready marker and accepted the identical rebuild. |
| [M2.5 · Proof scope](milestones/M2.5.md) | Partial | **[Image substitution detected](verification/M2.5.md#review-and-reproduction-record).** Changing task priority changed the image hash but left the serial output identical. The test compares every byte of all three traces. |
| [M2.6 · Classic seL4](milestones/M2.6.md) | Partial | **[Classic and Microkit boots compared](verification/M2.6.md#what-verification-changes).** The separate Pi 4B build now checks both the kernel C and configuration header against the proof inputs. |
| [M2.7 · Reference kernel proof replay](milestones/M2.7.md) | **Complete** | **[Kernel proofs reproduced](verification/M2.7.md#current-worker-attempt).** All 14 Isabelle sessions passed on the AWS worker. KuzelanAudit checked six named facts. |

The status column tracks milestone acceptance. A **partial** milestone can already have a verified result within a narrower scope. The [verification matrix](verification/placement.md) shows exactly what was tested, proved or assumed.

[E1](verification/M2-followup.md#pi-boot) boots the unchanged Pi reference on a local 8 GiB model and [tests frame allocation](verification/M2-followup.md#root-task-memory). No QEMU guest runs the M1 service or inherits the Pi kernel proof. The [updated audit](verification/M2-followup.md#proof-records) passed a fresh AWS replay after the directory move. The [earlier result](verification/M2.7.md#rechecking-the-archived-result) remains tied to the archived bundle. The [four-thread local replay and live interruption exercise](milestones/M2.7.md#tooling-follow-up) remain open and do not block M3. Apply the [replay policy](verification/README.md#kernel-replay-policy) before reusing evidence.

## Phase 2 · Isolation and communication

**Proposed · M3–M7**

Start with the single task in M3. From M4 through M7, use two callers and the [M1 read contract](milestones/M1.md#contract). Keep the policy fixed so a change in behaviour has a known reference.

| Milestone | Decisive experiment |
| --- | --- |
| [M3 · Inspect installed permissions](milestones/M3.md) | Recover the rights of the single M2 task independently. Detect an added right and restore the baseline **before implementing inter-process communication (IPC)**. |
| [M4 · Communicate across VMs](milestones/M4.md) | Give each client and the service a separate single-vCPU seL4 VM. Swap sender bindings and delay a reply across restart. |
| [M5 · Share one core](milestones/M5.md) | Run the same clients and service in separate protection domains on one kernel. Check endpoints, forbidden mappings and peer progress. |
| [M6 · Reuse a verified service](milestones/M6.md) | Have another developer integrate the unchanged service into a second workload. Vary the workload and transport separately. |
| [M7 · Compose services](milestones/M7.md) | Misconnect a broker while the read still satisfies its contract. Determine whether a wrong reply was prevented or only detected. |

## Phase 3 · Untrusted applications

**Proposed · M8–M10**

| Milestone | Decisive experiment |
| --- | --- |
| [M8 · Bound an untrusted application](milestones/M8.md) | Compare guest runtimes under cancellation, malformed input, stale handles and budget exhaustion. |
| [M9 · Contain a compromised converter](milestones/M9.md) | Convert one synthetic document. Substitute hostile code and check data access, egress, reply routing and recovery. |
| [M10 · Compare one kernel with several](milestones/M10.md) | Fault the converter and a privileged component separately. Compare costs and decide whether a physical partition experiment is justified. |

## Phase 4 · Hardware and scalability

**Proposed · M11–M14**

| Milestone | Decisive experiment |
| --- | --- |
| [M11 · Test hardware and I/O](milestones/M11.md) | Boot on one physical core and check device ownership. Investigate TLS, storage and networking where the workload needs them. |
| [M12 · Evaluate one kernel per physical core](milestones/M12.md) | If M10 justifies separate kernels, repeat both faults on the board. A supported decision to retain one kernel is a valid outcome. |
| [M13 · Run one service across cores](milestones/M13.md) | Interrupt a worker during a retry and compare the result with a sequential service. Assess shared-memory and message-passing designs separately. |
| [M14 · Reassign components across a pool of cores](milestones/M14.md) | Interrupt handoffs under load. Check revocation, data clearing, ownership, budgets and recovery. |

## Phase 5 · Independent deployment

**Proposed · M15**

[M15 · Independently assemble and verify a deployment](milestones/M15.md) asks a second operator to rebuild a selected configuration, check what started and inspect effective permissions. Reject substitution, stale evidence and unauthorised changes. Recheck every permitted transition, including updates and rollback.

## How to progress

Can an operator assemble a system from independently checked services and still explain what a compromised application can do? The [charter](VISION.md) sets the goal. The [status page](STATUS.md) records what has run. The [milestone history](research/milestone-history.md) maps earlier proposal numbers to this plan.

Use the milestone order to choose the next experiment. A missing third-party proof limits the claim that depends on it. A [conditional model](verification/README.md#working-with-incomplete-dependencies) or independent experiment can proceed under named assumptions. Keep missing results open. For example, M5 can use M4's request history without a working VM relay. Comparing the two implementations requires evidence from both.

The [comparison method](research/placement.md) explains how to vary one factor at a time. The [roadmap decision](decisions/0007-roadmap.md) explains why each experiment has one milestone. A deployment need only include the designs its operator selected.

## Research method

1. **State a falsifiable question.** Define the successful behaviour, the failure that would contradict it and any measurement thresholds before experimenting.
2. **Start with existing work.** Compare relevant seL4 components and alternatives, including licences, proof coverage, trust assumptions and maintenance cost. Explain any new implementation.
3. **Run the smallest useful experiment.** Use synthetic inputs, an allowed case, a denial or deliberate violation, and a clean rerun. Identify the exact build and how each observation was obtained.
4. **Invite independent reproduction.** Provide the contract, commands, inputs and expected results. Record what another reviewer observed and where results disagree. [Classify each claim](verification/README.md#how-to-classify-a-claim) separately.
5. **Record the outcome.** A reproducible counterexample can close an investigation with a negative result. Missing evidence leaves it blocked. Preserve failed attempts, name the unsupported claims and say what would change the decision.
6. **Identify what others can reuse.** Prepare a shareable reproducer, component or finding. Record whether it belongs upstream, what needs review and any restrictions on sharing. Publication and upstream submissions require separate approval.

Use the [templates](templates/README.md) and [contribution guide](../CONTRIBUTING.md). Keep sensitive findings on the [private reporting path](../SECURITY.md).
