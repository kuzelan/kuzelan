---
title: Milestone history
type: research
status: active
tags: [documentation, research, testing]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Milestone history

The initial K0 proposals used HTTP and two tenants to ask whether an application could access only its own data. The [research roadmap](../ROADMAP.md) keeps the two callers as a repeatable experiment. It also asks whether someone else can reuse a component, check its assumptions when connected to another service and inspect what was installed.

## Reading earlier records

The maintainer accepted [K0.1–K0.7](../milestones/K0.md#acceptance-record) on 21 December 2026 after independent review and [two fixes](../STATUS.md#review-findings-and-remaining-checks). K0 establishes the source baseline. The proposal numbers below belong to earlier plans.

The original K0 review used source digest `2acd9a9321afd51e22a5c4afebbc744546e4c82dbefc00b67f21991547eeb858`. Keep the revision or digest and the original ID with any older result. M1 through M2.7 retain their experimental scope and evidence. [M2.5.4](../milestones/M2.5.md) includes a historical provider comparison. It creates no hosting requirement.

The same proposal number can occur in several plans. For example, M4.1 originally covered authentication, then service reuse, and now VM identity. Use the table for the source snapshot. No proposal acquired a result through renumbering.

## Current M5 acceptance history

On 25 December 2026, the lead approved [Decision 0021](../decisions/0021-m55-progress-scope.md)
and formally accepted M5.5 as a scoped tested result in
[Decision 0022](../decisions/0022-m55-acceptance.md). The lead then accepted
[M5.1–M5.4](../verification/M5-acceptance-assessment.md) against their original
criterion rows, retaining the stronger M5.2 wrong-key pre-policy and measured
operation-bound plan requirement as unverified. Following the completed
[source-export campaign](../verification/M5-plan.md#source-export-verification-on-25-december-2026)
and the conditional [startup/layout argument](../verification/M5-startup.md),
the lead's authorization to accept the whole milestone was applied within
that agreed experimental scope. [M5](../milestones/M5.md#whole-m5-acceptance-record)
is accepted as a tested local shared-kernel result, not a composition or
kernel implementation proof. Exact M5.5 endpoints, original fast-service
in-call A execution, arbitrary-schedule progress, live post-effect startup
preemption and arbitrary initialiser behavior remain unverified. Earlier
unsuccessful experiments keep their historical status. The current M5 IDs
are distinct from the initial K0 proposal IDs below; no earlier ID moved.

## M3 enforcement extension

[M3.5](../milestones/M3.md#demonstrate-permission-enforcement) adds live enforcement to the existing M3.1–M3.4 inspection criteria. The earlier mappings below retain their original scope. The [first M3.2 sample](../verification/M3.md#decoding-the-two-paths) matched two rights. The subsequent [inspection](../verification/M3.md#inspection-result) rejected the image. Both debug observations stopped before task execution. [M3.2a–M3.2e](../verification/M3-release.md) subsequently added a separate clean baseline before M3.3. Its task completes init and waits. The [M3.5 results](../verification/M3-enforcement.md) come from separately identified disposable images.

Whole-milestone review reopened M3 after M3.5. [M3.6–M3.9](../verification/M3-review.md) added checks for direct processor permissions, complete boot and fault observations, proof of the successful call sequence and another independent review. The original image and proof results remain historical. No earlier acceptance ID moved.

[M3.2f–M3.2i](../verification/M3-initialiser.md) add specification, construction, compiled initialiser verification and retirement review to that same release baseline. The altered proof inputs never run in the guest. [M3.3](../verification/M3-grant.md) later performed the real permission change and restoration.

[M3.2j–M3.2m](../verification/M3-scheduling.md) reopened the conditional retirement result and added a scheduler proof and independent checks before M3.3. The image and earlier invocation proof are unchanged. The new proof derives the scheduling condition for the pinned model.

[M3.2n–M3.2q](../verification/M3-single.md) add a separate single-thread handover and proof before M3.3. Retain the scheduler-dependent v2 proof and its counterexamples for comparison.

[Decision 0015](../decisions/0015-v3-baseline.md) promotes v3 from M3.3 onward after the successful M3.2q review. The original combined gate is now split into primary `./kuzelan m3 all` and optional `./kuzelan m3 compare` for v2. No acceptance IDs changed.

## Initial K0 proposals

| Initial K0 ID | Original question | Current destination |
| --- | --- | --- |
| M4.1 | Two identities, forged header and failed authentication | [M8.1](../milestones/M8.md#acceptance-criteria) and the [optional HTTP adapter](../milestones/M8.md#optional-http-adapter) |
| M4.2 | Undeclared operations and direct access | [M8.2](../milestones/M8.md#acceptance-criteria) |
| M4.3 | Cancellation, reuse and late replies | [M8.3](../milestones/M8.md#acceptance-criteria) |
| M4.4 | Malformed inputs, guest faults, limits and recovery | [M8.4](../milestones/M8.md#acceptance-criteria) |
| M5.1 | TLS termination and identity handoff | [M11.2](../milestones/M11.md) when transport is in scope |
| M5.2 | Persistence and crash recovery | [M11.3](../milestones/M11.md) for durable writes |
| M5.3 | Boot on operator-owned hardware | [M11.1](../milestones/M11.md) after the partition decision |
| M5.4 | Network confinement and recovery | [M11.4](../milestones/M11.md) for networked workloads |
| M6.1 | Approved permissions | [M15.1](../milestones/M15.md#acceptance-criteria) |
| M6.2 | Installed bytes and actual rights | [M15.2](../milestones/M15.md#acceptance-criteria) |
| M6.3 | Update and rollback authority | [M15.3](../milestones/M15.md#acceptance-criteria) |
| M6.4 | Claims after deployment | [M15.4](../milestones/M15.md#acceptance-criteria) |

## Research roadmap and placement proposals

The research roadmap snapshot `8a072d9b4e2cca4d16a535beb4ad447f0d777023e704ef5cf0807fc58dd462f0` introduced separate service milestones. The placement snapshot `38af94958facbe41c05db8b48810c0972fcf8b718bfd240dbf9bdcc5a7ffe72a` added the P identifiers. [Decision 0007](../decisions/0007-roadmap.md) retires those identifiers. Use the current destination for new work.

| Prior proposal | Current destination | Scope retained |
| --- | --- | --- |
| M3 inspection and P1 | [M3.1–M3.4](../milestones/M3.md) | Independent inspection, extra right, restoration and fallback before IPC |
| P2 | [M4.1–M4.5](../milestones/M4.md) | Two client VMs, one service VM, relay, faults and restart |
| M3.1–M3.4 and P3 | [M5.1–M5.4](../milestones/M5.md) in order, plus M5.5 | Reads, denials, effective rights and extra right, plus peer progress |
| M4.1–M4.5 | [M6.1–M6.5](../milestones/M6.md) | Independent service reuse |
| M5.1–M5.5 | [M7.1–M7.5](../milestones/M7.md) | Composition, misbinding and cancellation |
| M6.1–M6.4 | [M8.1–M8.4](../milestones/M8.md) | Guest limits and optional HTTP |
| M7.1–M7.4 | [M9.1–M9.4](../milestones/M9.md) | Compromised converter |
| M8.1–M8.4 | [M10.1–M10.4](../milestones/M10.md) | Compare faults and decide on hardware |
| M9.3, M9.1, M9.2, M9.4 | [M11.1–M11.4](../milestones/M11.md) respectively | Physical boot first, then TLS, storage and networking |
| P4 and physical follow-up to M9.3 | [M12.1–M12.4](../milestones/M12.md) | Independent kernels per physical core if justified |
| P5 | [M13.1–M13.4](../milestones/M13.md) | Workers, takeover and shared-memory alternative |
| P6 | [M14.1–M14.4](../milestones/M14.md) | Allocation, revocation and interrupted handoff |
| M10.1–M10.4 | [M15.1–M15.4](../milestones/M15.md) in order, plus M15.5 | Independent deployment, updates and all permitted transitions |

An omitted adapter, device or layout leaves its guarantees untested. See the [verification matrix](../verification/placement.md) for current evidence.
