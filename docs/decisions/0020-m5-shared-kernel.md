---
title: Decision 0020 · Shared-kernel layout for scoped M5 experiment
type: decision
status: accepted
tags: [architecture, capabilities, isolation, sel4]
milestones: [M1, M3, M4, M5]
---

# Decision 0020 · Shared-kernel layout for scoped M5 experiment

[Milestone](../milestones/M5.md) · [Test plan](../verification/M5-plan.md) · [Capability inventory](../architecture/capabilities.md#shared-kernel) · [Threat model](../security/THREAT-MODEL.md)

## Scoped outcome on 25 December 2026

The lead authorized acceptance of the whole M5 milestone once its original
requirements were satisfied within the agreed experimental scope. The
[whole-M5 acceptance record](../milestones/M5.md#whole-m5-acceptance-record)
and [source-export campaign](../verification/M5-plan.md#source-export-verification-on-25-december-2026)
select this shared-kernel layout for the pinned local QEMU experiment. The
[startup argument](../verification/M5-startup.md#from-compiled-calls-to-the-startup-invariant)
connects the all-orders abstract model to the compiled release barrier,
observed installed state, 188 injected pre-effect failures and source-audited
partial effects. This is a conditional tested layout result, not a kernel,
compiler, arbitrary-control-flow or composition proof. The initialiser's
child-image aliases and monitor's TCB authority remain trusted; no user path
to setup authority was observed. The original M5.1–M5.5 results and their
unverified stronger properties retain the scopes recorded by the milestone.

## Original question and candidate

Can A, B and a read service run as three protection domains on **one single-core seL4 kernel** while satisfying the [M1 read table](../milestones/M1.md#contract)? This was the design candidate before construction; the accepted image and its limits are recorded above and in the linked milestone. M4 used three kernels in three VMs and a trusted host relay. Carry forward exactly A0 = Value(11), B0 = Value(22), A2 = Missing, including that order and a reversed completion control, but do not reuse M4's transport or authority evidence.

Use Microkit protected calls as the selected local transport. A and B each receive one distinct call capability to a higher-priority service; both channel ends explicitly set `notify="false"`. The service owns its store frames and a fixed table that resolves the invocation's **installed badge** to A or B. The client supplies only claimed tenant and requested key. A badge copied into request bytes has no standing. Verify the full badge, its issuing capability and every holder; the runtime's low-six-bit dispatch must preserve the A/B distinction. A call's kernel reply path must return only to its pending invoker. No client-selected reply endpoint is accepted.

The proposed wire request is one seL4 word: low byte claimed tenant, next byte key, all other bits zero. Require the exact protocol label, one word, zero extra capabilities and zero upper bits before store lookup. Return one status word and one value word: Denied, Missing or Value(u32); the value word is zero for non-values. Reject wrong length, label, upper bits and extra capabilities with a bounded Denied reply and no store read. Inspect the compiled IPC path and test direct syscalls as well as wrappers. The linked compiled and live controls subsequently checked this encoding on the pinned image; they do not verify a general runtime ABI.

The service's trusted configuration issues single-key **data grants**. In the clean configuration it selects `Grant(A,0)`, `Grant(B,0)` or `Grant(A,2)` from the trusted badge and requested key; other pairs have no grant. The issuer is the trusted system builder and service configuration, not a client. A disposable configuration can omit A0 or bind A0 to `Grant(A,2)` to exercise absent and mismatched grants. The service passes the badge-derived caller, the byte claim and key, and the selected grant to the unchanged M1 read function. The service cannot treat seL4's `Grant` transfer right as an M1 data grant. The configuration, compiled service table, installed endpoint rights and any monitor authority to alter them must be recorded separately.

## Startup safety gate

M3 v3 proves a one-thread handover under its pinned kernel effects. It does not prove this layout. The multi-domain candidate must establish the following for every setup order, arbitrary pauses and a failure after any setup or release step:

1. A user can become runnable only after its CSpace, VSpace, IPC buffer, executable and writable mappings, endpoint binding, scheduling context and processor policy are final. No user has an alias of the store or a path to setup authority.
2. A failed setup cannot release an unfinished user. A failure after one release may leave that finished user runnable, but it cannot give that user authority over an unfinished peer or the setup objects. Progress after a failure is not assumed.
3. The initialiser and monitor's retained authority, including all CNodes, untyped, TCB, VSpace, reply, scheduling and fault paths, is explicitly inventoried. Any retained ability to change bindings remains trusted and blocks an unconditional isolation claim. A completed user cannot acquire it through IPC or another user.

Prefer constructing and checking all three domains while suspended, then releasing only finished domains. This ordering is a design hypothesis: inspect the actual generated initialiser, invocation sequence and kernel state before relying on it. A bounded state model must cover every order and injected partial failure, and its effects must be tied to the compiled setup and live observations. A model pass alone cannot qualify the image. No scheduler budget or priority premise may be used to prove startup safety. The M3 two-thread early-dispatch counterexample remains a required regression challenge.

## Chosen local input

The local M5 experiments now use unedited upstream seL4 `8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d` through the [M4.0 source build](../verification/M4.0.md#upstream-build-comparison) and Microkit 2.4.0. The [M5.1 record](../verification/M5.1.md) pins the resulting loader, role ELFs, generated graph and complete restricted kernel load bytes. This selects an experimental QEMU image and does not add a matching kernel implementation proof. The provisional patch mentioned below was an earlier candidate, not the input to the integrated local runs.

The [M5.2 disposable Grant control](../verification/M5.2-grant-positive-builder.md) uses a separately pinned, test-only extension of the Microkit builder. It adds A's Grant-enabled protected-call cap and an invocable service self-CNode receive path; neither change enters the clean image. A stock builder cannot express those two forms, while extending the privileged initialiser would add another trusted component. The narrow builder fork was selected for this counterexample trial, with its source, archive, generated graph, installed slots and clean restoration checked independently. The fork, stock initialiser, observer and kernel remain trusted for the result; the local observation is not an upstream Microkit or seL4 guarantee.

## Platform and authority gates

The provisional [M4 source-kernel edit](0017-source-kernel.md) at seL4 `6afa59fbcddffdb7029ab5559c10a0cad5caaa74` is a possible input, not a transferable M5 build result. Before building the layout, choose and pin the exact kernel source, patch state, configuration, Microkit builder, generated loader, device tree, compiler and three ELF files. Reproduce the applicable default and broken build controls if the provisional patch is used. seL4 PR #1892 has its own [upstream replacement checklist](0017-source-kernel.md#retire-the-patch-after-upstream-merge). Do not apply the M3 boot-byte transformation to a new kernel. The BCM2711 replay proves neither this QEMU MCS kernel nor the application composition.

Compare independent intended policy, generated capDL and **instantiated** capability and mapping state. Resolve all badges after runtime masking, aliases, derivation and transfer paths, including builder, initialiser, monitor, faults, IPC buffers, reply objects and scheduling authority. An unreadable required right blocks M5.3. Recheck the [seven processor readings and 13 named denials](0016-platform-authority.md) at startup and after A→B→service→A switches, faults and return paths. Test FP/SIMD separation across users or record it as an unresolved confidentiality dependency. Repeat the relevant [M3.5 live memory, empty-slot, notification and halt trials](../verification/M3-enforcement.md) on the changed image. A debug observer is an external trusted measurement path, never the enforcement mechanism.

## Rejected shortcuts and cost

Three independent QEMU processes can reproduce M4 request values but do not test M5's shared-kernel isolation. A host relay or debugger-injected reply cannot establish the local endpoint binding. A generated capability report without installed-state inspection cannot establish M5.3. Reusing M3's one-user proof would miss early peer dispatch. The cost of the candidate is a new multi-user startup argument, exact image inspection and repeat live trials. If the Microkit initialiser or observer cannot meet these gates, revisit a classic seL4 construction rather than weakening a property.
