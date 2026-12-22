---
title: Capabilities and grants
type: architecture
status: active
tags:
  - capabilities
  - isolation
milestones:
  - M1
  - M2.5
  - M3
  - M4
  - M5
  - M7
  - M8
  - M12
---

# Capabilities and grants

A grant describes which operation the service will accept. A capability in the proposed system determines which interface a component can invoke. Possessing a route to the service must never mean unrestricted access to its data.

| Input to a read | Source in M1 | Evidence needed in M4 and M5 |
| --- | --- | --- |
| Authenticated tenant | Trusted fixture | Service resolves the caller from a trusted invocation binding. A cannot obtain B's binding. |
| Read grant | Optional tenant and single key | Only the approved issuer can create the grant. The service checks both fields on every invocation. |
| Tenant claim and key | Untrusted bytes | Malformed requests fail closed. A client cannot override either trusted field. |
| Reply route | Direct return to the fixture | A reply reaches only the invoking client. |

For example, A holding a grant for B cannot read B0 even by supplying a matching B claim. See the [policy table](../milestones/M1.md#contract) and [verification record](../verification/M1.md). If the issuer itself mislabels A as B, the service sees a different principal. The [threat model](../security/THREAT-MODEL.md) tracks that assumption.

## The M3.1 contract

[Decision 0010](../decisions/0010-permission-contract.md) makes permissions part of a component's contract. In the [machine-readable graph](../../experiments/m3-permissions/contract.json), each edge names a holder, an object, the means of access, the permitted operations and a group of actors able to change that relationship. The [threat model](../security/THREAT-MODEL.md) treats the Rust task and its runtime as one potentially hostile principal. The [M3.2 comparison](../verification/M3.md#inspection-result) binds the policy to this target and rejects the M2 debug image. The table below describes the requirements.

**Scope.** One quiet M2 task at the first instruction of its executable, before Rust init. Its sole positive obligation is to emit the M2 startup marker during init. No service calls, delegated grants or liveness guarantee. The runtime waits for notifications after init. The contract allows the application no channel, device, IRQ, untyped memory, scheduling control or authority over other threads. Deny unlisted rights. A missing required right is also a mismatch. Unknown observations block acceptance.

| Actor | Required or tolerated authority | What could change it |
| --- | --- | --- |
| Task | One private executable text region, writable non-executable data, stack and IPC buffer, debug print for this test. Reserve runtime slots 1, 3 and 4 for the receive-only notification, own VSpace reference and empty reply object. | The initialiser sets up both address spaces and slots. The monitor controls the task thread. Account for reconfiguration of its roots even if the original slots never change. |
| Monitor | Its own private text, data, stack and IPC buffer, debug print, fault receive endpoint, own reply object and task thread control. No task data alias. | Setup assigns the monitor's roots and scheduling context. Its thread capability can change task execution and, given suitable additional capabilities, its bindings. Trace every such prerequisite. |
| Kernel | Hold each thread's CSpace and VSpace roots, scheduling context and IPC buffer binding. Route task faults to the monitor. Direct memory access and object management are trusted. | Setup creates bindings. Kernel operations can change scheduling, fault and reply state. Inspect the invoker as well as the kernel. |
| Initialiser | Setup needs resource creation, capability distribution, mapping and thread launch. At entry, residual rights are tolerated only if inert. | Enumerate every surviving reference from the setup inventory, including setup's own memory, untyped ancestors, copies and derivations. Exclude every route to resume, reconfigure, delegate, remap or revoke through them. Suspension alone is insufficient. |
| Observer | Host and emulator can read or replace memory, alter execution and substitute an image. The probe only requests breakpoints, execution control and reads. | Trust the operator and local tools. No guest capability grants or restricts this access. |

Each private region means only pages needed by the reviewed executable segments or runtime allocations. Bind text and data to the page-rounded load segments, the stack to its declared bounds and the IPC buffer to its own frame. Do not permit a second user mapping, including through a different virtual address or a retained setup mapping. Count the kernel window and host access separately. Require explicit bounds and physical identities before accepting a concrete mapping. A logical name alone cannot authorise a frame.

The graph distinguishes a reference to the task's own VSpace from permission to add arbitrary mappings. Resolve the operations each object actually permits, including copies, minting, deletion, transfer and reply-capability rights. A reference with additional effective authority requires review. The change groups include privileged kernel and host intervention across all guest edges. The monitor can alter the effective task graph by changing its bindings. An invoker can consume reply state through the kernel. Neither reply object authorises arbitrary communication. The debug interface is an ambient path outside the capability table. [Extra diagnostic operations](../verification/M3.md#controls-and-limits) already exceed the print requirement.

## Authority checks before accepting M3

In the original debug image, the task has a receive-only notification capability in its table. The kernel also binds the notification to the task thread. The v1 contract lists only the former. The release review found that direct receive works without the binding. The task’s VSpace capability in slot 3 also supports four cache operations beyond the listed reference. The [installed mapping inventory](../verification/M3.md#inspection-result) also shows why checking a task's own page permissions is insufficient. The inactive initialiser still maps all eight executable-image frames of the task and monitor with write and execute access.

## The M3.2a release contract

The historical [v2 comparison](../../experiments/m3-permissions/contract-v2.json) gives the single task just one receive-only notification. The runtime waits directly. Its thread has no bound notification, fault handler, reply object or user-accessible VSpace capability. The kernel still holds the address-space binding. [Static setup](../decisions/0011-release-baseline.md) hands over the task frames, changes its own capability root and suspends. The [release inspection](../verification/M3-release.md) verifies both active roots and the detached boot table. Keep the original debug failure as evidence.

The [initialiser proof](../verification/M3-initialiser.md) checks the compiled setup and projects the two users onto this graph. The [scheduling proof](../verification/M3-scheduling.md) rules out child execution between Resume and boot-table detachment in the supported model. The retired setup retains its self-TCB capability. The task can neither invoke it nor reach the boot table. A new peer, transfer path or fault handler invalidates the closed-system argument.

## Single-thread release contract

[Decision 0015](../decisions/0015-v3-baseline.md) selects this handover from M3.3. [Contract v3](../../experiments/m3-permissions/contract-v3.json) keeps the receive-only grant. The boot thread changes its own CSpace, VSpace and IPC buffer. At the [checked return](../verification/M3-single.md) its CSpace contains only notification slot 1. The old table still holds broad rights and a copy of the TCB capability. No user can reach that table. Retaining the old physical objects does not give the component a way to invoke them.

[M3.3](../verification/M3-grant.md) observed the active task slot gain send and return to receive-only after a clean rebuild. The boot table’s source capability retained both rights throughout. Follow the active TCB’s root to identify the holder. [M3.4](../verification/M3-reproduction.md) independently repeated this check. [M3.5](../verification/M3-enforcement.md#notification-and-empty-slot) directly invoked slots 1 and 2. Only the extra permission enabled a signal. If a required right is unobservable, reassess the initialiser and [classic alternative](../decisions/0004-classic-comparison.md).

## Processor permissions

A task can execute some processor operations without invoking a kernel object. Removing slot 3 closed the VSpace invocation path. On the stock kernel it left direct cache maintenance and physical timer access available. [Restricted v3](../decisions/0016-platform-authority.md) requires both the task contract and an independent [platform contract](../../experiments/m3-permissions/platform-v3.json). The task graph denies unlisted rights. The platform gate checks only named operations and register values. [Other operations](../verification/M3-review.md#unlisted-operations) require separate evidence. The boot kernel sets the controls. The host can change them and remains trusted. [Inspect them](../verification/M3-review.md) before attributing a denial to the intended configuration. Recheck on every context change that can restore different controls.

## Crossing a kernel boundary

In [M4](../milestones/M4.md), run each client in its own single-vCPU VM and the service in a third. Trace authority through both local endpoints and the transport between them. A badge copied into a message is caller-controlled data unless the receiving side can independently establish its origin. Identify who binds each peer to a principal, who can redirect the channel and who owns each shared buffer.

For example, swap A's and B's channels while keeping the request bytes unchanged. Require an independent check to detect the swapped binding. Restart the receiving component, reuse a channel number and deliver an old request. Check that it cannot exercise a new grant. Record any assumed transport guarantees in the [evidence matrix](../verification/placement.md). If [M12](../milestones/M12.md) uses separate physical kernels, repeat these checks on the actual cross-kernel channel.

## Shared kernel

For the [M5 local experiment](../milestones/M5.md), freeze the expected two-client graph before generating a system description. The proposed policy follows.

- Give A and B distinct badged capabilities to invoke a higher-priority service. Its local channel IDs must be distinct **after** runtime masking. A client-local channel number is insufficient. The pinned [builder](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/tool/microkit/src/capdl/builder.rs#L1229-L1276) uses bit 63 and the receiving end's ID. The [runtime](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/libmicrokit/src/main.c#L156-L189) dispatches protected calls using the low six bits. Verify the full badge, its provenance and the resulting mapping. A badge labels the authority used at that endpoint. Copies can share the same badge. Check every holder and possible recipient before treating that label as a tenant binding.
- Set `pp` only at the caller and `notify="false"` on both ends. Notification defaults to enabled in the [manual](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md#L1229-L1244). Check [call rights](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/tool/microkit/src/capdl/builder.rs#L106-L115) for send and GrantReply, without receive or Grant. The kernel Grant right controls capability transfer. The M1 grant authorises a data operation. Keep these separate.
- Reject unexpected labels, lengths, extra capabilities and unknown bindings before lookup. Check the minimum rights for replies, sanitise all returned words and bind each reply to its pending caller. Review send without call, fault, cancellation, replay and interleaving. Clients can invoke kernel interfaces directly. A wrapper cannot enforce this policy against its caller.
- Map the store frames only into the service's private address space. Inspect writable aliases, shared frames, IPC buffers, page tables, CNodes, untyped memory, thread controls, fault endpoints, reply objects and scheduling authority. Include the initialiser and its residual capabilities, monitor, parents, observers and any party able to copy, mint, move, revoke or remap. Account for possible changes after startup.

## Evidence to require

Independently compare the policy, decoded embedded capDL and instantiated state. One candidate is a trusted external emulator observer paused after setup and before untrusted execution. Validate the decoder against the exact kernel layout, resolve object references and frame aliases, and record how the snapshot was timed. Repeat after calls and faults and bound what can change between snapshots. An instrumented build needs its own identity. If essential state cannot be recovered on the one-task baseline, stop before implementing IPC. Missing evidence on a later layout blocks the corresponding authority claim, including M5.3 on a shared kernel.

Use the following controls on the shared kernel.

| Case | Expected result |
| --- | --- |
| A binding, trusted A0 grant, A asks for A0 | Only A receives 11. B's equivalent call returns 22. |
| A binding, A asks for B0 | Denied even if the message names B and the target exists. |
| A gains a second capability bearing B's badge | Reject the permission graph even if A never uses that capability. |
| Remove a required `notify="false"` in a disposable build | Detect the additional signal path and name its source and destination. Rebuild cleanly and confirm it disappears. |

Trace the complete distribution and transfer paths, including setup authority, from the [M3 baseline](../milestones/M3.md) through each new configuration. [M7](../milestones/M7.md) checks that the principal established at the first endpoint remains the one authorised by the service. [M8](../milestones/M8.md) adds the question of when a [guest handle](guest-runtime.md) stops working.
