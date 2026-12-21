---
title: Capabilities and grants
type: architecture
status: proposed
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

## Authority checks before accepting M3

Before writing IPC, define the expected capabilities and mappings of the single M2 task independently of the generator. Recover the installed state and check it against that policy. Add an unintended right in a disposable image, identify the mismatch independently, restore the original and repeat. If a required right is unobservable, reassess the initialiser and [classic alternative](../decisions/0004-classic-comparison.md) before continuing.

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
