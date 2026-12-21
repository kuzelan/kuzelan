---
title: Threat model
type: threat-model
status: active
tags:
  - security
  - isolation
milestones:
  - K0
  - M1
  - M2
  - M2.5
  - M2.6
  - M2.7
  - M3
  - M4
  - M5
  - M6
  - M7
  - M8
  - M9
  - M10
  - M11
  - M12
  - M13
  - M14
  - M15
---

# Threat model

Protect the tenant's data, the authority to request it and the route back to the correct caller. Treat application code, request bytes and claimed identifiers as untrusted. A caller may know another tenant's name and key. The [M1 proof](../verification/M1.md) covers a single read's returned status and value. The following boundaries belong to the [target design](../ARCHITECTURE.md).

| Failure to prevent | Required control and observable check | Current evidence or next checkpoint |
| --- | --- | --- |
| A stale proof is presented for a different system | Check the exact source, generation, sessions and trust assumptions. Preserve failed controls. Bind session databases to the recorded release and runtime. Trust the proof host and its operator. | [Replay policy](../verification/README.md#kernel-replay-policy) |
| A proof worker leaks account data, overspends or returns unrelated evidence | Verify member identity, ledger and expiry before use. Send only reviewed source. Check the run ID, receipts and teardown inventory locally. A compromised operator can forge consistent evidence. | [AWS procedure](../verification/aws.md) and [current limits](../verification/M2.7.md#optional-aws-profile) |
| A claims B or asks for a forbidden key | Check the trusted caller and matching grant. Return the same denial for a present and absent target. | [M1](../milestones/M1.md) proved for the read, context origin assumed |
| A client bypasses the read or presents itself as another client | Only the service owns storage. Verify that clients cannot acquire another binding, map the store or grant themselves additional rights. | [M4 virtual machines](../milestones/M4.md) and [M5 shared core](../milestones/M5.md), proposed |
| A pre-built service differs from the implementation covered by a proof | Bind the claim to the reviewed source, build, configuration and installed bytes. Substitute a different build and require detection even when normal operations succeed. | [M6 component evidence](../milestones/M6.md) and [M15 deployment checks](../milestones/M15.md), open |
| A broker supplies a valid identity and grant for the wrong caller | Independently trace the caller to the service. Deliberately bind A to B and require detection even when the read satisfies its contract. | [M7](../milestones/M7.md) proposed |
| An imported function acts as an unrestricted file or network proxy | Compare the interface and its actual host bindings. Exercise an allowed request and a request for an unrelated object through that same function. | [M8](../milestones/M8.md) and [guest evaluation](../architecture/guest-runtime.md#evaluating-webassembly), proposed |
| Guest state, grants or replies survive a request | Scope handles to a live invocation. Cancel A, start B and deliver A's late reply. B must see neither data nor authority from A. | [M8](../milestones/M8.md) proposed |
| Guest failure exhausts a shared resource | Bound request, execution and response resources. Stop the failing invocation and demonstrate that a subsequent request succeeds. | [M8](../milestones/M8.md) proposed, general availability remains open |
| A compromised converter can reach a second document, a signing key or a socket | Recover effective capabilities, shared mappings, device and broker access. Reject extra authority even when allowed operations succeed. Check revocation and request reuse. | [M3](../milestones/M3.md) and [M9](../milestones/M9.md), open |
| A partition can reach another through DMA, interrupt routing or privileged boot software | Record device ownership and shared privilege. Test forbidden transfers on the selected hardware. Analyse contention separately. | [M10 comparison](../milestones/M10.md), [M11 board checks](../milestones/M11.md) and [M12 physical partitions](../milestones/M12.md), open |
| Optional network, TLS, storage or provider access exposes data | Identify plaintext, key and storage access. Test denied egress. Compare recovery with the declared failure contract and document provider privileges where applicable. | [M11](../milestones/M11.md) proposed |
| Configuration drift or an update silently changes authority | Compare approved and actual permissions and artefacts. Reject an unapproved change and record who could override the check. | [M15](../milestones/M15.md) proposed |

See [tenant isolation](tenant-isolation.md) for the boundary between the read proof and the proposed system guarantees.

## Placement and reassignment

When [comparing layouts](../research/placement.md), hold the application policy fixed. For each case, identify who can change the layout and how the observer checks their actions. Track assumptions and unresolved claims in the [evidence matrix](../verification/placement.md).

| Milestone | Failure to investigate | Independent check |
| --- | --- | --- |
| [M3](../milestones/M3.md) | The initialiser installs an unexpected right without changing startup behaviour. | Inspect the one-task baseline before IPC. Add an extra right and require detection, then restore and recheck. |
| [M4](../milestones/M4.md) | A host bridge substitutes a peer or reuses an old reply after a VM restarts. | Swap one binding and require detection even if legitimate requests still succeed. Deliver a pre-restart reply to a reused channel and verify that it cannot complete a new request. |
| [M5](../milestones/M5.md) | A client on a shared kernel acquires another client's endpoint. | Inspect every badge holder. Add an extra capability, require detection before use and verify the restored configuration. |
| [M12](../milestones/M12.md) | A privileged component on one core can remap memory or interrupt another partition. | Compare the declared partition with the actual boot state and reassignment paths on the selected hardware. |
| [M13](../milestones/M13.md) | Two workers complete the same request or exceed a shared budget. | Delay a worker, retry on another, then resume the first. Count deliveries at the caller and allocations across workers. |
| [M14](../milestones/M14.md) | A pool manager gives B a resource while A retains access or leaves readable data behind. | Interrupt reassignment at each step. Check for simultaneous ownership, residual bytes and stale grants. Require safe recovery before reuse. |

## Diagnostic boot boundary

[M2](../verification/M2.md) uses a trusted debug console to observe a synthetic task. A forged transcript could satisfy the observer. The marker is neither attestation nor evidence of separation. Never send tenant data to this channel. Revisit the enabled debug interfaces, loader, scheduling context and initialisation authority before using an image to evaluate M3.

## Image identity and privileged observers

[M2.6](../verification/M2.6.md) additionally trusts the local Docker daemon, source build, C loader, static object layout and syscall ABI. A suspended root can retain the authority to change the entire graph. Establish who can resume it. Classic scheduling adds starvation risk without MCS budgets. Keep this comparison synthetic.

In the [M2.5 substitution](../verification/M2.5.md#image-substitution), changing the configured task priority produced a different image with the same complete serial trace. The trusted local launcher, SDK, compiler, emulator and host can all influence the result. Require an independently approved identity and fresh measurement for deployment. Never let the same untrusted component both select the expected policy and certify the running state.

For the [M3 inspection](../architecture/capabilities.md), account for monitor access to thread state, residual setup authority and enabled debug facilities. In M4 and M5, also examine untrusted direct system calls and every alias of service memory. An observer with privileged access can read or alter the data it inspects. Keep it outside the client boundary, state how it is trusted and limit conclusions to the configuration it observed. A debug-only test cannot certify a release image.

## Trust that remains

In M1, trusted code supplies both the principal and the grant. Even a valid grant for B does not authorise A. If a compromised issuer labels A as B and supplies a matching B grant, the read sees a valid B operation. That counterexample explains why the binding and issuer need separate evidence.

For a deployment, count the boot chain, kernel configuration, privileged drivers, guest runtime, authenticators, policy generator, installers and update operators as trusted wherever they can affect a claim. Include managed TLS or an external database when used. Record what each can read or change and whether the system detects a deviation.

A uniform denial says nothing about latency or logs. The current claim excludes side channels, exhaustion, concurrency, hostile same-process code, compilation, networking and durability. Track any expansion of that claim in the [verification guide](../verification/README.md).
