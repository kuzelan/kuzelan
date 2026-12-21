---
title: Guest runtime
type: architecture
status: proposed
tags:
  - guest
  - http
  - isolation
milestones:
  - K0
  - M7
  - M8
  - M9
  - M13
  - M14
---

# Guest runtime

**Proposed for [M8](../milestones/M8.md).** The application may be malicious. Its runtime must limit inputs, imports, execution and replies while keeping authentication and grant issuance outside guest control. No guest engine has been chosen.

## Evaluating WebAssembly

[WebAssembly](https://webassembly.org/docs/security/) is a candidate for running code compiled from different languages. A module would receive a small set of host functions. For the [M9 converter](../milestones/M9.md), the host could supply a bounded read of the current document and a single reply operation. The module would never choose which principal owns the request.

Compare the declared imports with the functions actually linked, the handles they receive and the seL4 permissions of the runtime and its helpers. A generic host call that opens arbitrary files would defeat the restriction even if the module used only declared imports. Test a forbidden import, a stale handle, an oversized response and recovery on the next request.

Document the engine, any compiler, host bindings, memory accounting and interruption mechanism as dependencies. Include indirect calls and work the host performs on behalf of the guest. Distinguish faults in the module from faults in the runtime itself. Compare an alternative guest design against the same [M8 criteria](../milestones/M8.md) before selecting an engine.

## One request's lifetime

Use a local adapter and synthetic identities. Apply the [M7 binding checks](../milestones/M7.md) to the adapter, guest runtime and service. If testing an HTTP adapter, include a forged tenant header and a failed authentication attempt. The former must confer no authority and the latter must never reach the guest.

1. Authenticate A outside the guest. Allocate bounded request state and a response route owned by the adapter.
2. Expose the request and only the operations allowed by the deployment and A's live context. The service still checks the [grant](capabilities.md) on each read.
3. On success, deliver exactly one bounded reply to A. On cancellation, timeout or failure, close the route and retire the authority before reusing anything.
4. Start B. Replay A's stale handle and deliver a late A reply. Neither may reach B or recover A's data. A fresh guest alone cannot retire a handle retained by a host component.

Compare fresh instantiation and reuse against this sequence. Record all state that can outlive a guest, including queues and pending replies. Repeat the cancellation case across [M13 workers](../milestones/M13.md) and again after [M14](../milestones/M14.md) reassigns A's worker to B. Check all copies of the grant and charge outstanding work to the original invocation even if the worker changes.

The [tenant isolation claim](../security/tenant-isolation.md) currently covers only a single read. The [threat model](../security/THREAT-MODEL.md) records the additional risks.
