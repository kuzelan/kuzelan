---
title: Architecture
type: architecture
status: active
tags:
  - architecture
  - security
  - capabilities
milestones:
  - K0
  - M1
  - M2
  - M2.5
  - M2.6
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

# Architecture

## Trust boundaries

The [charter](VISION.md) asks what a compromised application could do on a machine its operator controls. In the proposed [M9 experiment](milestones/M9.md), a broker would identify one synthetic document, a restricted guest would compute one thumbnail and a separate service would check each read. The operator must be able to detect additional rights installed by a loader or an update.

## Component contracts

A component declares both its behaviour and the access it needs. Review permitted objects, operations, forbidden paths and who can change them. Bind those requirements to each deployment and check what was installed. [Decision 0010](decisions/0010-permission-contract.md) records why these are separate inputs. The [M3.1 graph](architecture/capabilities.md#the-m31-contract) and [M3.2 comparison](verification/M3.md#inspection-result) illustrate the difference.

## When services are connected

A proof for a service is conditional on its inputs and environment. For each condition identify who establishes it and what evidence the operator can check. These examples start with the integer read and explore what a converter would need.

| Component | Property to investigate | What another component must supply |
| --- | --- | --- |
| Storage | Other rows cannot affect the returned result. | A trusted binding from the invocation to the correct principal and grant. The [host proof](verification/M1.md) assumes this binding. |
| Reply broker | A successful request receives exactly one response. A cancelled request receives no late reply. | A unique invocation identity that cannot be reused while an old reply is in flight. |
| Resource allocator | Outstanding allocations never exceed the budget. | A well-defined accounting boundary that covers shared buffers and host allocations. |

Only the first row has an implementation proof here, for one bounded host read. The other two are examples of possible contracts. [M6](milestones/M6.md) asks whether a second developer can reuse a service and reproduce its [evidence](verification/README.md#evidence-for-a-pre-built-component). [M7](milestones/M7.md) asks whether the connections between components preserve each assumption.

In the [M7 control](milestones/M7.md#misbinding-control), A asks for B0. Keep A's reply route but supply B's identity and grant. The read can correctly return 22 under its contract. An independent check must detect the wrong binding. If A receives 22, the system has already disclosed B's value.

## Experiments

One Rust process runs [fixed examples](../experiments/m1-verified-read/src/demo.rs). The fixture supplies an immutable store and a context containing the caller and optional grant. Only the tenant claim and key represent untrusted input. The [read function](../experiments/m1-verified-read/src/core.rs) checks both against the context before indexing. It copies a bounded result out of storage. The CLI accepts no arguments.

For A with an A0 grant, the input (A, 0) selects slot [0][0] and returns `Value(11)`. Changing just the claim to B returns `Denied` before any slot access. Changing B's stored value cannot change either result. The [M1 contract](milestones/M1.md) covers all byte inputs, including invalid contexts. Every participant in this demo shares one address space.

[M2](milestones/M2.md) is a separate QEMU image. The [Microkit loader and initialiser](architecture/kernel.md) bring up a monitor and one application protection domain. Its Rust callback writes a fixed line through the debug console or, in the separate live build, emits numbered heartbeats. It has no data service, tenant identity or application network path. See [observed startup and coverage](verification/M2.md).

[M2.6](milestones/M2.6.md) starts a Rust child with the upstream C capDL loader and classic seL4. The [Pi kernel reference](verification/M2.6.md) is a separate compile. [E1](verification/M2-followup.md#pi-boot) loads that kernel and a synthetic root task directly on a local 8 GiB QEMU model. All three boot paths remain independent of M1.

The [verification architecture review](decisions/0003-verification-architecture.md) retains Microkit for synthetic experiments. The [v2 comparison](decisions/0011-release-baseline.md) uses the SDK loader, release kernel and runtime with Kuzelan setup. The [initialiser proof](verification/M3-initialiser.md) and [scheduler model](verification/M3-scheduling.md) show that setup remains eligible until self-suspension and outranks the child in the pinned configuration. The [v3 baseline](decisions/0015-v3-baseline.md) builds directly from the SDK and replaces the caller’s own permissions and memory before entering the task. [Its proof](verification/M3-single.md) permits arbitrary scheduling delays. New peers and cores require fresh evidence of safe startup. [M3.3](verification/M3-grant.md) detected and restored a changed permission on v3. [M3.4](verification/M3-reproduction.md) independently reproduced all three observations. [M3.5](verification/M3-enforcement.md) observed the release kernel deny, accept and again deny the same request as that right changed. If essential state is unobservable, revisit the initialiser and [classic path](decisions/0004-classic-comparison.md).

The [restricted v3 baseline](decisions/0016-platform-authority.md) adds an independent processor policy. The SDK kernel remains a control. A locally derived kernel removes the tested cache and timer exports at boot. [M3.6–M3.9](verification/M3-review.md) checks effective settings, repeats the trials and binds both model proofs to the sequence of successful operations.

## Component placement

Use the [same comparison method](research/placement.md) for the [M4 virtual machines](milestones/M4.md) and [M5 shared core](milestones/M5.md). Keep the caller, permitted operation and reply owner fixed. For example, A's request for B0 must still be denied when the service moves from a separate virtual machine to a protection domain sharing A's core. The two layouts may rely on different mechanisms to establish A's identity.

We can model communication while a platform guarantee remains an explicit assumption. Record what the model requires, how to test that assumption and what fails if it is false. The [evidence matrix](verification/placement.md) separates these results from evidence about each running configuration. Repeat the permission inspection and enforcement tests in each configuration.

## Proposed request path

```mermaid
flowchart LR
    C[Caller] -->|Request| E[Trusted adapter]
    E -->|Bounded request| G[Restricted guest]
    G -->|Typed read via scoped handle| D[Data service]
    D -->|Bounded result| G
    G -->|Request-specific reply| E
    E -->|Response| C
    T[Trusted request binding] -->|Principal and grant scope| D
    E -->|Authenticated context| T
```

The diagram describes responsibilities. A trusted endpoint association could supply the binding. M4 and M5 must each show how the service identifies the invoker independently of message bytes. [M8](milestones/M8.md) must additionally bind an authenticated request to a guest invocation and its reply. Start with a local test adapter. HTTP is one optional way to exercise this boundary.

| Component | Authority it needs | Boundary to enforce |
| --- | --- | --- |
| Trusted adapter | Authenticate the caller, establish context, own the response route | Treat caller-supplied identifiers, including HTTP headers, as untrusted. Reject failed authentication before invoking a guest. |
| Guest runtime | Supply bounded inputs, permitted operations and a reply channel | Guest code cannot mint grants, choose the authenticated principal, read raw storage or open arbitrary sockets. |
| Data service | Own storage, resolve the trusted binding and check the operation | Check the principal, requested object and grant on every read. Return only the contracted value or status. Never expose a storage reference, raw memory or denial diagnostics. |
| Deployment system | Approve code and permissions, configure components and install updates | Keep orchestration outside ordinary requests. Review every path able to change identity, code or permissions. |

The M1 read identifies an integer by tenant and key. The M9 converter would need a separate contract for copying bounded image bytes through a live document handle. The integer proof cannot establish the safety of that transfer.

## Boundaries to inspect

- [Kernel boundary](architecture/kernel.md) explains which paths must be unavailable to clients.
- [Capabilities and grants](architecture/capabilities.md) follows each trusted field from the fixture to a proposed endpoint.
- [Guest runtime](architecture/guest-runtime.md) traces cancellation, handle expiry and late replies.
- [Tenant isolation](security/tenant-isolation.md) separates the proved read from these open obligations.

## Deployment and evidence

Before selecting hardware, [M10](milestones/M10.md) compares [partition designs](research/partitions.md) for the same workload. A single kernel may suffice. [M11](milestones/M11.md) investigates physical boot on operator-owned hardware and any I/O the workload needs. If the comparison justifies independent kernels, [M12](milestones/M12.md) tests one per physical core against the single-core baseline. [M13](milestones/M13.md) asks who owns a request when one service spans cores. [M14](milestones/M14.md) asks when a pool can safely reassign resources. Each design requires evidence of the actual authority.

In [M15](milestones/M15.md), compare the generated configuration with an independently approved policy and the instantiated permissions with the configuration. Associate both comparisons with the exact artefacts, boot inputs and update authority. A correct permission graph is insufficient if a different image boots.

Prefer an unchanged seL4 kernel, Rust components and Verus for selected properties. Compare existing seL4 components before building new ones. Record which guarantees apply and which improvements could help upstream projects. The [M2 configuration](decisions/0002-microkit-boot.md) is experimental. Kernel configuration, runtime and driver choices remain open. See the [threat model](security/THREAT-MODEL.md) for the assumptions that remain.
