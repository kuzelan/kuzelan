---
title: Kernel boundary
type: architecture
status: active
tags:
  - sel4
  - boot
  - isolation
milestones:
  - M1
  - M2
  - M2.5
  - M2.6
  - M2.7
  - M3
  - M4
  - M5
  - M10
  - M11
  - M12
  - M13
  - M15
---

# Kernel boundary

The M1 experiment runs one host Rust process. The [host proof](../verification/M1.md) depends on an honest fixture. It cannot prevent a second native component in that process from reading the same memory.

## What boots today

The [M2 system description](../../experiments/m2-microkit-boot/system.xml) names one application domain, `kuzelan_boot`. QEMU starts the Microkit loader. seL4 hands control to the CapDL initialiser, which starts the monitor and task. The SDK runtime invokes the [Rust callback](../../experiments/m2-microkit-boot/task.rs). Its console output is diagnostic. The domain has no application channels or direct UART driver. See [configuration and proof gaps](../verification/M2.md).

[M2.6](../verification/M2.6.md) boots a separate classic kernel with a C capDL root and one Rust child. The child requests only notification read authority in its CNode. The initialiser retains root capabilities. See [Decision 0004](../decisions/0004-classic-comparison.md) for why both paths stay experimental.

## Which kernel the proofs concern

The [M2.7 recipe](../verification/M2.7.md) regenerates the classic BCM2711 kernel C separately and checks its identity against M2.6 before invoking Isabelle/HOL. The [completed reference replay](../verification/M2.7.md#historical-replay) concerns kernel operations under explicit machine and initial-state assumptions. The [Kuzelan worker replay](../verification/M2.7.md#current-worker-attempt) passed for that same C input. Running Isabelle on [an EC2 worker](../verification/aws.md) changes the trusted proof host. It leaves the BCM2711 target unchanged. The [E1 experiment](../verification/M2-followup.md#pi-boot) boots that reference ELF on a local 8 GiB Pi model. The Microkit and classic debug images on Arm virt use different inputs. [M15](../milestones/M15.md) would also need evidence for the compiled image, initial authority and the platform.

## What the kernel would need to enforce

The intended design gives the data service a private mapping of the store. Two clients may invoke approved endpoints. Neither may map the service's storage, change its code or create a binding to the other client. Review the loader and initial capabilities as well as the steady-state layout. Privileged device access can undermine a memory boundary even when the message interface looks correct.

## Two different questions

[Boot research](../research/boot-paths.md) led to the [M2 experiment](../milestones/M2.md), which demonstrates task startup under one pinned configuration. [M3](../milestones/M3.md) asks whether an independent observer can recover the [actual permissions](capabilities.md) of that task and detect an extra right. Record the exact machine, kernel, scheduler, driver, boot and proof assumptions for both experiments. Reassess each difference.

[M2.5](../verification/M2.5.md) found that two different images produced identical serial output. A trusted comparison of the actual permission state is a separate obligation. The [architecture decision](../decisions/0003-verification-architecture.md) compares Microkit with a classic kernel and a capDL initialiser.

## From one kernel to a physical target

In [M4](../milestones/M4.md) two clients and a service each have a single-vCPU VM with its own seL4 instance. Inspect the host's ability to change guest memory, scheduling and channel endpoints. In [M5](../milestones/M5.md) the three protection domains share one kernel and core. Inspect the shared scheduler and authority over each domain. Use the [same policy](../research/placement.md) to compare the results.

[M10](../milestones/M10.md) asks whether [separate kernel instances](../research/partitions.md) would contain a fault that crosses a single kernel's protection domains. Identify what could still reassign memory, devices or interrupts in either design. [M11](../milestones/M11.md) must reassess those assumptions against the selected hardware and its single-core boot path. If the comparison justifies [independent kernels per physical core](../milestones/M12.md), check how the machine partitions memory and devices before any kernel starts.

For [one service spanning cores](../milestones/M13.md), compare independent workers exchanging messages with threads sharing a kernel under symmetric multiprocessing (SMP). Record the exact configuration and evidence for each alternative in the [matrix](../verification/placement.md). A vCPU count cannot establish physical core ownership, and placing threads on separate cores cannot establish independent kernel instances.

Return to the [architecture](../ARCHITECTURE.md) or inspect the [threat model](../security/THREAT-MODEL.md).
