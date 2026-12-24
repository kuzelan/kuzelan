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

[Boot research](../research/boot-paths.md) led to the [M2 experiment](../milestones/M2.md). The [original M3.2 snapshot](../verification/M3.md) rejects the M2 debug guest. The [historical v2 guest](../verification/M3-release.md) passes its one-task policy. Both use AArch64 MCS. The [setup proof](../verification/M3-initialiser.md) models kernel operations on one core. It depends on preserved syscall registers. The [scheduling extension](../verification/M3-scheduling.md) derives setup eligibility through suspension from round-robin accounting and the restricted call sequence. Check the time source, fault model and actual domain schedule for each target. The [v3 baseline](../verification/M3-single.md) originally used the same release kernel and removes the ordering dependency by reusing the boot thread. It still relies on correct replacement of roots and the kernel’s return to user mode. [M3.3](../verification/M3-grant.md) detected send on a changed guest. [M3.5](../verification/M3-enforcement.md) tested enforcement with direct instructions and system calls. Recheck the exact machine, kernel, scheduler, driver, boot and proof assumptions for every change.

For [M3.6](../decisions/0016-platform-authority.md) the original release kernel is a control. The experiment restricts processor settings in its boot section and pins the resulting kernel region independently of the SDK ELF. [Direct guest attempts](../verification/M3-review.md) exercise the resulting traps. This modified QEMU image has no corresponding kernel proof. The [M4.0 source build](../decisions/0017-source-kernel.md) uses upstream seL4 at `8ba0f98` and leaves the SDK control unchanged. The [M4 prerequisite](../milestones/M4.md#platform-prerequisite) requires a new decision for each guest configuration before implementation.

[M2.5](../verification/M2.5.md) found that two different images produced identical serial output. A trusted comparison of the actual permission state is a separate obligation. The [architecture decision](../decisions/0003-verification-architecture.md) compares Microkit with a classic kernel and a capDL initialiser.

## Where enforcement happens

The initialiser asks seL4 to install capabilities and memory mappings. Kuzelan’s JSON contract is an independent standard for comparison. For a notification, seL4 [checks send authority](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/object/objecttype.c#L678-L690) before signalling. For memory, seL4 sets [page access permissions](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/arch/arm/64/kernel/vspace.c#L97-L132). The emulated processor checks accesses and seL4 [handles memory faults](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/api/syscall.c#L282-L294).

[M3.5](../verification/M3-enforcement.md#results) exercised both paths in disposable guests. An unintended grant can enable an operation even when the kernel honours every installed right. The [evidence record](../verification/M3.md#enforcement-evidence) keeps this question separate from inspection.

## From one kernel to a physical target

In [M4](../milestones/M4.md) two clients and a service each have a single-vCPU VM with its own seL4 instance. Inspect the host's ability to change guest memory, scheduling and channel endpoints. In [M5](../milestones/M5.md) the three protection domains share one kernel and core. Inspect the shared scheduler and authority over each domain. Use the [same policy](../research/placement.md) to compare the results.

[M10](../milestones/M10.md) asks whether [separate kernel instances](../research/partitions.md) would contain a fault that crosses a single kernel's protection domains. Identify what could still reassign memory, devices or interrupts in either design. [M11](../milestones/M11.md) must reassess those assumptions against the selected hardware and its single-core boot path. If the comparison justifies [independent kernels per physical core](../milestones/M12.md), check how the machine partitions memory and devices before any kernel starts.

For [one service spanning cores](../milestones/M13.md), compare independent workers exchanging messages with threads sharing a kernel under symmetric multiprocessing (SMP). Record the exact configuration and evidence for each alternative in the [matrix](../verification/placement.md). A vCPU count cannot establish physical core ownership, and placing threads on separate cores cannot establish independent kernel instances.

Return to the [architecture](../ARCHITECTURE.md) or inspect the [threat model](../security/THREAT-MODEL.md).
