---
title: Decision 0002 · Boot a Rust protection domain with Microkit
type: decision
status: accepted
tags:
  - architecture
  - boot
  - sel4
milestones:
  - M2
  - M3
---

# Decision 0002 · Boot a Rust protection domain with Microkit

## Decision

For [M2](../milestones/M2.md), use one active Rust protection domain with the unchanged seL4 kernel from Microkit 2.4.0. Follow the [SDK board contract](https://github.com/seL4/microkit/blob/2.4.0/docs/manual.md) for the virtual Cortex-A53, EL2, RAM and loader placement. Use one core and software emulation so the experiment needs no hypervisor entitlement and has no SMP dependency. Pin the virt machine to 8.2 across host versions.

Use the debug build because we need both the kernel handoff and a task-originated console marker. The SDK chooses the mixed-criticality scheduling kernel. We accept the resulting [proof coverage gaps](../verification/M2.md) for a startup observation only. No production kernel or scheduler is selected.

## Alternatives

The [comparison](../research/boot-paths.md) favours the packaged loader, initialiser, monitor and report over taking on root-task initialisation now. Microkit also supports a declarative system description for the next experiment. We chose its existing C ABI for two callbacks and one character-output function. This keeps stable Rust and the existing project toolchain, at the cost of a small manual ABI boundary.

## Safety and maintenance

The [task](../../experiments/m2-microkit-boot/task.rs) exports the sole definitions of `init` and `notified` with the [SDK signatures](https://github.com/seL4/microkit/blob/2.4.0/libmicrokit/include/microkit.h). The runtime calls init after startup. It owns the stack and enters its receive loop afterwards. The notification callback accepts a C unsigned integer and has no effect. There are no application channels or IRQs. Only an ASCII byte widened to a C int crosses into [debug output](https://github.com/seL4/microkit/blob/2.4.0/libmicrokit/src/dbg.c). No pointers or allocation cross this boundary. Panics cannot unwind into C. A panic before the marker produces no success.

Check the ABI, linker script, release manifest and configuration again on SDK changes. The build, positive and mutated boots exercise symbol resolution and init output. They do not test delivery to the unused callback. In [M3](../milestones/M3.md), reassess the official Rust bindings and check actual rights independently of the generated report before implementing IPC.

## Live console

The [live command](../experiments/rust-boot.md#watch-the-task-run) compiles the same task with `--cfg live`. The [live system](../../experiments/m2-microkit-boot/live.xml) gives the domain a 10,000 µs budget per 1,000,000 µs period. In this build init stays in a loop, yields the remaining budget and prints a numbered heartbeat after rescheduling. The normal receive loop is never entered. This avoids a busy wait and adds no timer driver or device mapping. A host timer could keep updating the display even after the guest stopped executing.

The one inline assembly instruction follows the pinned SDK's AArch64 MCS `seL4_Yield` wrapper. In the debug board headers, `sel4/syscall.h` assigns −11 to `seL4_SysYield`, `sel4/arch/syscalls.h` calls `arm_sys_null` and `sel4/sel4_arch/syscalls.h` places the call number in x7 and issues `svc #0`. It takes no pointers and returns no values. This assumes the documented register preservation and scheduling semantics. Recheck those headers and the [live tests](../../experiments/m2-microkit-boot/test_live.py) before changing the SDK, architecture or scheduler. The quiet acceptance image excludes the live loop and syscall.
