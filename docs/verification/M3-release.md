---
title: M3.2a–M3.2e · One-task release baseline
type: verification
status: complete
tags: [capabilities, isolation, sel4, testing]
milestones: [M2, M2.5, M3]
---

# M3.2a–M3.2e · One-task release baseline

21 December 2026 · [Milestone](../milestones/M3.md) · [Decision](../decisions/0011-release-baseline.md) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration)

**Historical v2 comparison · pass for the measured guest.** [V3](M3-single.md) is the baseline from M3.3. The task can wait for a notification with just one capability in its user table. Rust completed init, changed its private marker and returned to the runtime. The task then blocked on the intended notification. Setup had already detached its privileged table and suspended itself. The original [M2 debug guest](M3.md#inspection-result) still fails v1.

## Reproduce

This comparison checks the historical v2 capability policy. Its SDK kernel still has the processor exports identified by [M3.6](M3-review.md). Do not infer a platform-policy pass from a successful v2 replay.

Use the [M2 prerequisites](../../README.md#boot-the-m2-task) and run `./kuzelan m3 setup` if needed. Run `./kuzelan m3 release` twice. Each invocation builds a fresh image in a temporary directory, starts a private QEMU process, checks the three comparisons and challenges the result. Require exit 0, the digest below, 31 observed setup calls, no shared or writable executable pages at either task measurement and the completed wait. Any missing observation, unsupported layout, changed input or failed control blocks acceptance. Compare the per-run `release.json` files in ignored `.evidence/m3/`. Keep them private.

Run `./kuzelan m3 inspect` separately to reproduce the historical rejection (exit 2). `./kuzelan m3 compare` runs the 17 v2 comparison tests, observation, [initialiser](M3-initialiser.md#reproduce) and [scheduler](M3-scheduling.md#reproduce) proofs. `./kuzelan m3 all` checks the debug rejection and [v3 grant experiment](M3-grant.md) independently. Run `./kuzelan m1 setup` first for Verus and Z3. The [launcher](../../experiments/m3-permissions/run.py) checks input hashes before and after each run. Use a stable checkout. A change restored between checks or a compromised observer could evade this precaution.

The local runs used the working tree on `fee0909710a1`, Apple Silicon, Python 3.15.2, Rust 1.100.1 and QEMU 11.1.3 TCG. Use the [M2 command and SDK pins](M2.md#exact-target-and-inputs) with serial discarded and the debugger on an inherited socket pair. One Cortex-A53, 2 GiB RAM, virt-8.2, GICv2, AArch64 EL2, MCS, FPU and fastpath. Microkit 2.4.0 supplies the release seL4 17.0.0 kernel at `62e345c240a15671484530b4e6e069ce266c28d7`. No application drivers, network or storage. The [upstream matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) gives no matching proof for this guest. The Pi replay still covers only its own reference configuration.

| Input | SHA-256 |
| --- | --- |
| [Policy v2](../../experiments/m3-permissions/contract-v2.json) | `a0a23922dd2d7e3498f953d24249828d646cc092eb94791ad9e875693bee2c51` |
| Kernel ELF | `91f1011a47eb5e37321b21853281052ce2cdec0e91ea9c83d739e2c0f0cfebc8` |
| Kernel configuration | `af2438dbe27c14292d0222860b11b6c1d63091a8a2352e07e00a612f6789861f` |
| Setup ELF on this host | `07e5685f24877ca84591a8e3b8972eb4e158e3b24fac894b7eb63c66aac4c2c9` |
| Task ELF on this host | `b9c00efbfc1ffa020c8ce6807b3a3ae436c4a2f959cd07a0e026e99e606760e9` |
| Final loader image | `e56993e67cbb4221e3bb28b9af4aee64e13735c774a105c2ab70baaa6f67ce19` |

## From policy to installed state

The [builder](../../experiments/m3-permissions/release_build.py) takes the SDK-generated [loader and kernel payload](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/tool/microkit/src/loader.rs#L477-L538) and writes a two-region image. Only the loader prefix and kernel survive from the intermediate image. The new initial user region starts at physical `0x6023e000` and contains the [setup code](../../experiments/m3-permissions/setup.rs), one page of kernel calls, stack and two [task](../../experiments/m3-permissions/quiet.rs) pages. The intermediate stock capDL and monitor never run. The embedded construction input here is the actual invocation table. The earlier debug experiment still [decodes stock capDL](M3.md#reconstructing-the-graph).

The [policy checker](../../experiments/m3-permissions/release_policy.py) decodes that table from the final bytes independently of the builder. It checks every call, including object creation, mappings, permission bits, scheduling and retirement. It binds logical regions to slots and addresses for this target. The hand-written contract and the reviewed ABI checks together define acceptance. An image digest alone cannot pass inspection.

The [host observer](../../experiments/m3-permissions/release_capture.py) uses hardware breakpoints and reads. The [later scheduling checks](M3-scheduling.md) also sample the kernel around handover. At setup entry it records the boot table, loaded page hashes, BootInfo and allocation sources. At each setup SVC it reads the service, tag and four message registers plus IPC buffer words 5–6 and 122–124. The 31 calls match the embedded plan in order. All 30 returning calls report success. The last suspends setup. No guest memory writes by the observer are required.

| Stop | Result |
| --- | --- |
| Setup entry `0x400000` | 75 populated boot slots plus three thread slots. Setup's five initial image pages are writable and executable **during trusted boot**. The v2 task boundary starts later. |
| First task instruction `0x200000` | Setup inactive. Slot 1 receives on an idle notification, badge zero. No send or binding. Text and data match the embedded bytes. Both stack pages and the IPC buffer are initially zero. |
| Runtime receive `0x200170` then kernel idle `0xffc00111a0` | The runtime requests receive on slot 1. The task's saved PC is `0x200174`. Its data page matches the expected change from `KUZEBOOT` to `KUZEDONE` at `0x201008` as little-endian integer values. The task is the sole waiter. No fault or runnable peer was observed. |

### M3.2a and M3.2b · Task permissions

The [release walker](../../experiments/m3-permissions/release_walk.py) reads physical memory without consulting the policy or plan. The task has one populated slot out of 64. Notification `0x6025a900` has no bound thread and the thread has no bound notification. An explicit wait queues the task without binding it. There is no endpoint, reply capability, monitor or fault handler. The thread retains internal CSpace, VSpace, IPC buffer and scheduling context bindings. Slot 3 is empty and neither active user table has a VSpace, CNode or frame capability. The cache operations identified in v1 have no invocable VSpace path. Priority and maximum priority are zero, with a 1,000 µs budget and period on core 0.

### M3.2c · Memory and retirement

| Address space | Read and execute | Read only, execute disabled | Read and write, execute disabled |
| --- | --- | --- | --- |
| Task, ASID 2 | `0x200000` | None | Data `0x201000`, stack `0xffffffc000` and `0xffffffd000`, IPC `0xfffffff000` |
| Setup, ASID 1 | `0x400000` | Plan `0x401000` | Stack `0x402000`, IPC `0x405000`, BootInfo `0x406000` |

Setup first changes the protections on its own pages. It unmaps `0x403000` and `0x404000` before mapping the same two physical frames into the task. Both later inventories resolve ten separate physical frames across the two address spaces, including all setup pages. Neither contains a writable executable mapping.

Setup has priority 255. It resumes the lower-priority child, [replaces its own CSpace](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/object/tcb.c#L1517-L1616) and suspends via its only remaining user capability, its own TCB in slot 1. The task cannot resume setup. The old 131,072-slot table retains **88 capabilities**, including original task and frame capabilities, a send-capable notification, device untypeds and controls. Its self-reference is inside that detached table. Neither active user root has a slot to reach it. Kernel derivation links are bookkeeping and confer no user invocation path. The observer and kernel remain privileged.

Compare all old slots with the boot snapshot. Only the two transferred mappings, the allocation watermark on untyped slot 51 and the 13 new objects in slots 256–268 change. The contiguous allocations use `0xa940` bytes from a 64 KiB range starting at `0x60250000`. Check the two new CNodes, table topology, internal slots, 96 occupied slots including thread slots, reciprocal derivation chains, 256 IRQ slots, ASID pool, reverse VMID table, scheduling contexts and scheduler queues. Inventory completeness relies on the trusted boot inventory, pinned code, measured allocations and kernel bookkeeping. There is no general scan for arbitrary hidden kernel objects.

### M3.2d · Release observation

Recheck the SDK release ELF with `objdump -t` and `objdump -d`. The release kernel lacks the debug thread list. Follow the original boot TCB, observed retypes and idle symbol instead. The TCB starts 1,024 bytes into a 2 KiB object. Its state, scheduling context and IPC buffer address are at offsets `0x340`, `0x3a0` and `0x3b0`. Cross-check the [capability and descriptor fields](M3.md#decoding-the-two-paths) and the release SDK's generated headers.

Debug build, printing, hardware debug API and dangerous code injection are disabled. The inspected 228 bytes of `handleUnknownSyscall` at physical `0x6001c420` match the reviewed release dispatcher at all three inventory stops. The [debug branches](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/api/syscall.c#L98-L154) are absent. This is configuration and binary inspection. No debug call was attempted. QEMU's host debugger remains outside the guest.

### M3.2e · Reproduction and limits

An independent reviewer rebuilt twice from a separate source export on the same Apple Silicon host using the cached toolchain. Both builds produced the same release image and passed. The original debug verdict remained exit 2. An independent trace checked each SVC, return, marker and wait. The v2 comparison retains those trace checks. The reviewer also rejected altered copies of the notification identity, setup root, text rights, setup state, VSpace ASID and stack frame order at both stops.

The original 29 tests in `./kuzelan m3 check` included the synthetic [walker](../../experiments/m3-permissions/test_release_walk.py) and [policy](../../experiments/m3-permissions/test_release.py) controls alongside the debug tests. Eight further tests cover the [proof tools](M3-initialiser.md). Four exercise the [scheduler observations](M3-scheduling.md). Nine more originally covered the [v3 handover](M3-single.md). The current split is recorded in the [experiment guide](../../experiments/m3-permissions/README.md). Each of the 31 call positions is challenged separately. The release run challenges decoded observations at both stops and rejects a missing setup call and unchanged marker. These controls never grant a new right in a guest.

This establishes a clean, reproducible baseline under stated trust assumptions. It does not establish isolation over time, hardware translation or cache behaviour, availability, a production release, Linux reproduction or live denial. [M3.3](M3-grant.md) and its [independent reproduction](M3-reproduction.md) used v3. [M3.5](M3-enforcement.md) measured the v3 trials separately.
