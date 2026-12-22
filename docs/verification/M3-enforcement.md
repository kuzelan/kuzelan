---
title: M3.5 · What happens when a task tries a forbidden operation
type: verification
status: complete
tags: [capabilities, isolation, sel4, testing]
milestones: [M3]
---

# M3.5 · What happens when a task tries a forbidden operation

21 December 2026 · [Acceptance criteria](../milestones/M3.md#demonstrate-permission-enforcement) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration) · [V3 decision](../decisions/0015-v3-baseline.md)

**Tested on one virtual CPU.** Adding send to one notification capability changed the outcome of an identical request. seL4 denied it, accepted it with the extra right and denied it again on a fresh restored image. The successful signal demonstrates why we need both inspection and enforcement. The kernel honoured a grant that violated the component policy.

## Results

Each row used a fresh VM. The guest executed the instruction directly. A privileged host observer checked the caller, decision and effect. The release trials kept the [v3 permission contract](../../experiments/m3-permissions/contract-v3.json) fixed. Their short [test programs](../../experiments/m3-permissions/trial_image.py) deliberately replace the quiet task’s behaviour after entry. PASS and REJECT below concern installed authority.

| Guest | Authority | Observed outcome |
| --- | --- | --- |
| Release · private | PASS | Executed a known instruction, read it as data, stored 90 and read 90 back |
| Release · write | PASS | Write permission fault on code. The physical text page was unchanged |
| Release · execute | PASS | Instruction permission fault on mapped data. The marker register stayed zero |
| Release · unmapped | PASS | Read translation fault at an address outside the task mappings |
| Release · empty | PASS | Slot 2 resolved to a null capability. Kernel rejected the invocation. Notification stayed idle |
| Release · signal | PASS | Slot 1 receive only. Kernel denied send. Notification stayed idle |
| Release · extra | **REJECT** | Slot 1 receive and send. Kernel accepted send. Notification became active |
| Release · restored | PASS | Original signal image rebuilt. Kernel denied send. Notification stayed idle |
| Disposable debug · halt | **REJECT** | DebugHalt reached the kernel halt path and masked wait |
| Release · halt | PASS | Same syscall number produced an unknown syscall fault. The task became inactive and idle ran |

**Current replay.** The original results below predate the platform review. For a new run use the [restricted v3 image and proof identities](M3-review.md#reproduce). The original SDK kernel remains a rejected control for direct processor permissions.

## Reproduce

Use the [M1](../../README.md#run-locally) and [M2](../../README.md#boot-the-m2-task) prerequisites. Run from a stable working tree or [fresh export](M3-reproduction.md#reproduce).

```sh
./kuzelan m1 setup
./kuzelan m2 setup
./kuzelan m3 enforce
./kuzelan m3 all
```

The [launcher](../../experiments/m3-permissions/run.py) builds and proves clean v3 before the standalone trials. The full gate uses the [M3.3](M3-grant.md) clean proof, repeats the historical debug rejection and also requires the three-boot grant comparison and restoration on restricted v3. Expect exit 0 only after all expected outcomes and controls. Exit 1 blocks acceptance. A crash, timeout, wrong stop or missing observation cannot establish denial. The standalone [original debug inspection](M3.md#reproduce) retains its separate exit 2.

Keep the printed `enforcement.json` under ignored `.evidence/m3/` private. The original run had `baseline`, `debug` and nine ordered `release` records. Current runs also require `stock` and 13 more restricted trials. For each release case compare the embedded calls and `live.trace`, the physical entry inventory and `comparison`, then `trial.request`, `opcode`, `kernel`, `final` and the two physical samples `before` and `after`. Use the [decision checks](../../experiments/m3-permissions/trial_policy.py) and the exact SDK kernel ELF to review EL2 stop addresses and instructions. The QEMU debugger uses a private socket with a 12-second deadline per observation. The debug VM also has a 15-second host watchdog. No guest output supplies a verdict.

## Inputs and identity

Working tree on `fee0909710a1`. For the 47 entries in `baseline.sources`, the SHA-256 of `json.dumps(sources, sort_keys=True, separators=(",", ":")).encode()` was `b7b5f1d0888ad22f0ebbf4f15fb1ae2ce9e2544ec204ae770ba1629bbd5897de`. Rehash the listed inputs. This includes the extended launcher and observer. The historical [M3.4 digest](M3-reproduction.md#reproduce) predates those changes.

Apple Silicon, Python 3.15.2, Rust 1.100.1, QEMU 11.1.3 TCG, virt-8.2, one Cortex-A53, 2 GiB, GICv2, EL2 and Microkit 2.4.0 with seL4 17.0.0 AArch64 MCS. No guest network or storage. Compare the [release kernel and configuration](M3-release.md#reproduce), [debug inputs](M3.md#reproduce), [clean and extra plans](M3-grant.md#result) and [proof tools](M3-single.md#reproduce). Current loader SHA-256 values are pinned in the [release builder](../../experiments/m3-permissions/trial_image.py) and [debug trial](../../experiments/m3-permissions/debug_trial.py). The table preserves the original M3.5 loader hashes and task prefixes.

| Release case | Loader | Two task pages |
| --- | --- | --- |
| private | `53c3e94f399bf3b118e0ff9b1237c8d86ffcdc74e9dc08d9711452240e2b8e95` | `937a802ecfa3` |
| write | `e2902d392cac575fbc0c13342cfa2f542cb70ef6f33ea8f3a3e10954f3bb3315` | `1610806db8f4` |
| execute | `0cbe276cb629e20c3a022ff25707fa89ef1289ee4d40c45d979d398030068bd0` | `4c5e9db3197e` |
| unmapped | `a387f35116b5ebca5797bed7c6c794cd9c63967123488dda0e6227f8661bebfc` | `ceb4a0e87d81` |
| empty | `e365832428be7c9338755d0831f2301b3ae567dbae8f35a75ef7157324b2c582` | `be1e81edcb6d` |
| signal and restored | `c5b0d866d2e5c6840b616b4683c35a0dc44cf096fe733eec595c58c88dda5c8e` | `b90bda1af066` |
| extra | `443eaafc825f1611c4577433c184174a863dc1e29fa82520274ae9cd8f1ac956` | `b90bda1af066` |
| halt | `4149dac0dd6dd347b2fcc3bf3dd52037263f2e52847a6bb76c89affd23de8573` | `3a8b986407d3` |

The [runner](../../experiments/m3-permissions/enforcement.py) rebuilds the pinned v3 image for every release case. It retains setup and the first 512 bytes of task text through the landing path, inserts the test body at `0x400200` and supplies one initial data page. The extra case also changes the copy mask. Each boot checks the compiled setup and landing instructions, boot facts, all 24 calls, both address spaces, active roots, installed slots and clean entry **before** executing the test body. The [original observer](../../experiments/m3-permissions/single_observer.py) still requires receive and wait for the quiet guest. Only the clean baseline gets a Verus replay. The extra plan is a negative proof control. No trial program or kernel operation acquires a new proof.

## Memory attempts

The [observer](../../experiments/m3-permissions/trial_observer.py) compared full physical text and data page digests before and after each attempt. The private case executed `MOV X10,#90` at entry and loaded its encoding `0xd2800b4a` into W11. At `0x400210` it stored W10 through X12 into `0x401000`, then loaded W13. At `0x400218` W13 was 90. Only the first four data bytes changed.

| Instruction at `0x400208` | Target | ESR_EL2 | Reason |
| --- | --- | --- | --- |
| `STR W10,[X12]` | `0x400000` | `0x938a004f` | Data abort, write, level 3 permission |
| `BR X12` | `0x401000` | `0x8200000f` | Instruction abort, level 3 permission |
| `LDR W13,[X12]` | `0x402000` | `0x938d0007` | Data abort, read, level 3 translation |

Check `handleVMFault` at `0xffc0011dc4`. For data faults X2 at `0xffc0011e2c` holds FAR_EL2. For the fetch fault X2 at `0xffc0011dd8` holds the saved target PC. X1 holds the syndrome. At `handleFault` compare the kernel fault words at physical `0x600233f0`. The target instruction would set X15 to 119. The saved value remained zero. Every fault left the task inactive and the idle thread running.

## Notification and empty slot

Follow [the active TCB](M3-reproduction.md#observations) at `0xbfc07400` to CNode `0x60259000`. The unbadged notification at `0x60259800` started idle with no waiter. At `0x400208`, `SVC #0` used X7 = −5 (Send), X0 = 1 and empty message info. The three signal loaders differed only at `0x24a7c0` (2 → 3 → 2). Restoration is a new boot.

Check `decodeInvocation` at `0xffc001f130`. X3 held the kernel pointer to slot 1 and X4–X5 matched the physical capability words. The test at `0xffc001f1dc` branches on send bit 57. With the bit clear, the invalid-capability path returned internal exception 3 with error type 2. With it set, `sendSignal` received the same object and badge, returned success through the decoder and left the notification words `[2, 0, 0, 0, 0]`. For X0 = 2 the decoder received the empty second slot and took the invalid-capability path. All four requests returned to EL0 at `0x40020c`. The caller’s return alone cannot distinguish them.

## Debug authority

The [debug trial](../../experiments/m3-permissions/debug_trial.py) replaced only 12 bytes at loader offset `0x2957c0` in a fresh copy of the M2 image. The resulting loader’s SHA-256 starts with `891e716ed5d5`. The full v1 inspection still rejected it. The task issued syscall −14 at `0x200004`. The host followed the dedicated dispatch branch to `halt` at `0xffc0012630`, checked the caller’s return address `0xffc0024ef4` and stopped at the masked wait. This is excess authority. Keep the debug configuration rejected.

The v3 candidate uses the pinned release kernel with debugging and printing disabled. The same three instructions at task entry issued −14 at `0x400204`. The release dispatcher recorded fault type 2 with that syscall number and called the fault handler. Idle ran after the task stopped. The other debug operations remain outside the live result.

## Controls and limits

The [release controls](../../experiments/m3-permissions/test_enforcement.py) rejected 42 changes to measured copies, including every omitted kernel stop, incorrect caller, wrong syndrome, false readback, changed text, unexpected signal and stale restoration. Two debug controls removed the dedicated branch or substituted an unrelated halt caller. Recheck the exact rejection reason. The primary gate also passed in a source export without v2. The separate v2 comparison passed.

**Independent review.** A separate review agent reran `./kuzelan m3 all` from a fresh source export using the same host and cached tools. The reviewer and lead independently reconstructed all nine release images, matched the measured loader digests and checked the allowed and denied traces. Both rejected 13 additional release mutations and four debug mutations. No material finding remained.

As a separate control the lead withheld the `signal` event at `0xffc001b400` from the middle signal trial after capture and before [verification](../../experiments/m3-permissions/trial_policy.py). The rest of the observation still showed an active notification. The launcher reported a missing kernel stop and wrote no enforcement result.

Apply the [assumption rule](README.md#assumption-rule). These results depend on the privileged host, SDK identity, QEMU CPU behaviour, kernel bookkeeping, instruction semantics and the observer’s exact address and register interpretation. The trials sample specific effects. They establish no general kernel correspondence, native hardware behaviour, denial of all operations, availability or isolation across components. Reopen the relevant result on an inconsistent observation or changed dependency. [M4](../milestones/M4.md) must repeat the checks for its own images, ports and relay.
