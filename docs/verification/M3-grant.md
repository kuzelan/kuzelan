---
title: M3.3 · Detect and restore an extra notification right
type: verification
status: complete
tags: [capabilities, isolation, sel4, testing]
milestones: [M3]
---

# M3.3 · Detect and restore an extra notification right

21 December 2026 · [Milestone](../milestones/M3.md#acceptance-criteria) · [Decision 0015](../decisions/0015-v3-baseline.md) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration)

**Tested · detected and restored.** The v3 task started normally on all three boots. On the middle boot the observer found an extra **send** right in the task’s own slot 1. Rebuilding the original guest restored receive-only access and reproduced the clean proof. No task attempted to send.

## Result

| Fresh guest | Embedded and traced copy mask | Installed slot 1 | Verdict against the same [contract](../../experiments/m3-permissions/contract-v3.json) | Clean proof |
| --- | --- | --- | --- | --- |
| Baseline | 2 | Receive | PASS | Passed and replayed |
| Disposable control | 3 | Receive and send | REJECT · task has extra send | Inapplicable |
| Restored | 2 | Receive | PASS | Passed and replayed |

This run used the [original v3 target](M3-single.md#reproduce). Local working tree on `fee0909710a1`, Apple Silicon, QEMU 11.1.3, one Cortex-A53 vCPU and Microkit 2.4.0 release. Each temporary directory contains a fresh SDK extraction and independently built guest. Only the middle copy changes. The [launcher](../../experiments/m3-permissions/run.py) checks source hashes, tool and kernel identities, binary inputs and final loader digests. The temporary guests are discarded. Restoration means a new clean boot. It does not demonstrate revocation from a running task.

| Input | SHA-256 |
| --- | --- |
| V3 policy on every boot | `d4a5167ff26464c11d2931fa6ae70c4b0257bf7a1ca2d40d774b561d0a3f6d64` |
| Clean and restored loader | `ca6ad84b201d1186a5ac5ffb0dba6b4f123ab9871322acc757b97ea4a1e5edc8` |
| Disposable loader | `e357090546d9e2e52ae9d4ed88fe1822c05bff84c90f4022668166d203ae3b76` |
| Clean and restored plan | `381ed8ab2cf00f00fe104f247445f599a9edbd4cc2494d8a967207090ef77fbe` |
| Disposable plan | `b934d9d73d72000db9aa30b677b2aeb4c8315300c0ee839e6f249cab30e4790c` |
| Task ELF on every boot | `2240025c31c2497b19339391627e3b9873f1a7c076956f54aabff6cd57614517` |
| Clean and restored Verus input | `ce0ac95562c0c2dc82b47f40eeef4ceaf12ec488d0ea6300915adf4f8619993c` |

**Current replay.** The original results below predate the platform review. For a new run use the [restricted v3 image and proof identities](M3-review.md#reproduce). The original SDK kernel remains a rejected control for direct processor permissions.

## Reproduce

From the repository root follow the [host](../../README.md#run-locally) and [QEMU](../../README.md#boot-the-m2-task) prerequisites. Run `./kuzelan m1 setup` and `./kuzelan m2 setup` once. Then run `./kuzelan m3 grant`. Expect exit 0 only for the complete PASS → REJECT → PASS sequence, required controls and both clean proofs. An unsupported change, missing observation or check failure exits 1 and earns no result. The middle guest itself fails policy. The command succeeds because the experiment detects exactly that failure.

The primary `./kuzelan m3 all` also runs the offline tests, original debug rejection and [live trials](M3-enforcement.md). `./kuzelan m3 single` remains the strict clean gate. `./kuzelan m3 compare` reproduces the separate v2 experiment.

Keep the four JSON files together under ignored `.evidence/m3/`. Use `grant.json` to check each record digest and the ordered results. Compare `single.json`, `extra.json` and `restored.json` as follows.

1. **Image.** The [control](../../experiments/m3-permissions/grant.py) first checks the clean image and all 24 invocations. In the 4 KiB plan, the count precedes eleven-word records. The fifth argument of record 21 is at byte `8 + (20 × 11 + 9) × 8 = 0x730`. Only bit 0 at loader offset `0x24a7c0` changes. Check `embedded.hashes`, the plan row in `embedded.calls[20]` and the hashes in `builds`. The kernel, setup, landing code and task are unchanged. The [clean decoder](../../experiments/m3-permissions/single_policy.py) never admits this loader.
2. **Invocation.** Repack the count and all 24 `live.trace` rows as little-endian 64-bit words, then zero-pad to one page and compare its digest with the plan above. The only changed argument is the mask on `CNode_Copy` from boot slot 265 into CNode 264, slot 1. The observer checks all service numbers, tags, caps and arguments.
3. **Installed authority.** At `live.before` CNode 264 is prepared. From `live.landing` through `live.entry` and `live.wait`, follow the user TCB’s active CSpace root in `user.slots["0"]`. Look up its physical address in `cnodes` and inspect `slots["1"]`. Compare the decoded slot against `slot_words`, a second physical read of that slot. The [observer](../../experiments/m3-permissions/single_observer.py) checks the full inventory and reports the difference from the pinned receive-only policy. The boot table retains a separate send-capable source on all three runs. That source cannot establish a task grant.
4. **Identity and behaviour.** The observed TCB was at `0xbfc07400`, the task CNode at `0x60259000`, slot 1 at `0x60259020` and the notification at `0x60259800`. Badge 0 and the target stayed fixed. The [capability decoder](../../experiments/m3-permissions/installed.py) reads receive at bit 58 and send at bit 57. The low word changed from `0x3400008060259800` to `0x3600008060259800` and back. The high word stayed zero. Each task changed its private marker and blocked on the same notification. Check the [five stops](M3-single.md#m32o--prototype-and-measurements) including both address spaces and the idle queue.
5. **Restoration.** Compare the clean and restored hashes, installed permissions and full proof results. Each clean run passes the [compiled instruction and Verus checks](M3-single.md#m32p--proof-and-limits), negative controls and replay. The control has `proof: null`. Its grant is already a negative input to the clean proof.

## Controls and limits

[Tests](../../experiments/m3-permissions/test_grant.py) challenge every byte position of the clean plan, reject invalid rights encodings and check both observed masks. The first 18 controls challenged measured copies. [M3.7](M3-review.md) extends this to 52 with the same 17 boot mutations checked through both the extra-grant and trial-entry paths. The original controls remove the right at individual stops or across the whole run, omit a stop, substitute the clean trace or boot plan, change the target, badge, root or priority, add an unplanned installed grant, reuse a result or corrupt restoration and proof attribution. Require the intended rejection reason in each case.

**M3.3 code review.** A fresh reviewer ran `./kuzelan m3 grant`, reconstructed all three plan digests from the invocation traces and confirmed the change at the active task root. Three further changes to captured copies were rejected. These added a second slot, made the raw words disagree with the decoded slot or replaced receive with send alone. The lead repeated those checks. No material finding remained.

The host, debugger, physical layout, capability decoder and [v3 trust boundary](M3-single.md#m32p--proof-and-limits) still matter. The reads share one trusted host. This is evidence for the observed images and stops only. The experiment does not prove kernel correspondence, the safety of the altered image or enforcement of a denied operation. [M3.4](M3-reproduction.md) independently reproduced all three results. Withholding the raw slot words at entry blocked acceptance. [M3.5](M3-enforcement.md) separately measured attempts and effects on changed tasks.
