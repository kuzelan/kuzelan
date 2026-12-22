---
title: M3.2f–M3.2i · Single-task initialiser proof
type: verification
status: complete
tags: [formal-verification, capabilities, isolation, sel4, testing]
milestones: [M3]
---

# M3.2f–M3.2i · Single-task initialiser proof

21 December 2026 · [Milestone](../milestones/M3.md) · [Decision 0012](../decisions/0012-initialiser-proof.md) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration)

**Historical comparison · conditional pass for the pinned v2 setup.** [V3](M3-single.md) is the baseline from M3.3. The compiled initialiser issues only prefixes of the 31 approved calls. Under the model below, the first possible child instruction sees exactly the intended authority. A returned error stops further calls. No user can restart setup after successful retirement in this closed model.

The [M3.8 extension](M3-review.md) binds dispatch to the successful call history in the combined proof. The standalone crate retains its original digest and conditional scope.

**The original M3.2i result was partial.** [M3.2j–m](M3-scheduling.md) now derives the following eligibility condition in the pinned scheduler model. After call 29 the child is runnable. If setup loses eligibility before call 30, the child could run while the boot table is still reachable. The proof includes this counterexample. No claim covers arbitrary faults, loss of eligibility, recovery or eventual completion.

## Reproduce

From the repository root follow the [host](../../README.md#run-locally) and [M2](../../README.md#boot-the-m2-task) prerequisites. Run `./kuzelan m1 setup` and `./kuzelan m2 setup` once. Use `./kuzelan m3 prove` for a fresh release build, inspection, both proofs and controls. Run `./kuzelan m3 compare` for those checks plus the v2 unit suite. `./kuzelan m3 all` separately checks the [debug rejection](M3.md) and [v3 grant experiment](M3-grant.md), including both clean v3 proofs. Both v2 commands must exit 0 and include the [combined proof](M3-scheduling.md#reproduce). `./kuzelan m3 release` alone records observations with a null proof field.

The [launcher](../../experiments/m3-permissions/run.py) hashes the inputs around the run. The [proof driver](../../experiments/m3-permissions/initialiser_proof.py) reads the two pages from the same verified image used for the QEMU observation. Inspect `initialiser_proof`, `embedded`, `live`, `sources` and `builds` in the private per-run `release.json`. Check the exact [image, policy, SDK and kernel pins](M3-release.md#reproduce). This run used the working tree on `fee0909710a1`, Apple Silicon, one QEMU Cortex-A53 vCPU, AArch64 EL2 MCS, Rust 1.100.1, Verus 0.2026.12.13.c2ee748 and Z3 4.16.0.

| Release input | SHA-256 |
| --- | --- |
| Loader | `e56993e67cbb4221e3bb28b9af4aee64e13735c774a105c2ab70baaa6f67ce19` |
| Compiled setup page | `e69e354b57cecd39c10d896ab5a7b5114a909b34b67d6a19b30d2d59dfe22be2` |
| Invocation page | `3faf1399bf2ea8358fb770a2b69a810d31d480c34420624111d6ab576f08e4bf` |

The [proof input check](M3-review.md#proof-inputs) requires the original ten-check Verus crate’s SHA-256 on every clean run and replay. The digest is `3859835d78a2ee1c53516c81cb9667dde745f737694f46efb804f54044fd2272`. To reconstruct it independently, encode the observed call count as a little-endian 64-bit word, append each `live.trace` row as eleven such words and zero-pad to 4 KiB. Check the plan digest, then use `decode_calls` and `render` on that page. Hash the resulting UTF-8 source including its final newline.

## M3.2f · Specification

The [Verus model](../../experiments/m3-permissions/initialiser.rs) uses original boot slots as stable object names. `start` projects the [measured boot state](M3-release.md#from-policy-to-installed-state). The reader checks the original inventory and disjoint frames, the priority-255 setup thread, round-robin scheduling context, entry address, mapped bytes and permissions. The untyped area is assumed reusable, non-device, disjoint and fresh. The 75 original slots include controls untouched by the supported operations. There are no peer users, outstanding transfers, hidden mappings or fault handlers.

`enabled` recognises a partial, typed kernel interface. `effect` specifies a successful call. Unsigned inputs come directly from the [independent decoder](../../experiments/m3-permissions/release_policy.py). Unknown operations fail the legality check. The proof driver inserts only the 31 numeric records in a temporary crate. Expected results are written separately in `prepared` and `retired` against [v2](../../experiments/m3-permissions/contract-v2.json). Review that transcription and the ABI manually whenever either changes.

| Calls | Required transition |
| --- | --- |
| 1–5 | Protect setup text, plan and stack. Unmap both child frames before transferring them. Initial writable executable mappings exist during trusted boot. |
| 6–12 | Retype contiguous aligned disjoint objects in slots 256–268 from slot 51, consuming `0xa940` of 65,536 bytes. |
| 13–22 | Assign the child address space, install four tables and map five pages. Each frame has one possible mapping record. A new mapping requires an empty destination and an unmapped source. Remapping setup preserves the address. |
| 23–28 | Populate the two fresh 64-slot CNodes, configure scheduling, bind the child roots and buffer and set PC and SP. Only the declared single copy per node is admitted. |
| 29–31 | Resume the child at priority zero, replace setup's root, then suspend through its remaining self-TCB capability. Successful self-suspension does not return. |

## M3.2g · Construction and failure

`construction` evaluates every transition with Verus `compute_only`. It requires legality, continued access to code, plan and IPC, the prepared graph at every runnable prefix and successful retirement. The ten frame identities, addresses, access bits, table coverage, roots, scheduling parameters and initial registers are explicit. The state omits fixed fields. The fresh notification has badge zero and no binding. No supported call introduces a fault endpoint, extra principal, frame copy or binding. The original boot table still contains [88 capabilities](M3-release.md#m32c--memory-and-retirement). Detachment removes the user path to it.

`prefix` proves the proper-prefix property by induction. `failure_stop` covers an arbitrary failing position from 1 through 31. Assume a returned error leaves setup active and eligible and does not raise child priority. Even with other partial effects the child cannot dispatch while setup spins. The theorem makes no rollback or clean-state claim after failure. A nonreturn gives no further setup instructions. Only successful final suspension authorises the handover in this model.

`dispatch` permits a tie to run the child. The original model assumed a continuously eligible setup thread wins at strictly higher priority on one core and one active domain, including across interrupts and error spins. The [combined proof](M3-scheduling.md) now derives this from the pinned rules. See the pinned [boot context](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/boot.c#L439-L443), [priority](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/boot.c#L533-L536) and [budget handling](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/kernel/thread.c#L632-L671). Entry measurements support these inputs. Continuous eligibility is assumed. `scheduling_witness` checks early dispatch with eligibility removed at 29, exclusion at 30 with eligibility and possible dispatch after 31.

## M3.2h · Executable correspondence

The [A64 checker](../../experiments/m3-permissions/setup_machine.py) interprets the exact linked [setup](../../experiments/m3-permissions/setup.rs) page from entry, including assembly. It follows concrete addresses and 32/64-bit arithmetic. Unknown values cannot supply operands. It splits every possible BootInfo pointer on equality to `0x406000` and every possible returned tag on unsigned comparison to 4096. Wrong pointer and nonzero labels lead directly to checked, closed instruction pairs. No such path can issue another call.

The all-success path through a hypothetical final return takes 1,327 instructions before the terminal loop. There are 342 plan reads and 155 private IPC stores. At each SVC the checker requires the exact 11 words from the corresponding record, SP, Call number and unused reply register. It forgets all clobbers. A nonreturn ends that path. All 31 error branches and the unexpected final return stop. An unsupported instruction, unknown branch, out-of-range access, missing record or exhaustion of the 2,048-step bound fails verification.

This implementation result depends on the hand-written decoder and instruction semantics, little-endian fault-free EL0 execution, stable executable code, immutable plan, private writable IPC, transparent interruptions and synchronous SVC returns at PC + 4 preserving SP and x7–x30. The checker allows arbitrary x0–x6, flags and IPC contents on return. The [31 observed calls](M3-release.md#from-policy-to-installed-state) provide a separate comparison. There is no general Rust source, undefined-behaviour, compiler or processor proof.

## M3.2i · Retirement and review

`no_first_change` considers any slot. The only potentially executing user has just a receive-only notification. Setup still has its own thread capability but cannot execute. The old table's self-reference and the internal thread slots give no user invocation path. `step` conservatively permits arbitrary authority change if setup executes, the task root changes or the task can invoke anything beyond receive. Otherwise the model assumes local execution, receive, scheduling, faults and private memory changes preserve the authority projection. The closed system excludes outside senders, kernel or host intervention and ambient debug channels. `retirement` and `handover` prove the projection unchanged for every finite path length from the constructed state. Saved PC, data and wait state can evolve outside that projection.

Both clean Verus runs require the entire crate with `--no-cheating`, all ten named checks including recursion checks for `vacant`, `run` and `path`, and zero failures. Between them, changing only the model input to add send, omit unmapping or omit detachment must falsify the corresponding construction assertion. Allowing arbitrary effects on receive must fail the `no_first_change` postcondition. The [machine tests](../../experiments/m3-permissions/test_setup_machine.py) challenge instruction semantics and the [driver tests](../../experiments/m3-permissions/test_initialiser_proof.py) challenge input binding and partial reports. No alternate guest runs.

An independent reviewer reran the original combined `./kuzelan m3 all`, examined the disassembly and reconstructed the plan and proof digests from the observed SVCs. Both stops showed inactive setup with only its own TCB and the task with only receive. Separate synthetic changes made child text writable and executable, moved receive to slot 2, used slot 2 for self-suspension and altered instructions at offsets `0xc4` and `0x98`. All five were rejected. The review found no material issue within the stated scope.

## Remaining trust

Trust the host, pinned toolchain, loader, observer, ABI, instruction checker, proof driver, policy transcription and correspondence of the abstract transitions to kernel behaviour. The [upstream configuration matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) provides no matching proof for this release guest. The [Pi replay](M2.7.md) is separate. No live enforcement, hardware, task correctness, availability, multicore, cross-component or end-to-end system guarantee follows. [M3.3](M3-grant.md) and its [independent reproduction](M3-reproduction.md) used v3. [M3.5](M3-enforcement.md) measured the v3 trials separately.
