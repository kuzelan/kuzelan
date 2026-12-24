---
title: M3.6–M3.9 · Independent review and restricted v3
type: verification
status: complete
tags: [capabilities, formal-verification, isolation, sel4, testing]
milestones: [M3]
---

# M3.6–M3.9 · Independent review and restricted v3

21–22 December 2026 · [Acceptance criteria](../milestones/M3.md#acceptance-criteria) · [Decision 0016](../decisions/0016-platform-authority.md) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration)

The [M3.5 guest](M3-enforcement.md) denied a signal but could still change a guest timer without invoking a capability. The review reopened M3 on source snapshot `89805a19f59fbddfe2744fa108af88cab0164bc341a2d204a96638938943e310` over `fee0909710a1`. Preserve the earlier inspection, proof and trial records against their original inputs. Use **restricted v3** for current runs. V2 remains a separate comparison.

## Reproduce

Use the [host and QEMU prerequisites](../../README.md#run-locally) and a [fresh export](M3-reproduction.md#reproduce) including new sources. Run from the root.

```sh
./kuzelan m1 setup
./kuzelan m2 setup
./kuzelan m3 all
./kuzelan m3 compare
```

Require exit 0 from both gates. The standalone `./kuzelan m3 inspect` returns 2 for the original debug rejection. `./kuzelan m3 grant` repeats the three-boot comparison and `./kuzelan m3 enforce` runs the live trials after a fresh clean proof. Missing evidence, unexpected inputs or ineffective controls must stop acceptance. Retain new per-run records under ignored `.evidence/m3/`. Do not replace the originals.

The local experiments used Apple Silicon, Python 3.15.2, Rust 1.100.1, Verus 0.2026.12.13.c2ee748, Z3 4.16.0 and QEMU 11.1.3 TCG. One virtual Cortex-A53, virt-8.2, EL2 and GICv2. SDK inputs remain [Microkit 2.4.0 and seL4 17.0.0 AArch64 MCS](M3-release.md#reproduce). The source header and ELF identify the **input** to the transformation. In the JSON distinguish `kernel_sha256` (SDK ELF), `kernel_payload_sha256` (derived kernel region) and `loader_sha256` (whole boot image).

| Input or result | SHA-256 |
| --- | --- |
| Original clean v3, before restriction | `ca6ad84b201d1186a5ac5ffb0dba6b4f123ab9871322acc757b97ea4a1e5edc8` |
| [Platform contract](../../experiments/m3-permissions/platform-v3.json) alongside the [unchanged task policy](M3-grant.md#result) | `00f81183b6df53e8e8dfc638c199fab3188a826719bd5e8dcdb3713abe0e2310` |
| Earlier platform file with unsupported blanket denial | `4e4039cb4a38a1c4807c24ebdc3afca8d7f8cfa64b2f35f56386437762303183` |
| Stock kernel with the original review task | `9423c45770d257028ac0aa9f2d9614e158edc8b4f017937e3043b9003682fb9d` |
| Restricted kernel payload | `5414aa729abd27ddcfca60c97f1f14830d164fbd5801bb2e09450f34233e91b0` |
| Restricted clean and restored v3 | `e1b86704609baa72e0449207b259c3fb26d99319e8fb9f897962f1fe2bb3b168` |
| Restricted v3 with extra send | `456ff324b021f9e58d7f4824ea596206bbe324ad2201bd28e96b37c13e83609d` |
| V3 proof generated from the two clean plans | `531cb2c37ccb4d9c37d8684cb3940881c0fc835a5e3240b179f2937ad382da3f` |
| V2 standalone proof | `3859835d78a2ee1c53516c81cb9667dde745f737694f46efb804f54044fd2272` |
| V2 combined proof | `589f0d3b50b214d14455833268d7d255b188d9fd209fa205b508dd6ccb2b0b24` |
| SDK controls at `c66246a` · 54 primary files | `14c483823cebd6ce6dcd67f9dc125e318d514f6a565a09adb2b8a03fa7efd529` |
| SDK controls at `c66246a` · 43 v2 files | `65e0c03d362bd4d9c20f13b16640808024a491118d5ab8fe713b8eeb40912c64` |
| M4.2 embedded trial support · 54 v3 files | `a7102fe514d2b917f56fc6f88164bab73c86d34d23b9e27b55b2c27bbbdd302e` |
| M4.2 dispatch · 54 v3 files | `b7babeff58dff6a74bc037e3f46b19bd4b774722f7a39fadc7ab5faed632ffc4` |
| M4.2 dispatch · 43 v2 files | `0f392a11744040a7ab93cd37d623b2a58ca032185512ff12d8d880ed27dc6c90` |
| M4.0 and M4.1 together · 54 v3 files | `e0a0200bfab0a0702c5c7b2ad39560249a7be626d5cb1cffa9a2e15058fac9f2` |
| M4.0 and M4.1 together · 43 v2 files | `762712d889f46805f5b6e0460a9b5b10bd8e3bfd601f506896f3b74a81c5feca` |
| M4.0 observer on `5b3ac95` plus changes · 54 v3 files | `c21a36b6b27d22887c88a70e52b27ea347c3466306e4932937725f430a6e6dc2` |
| M4.0 observer on `5b3ac95` plus changes · 43 v2 files | `e3808685332dc3bf6ddcc8bdf291bf736287e38efb29cbe257803d545ece59b7` |
| Unified command at `fa8b788` · 53 v3 files with the unified command | `14e446eed039a16b572f060901e498b527fda26b14d76e47eb4296defcfba19e` |
| Unified command at `fa8b788` · 42 v2 files with the unified command | `dfb2fb3cd65e465299dcb4146fdf4e68e8b47f9eb439a791ecdad3ded5f77297` |
| V3 inputs at `7e2a693` · 52 files with register aliases and proof checks | `89e59b1f33477a01e7fdcd9be1fcfccc39cb6995cba360ce26acece68613dfbd` |
| V2 comparison inputs at `7e2a693` · 41 files with proof checks | `8d62bbab3079c763f588ae010d32089bb57506c72255904a3b6f6649970c5126` |
| V3 experiment inputs · 52 files after integration | `0d25c90bedbabefa668b1ab53495560837fde3388f4d0cddde7c238cf0eccc26` |
| V2 comparison inputs · 41 files after integration | `545b131f0a2a00ba90b3cd226a81cdaf633cec8fbc332c4c702b34c2bc1a1dee` |
| Original 21 December v3 inputs · 51 files | `9d7712ec6100bffa26e9c148f6521dcb226a907a3a1534fec8c75429e172c557` |
| Original 21 December v2 inputs · 40 files | `8893d713b0eab473075c4e608bece3cf1bb445a965d348530b80d75e44779648` |

Rehash each path in `sources` and calculate SHA-256 over `json.dumps(sources, sort_keys=True, separators=(",", ":")).encode()`. This digest excludes unrelated experiments and documentation. Check the separate [SDK trial image pins](../../experiments/m3-permissions/release_layout.py) for every new task body.

## M3.6 · Direct processor access

**Observed excess.** The [stock control](../../experiments/m3-permissions/stock_control.py) runs only in a disposable VM. The unbound task retained just receive in slot 1. Direct cache instructions on its own data completed. It read the counter and 62,500,000 Hz frequency and wrote 90 to the disabled physical timer’s compare register. The host observed 0 → 90 → 0, including restoration. This establishes access to the guest registers. It establishes no interference with another task, effect on real caches or host access.

**Change.** Check the pinned SDK ELF with `objdump -d`. In the generated loader the kernel begins at file offset `0xb090` and ends before five 4 KiB user pages. The [transformation](../../experiments/m3-permissions/cpu_profile.py) clears the two native cache export bits in the immediate operands at kernel offsets `0x368` and `0x36c`, and the timer export bits at `0x3e8`, `0x3f0`, `0x1fc8` and `0x1fd0`. Check both paths against the [upstream initialisation logic](https://github.com/seL4/seL4/blob/62e345c240a15671484530b4e6e069ce266c28d7/src/arch/arm/armv/armv8-a/64/user_access.c#L37-L64). No other bytes change between the two clean loaders. The original SDK is untouched.

| Effective register | Stock | Restricted |
| --- | --- | --- |
| SCTLR_EL1 | `0x34d59824` | `0x30d51824` |
| CNTKCTL_EL1, CNTHCTL_EL2 | `0x201`, `3` | Both zero |
| HCR_EL2 | `0xce38103b` | Same |
| PMUSERENR_EL0, CNTP_CTL_EL0, CNTP_CVAL_EL0 | Zero before the control | All zero |

Resolve QEMU register numbers by name per boot. Require all seven readings at boot, before self-Configure, on return, at runtime entry and, for the quiet task, at wait. Check them again around each restricted attempt. The [observer](../../experiments/m3-permissions/trial_observer.py) uses the private debugger connection. It never writes the settings.

**Tested denials.** Each row below represents fresh boots, one attempt per guest. The [policy checker](../../experiments/m3-permissions/trial_policy.py) compares the exact EL0 instruction and operands, current thread, saved PC, ESR_EL2 after FaultIP is saved, VCPU fault handler argument and kernel fault record. Require the task inactive, idle running and protected pages, slots, notification and processor readings unchanged. Silence earns no credit.

| Attempts | Count | Observed result |
| --- | --- | --- |
| DC CVAU, DC CIVAC, DC CVAC, IC IVAU on private data and CTR_EL0 read | 5 | All trapped |
| CNTPCT_EL0 and CNTFRQ_EL0 reads | 2 | Both trapped |
| CNTP_CTL_EL0, CNTP_CVAL_EL0 and CNTP_TVAL_EL0 reads and writes | 6 | All trapped |

The other nine restricted trials reproduced [M3.5](M3-enforcement.md#results), including the same signal denied → accepted → denied, with distinct new image identities. In `enforcement.json` check `stock`, `debug`, `baseline` and all 22 `release` records. The [debug trial](M3-enforcement.md#debug-authority) remains a separate VM.

### Unlisted operations

The platform file at snapshot `ccb04574c884efd8296cebbea65f94f50c08916a4fa1b2dcf4196a0bcf71281d` said `unlisted: deny`. A separate review used disposable task variants on the same restricted kernel. The debugger reached the following instruction after FP/SIMD operations (`fmov`, reading FPCR and `movi`), WFI, WFE, reads of DCZID_EL0 and TPIDRRO_EL0, and writing TPIDR_EL0. Yield and nonblocking receive on slot 1 also returned. Other attempts, including reads of CNTVCT_EL0 and CNTV_CTL_EL0, faulted. Neither result generalises to an instruction class. A return alone cannot establish a syscall’s effect.

These observations refute the blanket denial. They are separate from the 22 recurring trials. The [corrected policy](../decisions/0016-platform-authority.md) leaves unlisted processor operations unassessed by the gate. All seven registers and 13 named denials are still mandatory. The task capability and mapping contract is unchanged. Repeat the assessment for the [M4 platform decision](../milestones/M4.md#platform-prerequisite).

## M3.7 · Complete observations

The former middle boot could lose the IPC mapping rights and still earn the expected extra-send rejection. [All v3 inspections](../../experiments/m3-permissions/single_observer.py) now require the same [boot projection](../../experiments/m3-permissions/proof_driver.py), including the seven frames, IPC and BootInfo capabilities, scheduling and live entry state. Only the clean boots earn proofs. The [grant controls](../../experiments/m3-permissions/test_grant.py) require the intended failure on corrupted samples, including the entry-only trial path.

Repeat the [M3.4 omission test](M3-reproduction.md#missing-observation-control) with the body of the second-boot condition replaced by `live["boot"]["spaces"]["initialiser"]["pages"][0x405000].pop("rights")`. This produced exit 1, incomplete handover evidence and no grant record. The intact run retained the [one-bit change](M3-grant.md#reproduce), slot identity, invocation hashes and restored clean proof.

The original debug walker discarded two fault words and two lookup words. At the pinned stop require all four zero on each of the four TCBs. [Decoder controls](../../experiments/m3-permissions/test_installed.py) change every word individually and inject the former two-word fault on each thread. The old v1 contract rejection still stands.

## M3.8 · Proof of completed operations

The earlier models incremented the step index correctly, but a deliberately broken increment could still satisfy the final theorem. Both models now fold successful operations into a separate history. At each reachable boundary `execution` proves equality to the corresponding prefix of the embedded calls and the resulting authority graph. `preserve` relates advancement to success. The new postconditions refer to that history.

- In [v3](../../experiments/m3-permissions/single.rs), entry requires 24 completed calls and at least 70 events. Only the successful return of self-Configure completes call 24. Its bindings are tracked through the individual root updates. Pauses never advance construction. The proof still allows indefinite delay.
- In [v2](../../experiments/m3-permissions/scheduling.rs), selecting the child requires 31 effective successes and retirement in the executed graph. An exhausted, expired, interrupted, retried or failed attempt cannot count. The original [standalone initialiser](M3-initialiser.md#reproduce) is unchanged.

The original v3 jump from cut 20 to 22 and v2 retry-as-detachment mutations now fail `preserve`. Dropping the grant or detachment effect from history fails `execution`. The clean proofs replayed under `--no-cheating` with 12 named v3 functions, 10 standalone v2 functions and 23 combined v2 functions. The checkers rejected 11 v3 and nine v2 mutations in total. Kernel effects and the [instruction correspondence](M3-single.md#m32p--proof-and-limits) remain trusted.

### Proof inputs

The earlier standalone checks could verify weaker conclusions with the same function names and counts. The [driver](../../experiments/m3-permissions/proof_driver.py) now checks the SHA-256 of the entire generated UTF-8 crate before every clean Verus invocation, including replays. The [v3 driver](../../experiments/m3-permissions/single_proof.py) pins the 24-call source. The [v2 driver](../../experiments/m3-permissions/initialiser_proof.py) pins the 31-call source alone and with the scheduling model. The grant gate also compares clean and restored results. Only explicit negative controls use altered inputs and must fail inside Verus at the expected obligation.

The digest identifies the reviewed statements and inputs. Review any proposed pin change against the original requirements. Verus proves the statements in the model. The trusted Python observers separately compare recorded invocations with the embedded plans. Neither comparison proves the kernel implements the model.

To repeat the drift checks in separate disposable exports, replace the stack and TLS conjunction in `entry`, the boot exclusion in `handover`, or the successful outcome and retirement conjunction in `first_dispatch` with `true`. Keep the pins fixed. The v3 change produced exit 1 with `unreviewed proof source` on `./kuzelan m3 single`, `enforce`, `grant` and `all`. The two v2 changes produced the same rejection on `./kuzelan m3 prove` and `./kuzelan m3 compare` respectively.

## M3.9 · Independent acceptance

On 21 December a fresh reviewer ran the primary gate without v2 files and reproduced the separate v2 comparison on the same host using cached tools. The reviewer checked the six boot changes against disassembly, unchanged user pages, grant sequence and both generated proof inputs. The final primary gate passed 49 tests, 52 grant controls, 95 release controls and two debug controls. The separate comparison passed 16 tests and both proof replays. The reviewer also decoded all 13 syndromes from independently assembled instructions, confirmed the notification state 0 → 2 → 0 across the three signal boots and rejected 42 additional boot changes on each inspection path. Jumping from cut 19 to 21, which skips the grant itself in the new history, also failed verification.

Review also found that whitespace could substitute for zero bytes in a debugger response. The decoder now requires exactly 16 hexadecimal digits per register. [Regression tests](../../experiments/m3-permissions/test_cpu_profile.py) cover blank, padded, malformed and missing samples. The reviewer injected a malformed register reply on a live run, confirmed rejection and repeated the primary gate without v2 after the fix.

The [assumption rule](README.md#assumption-rule) applies to every new image. Trust the exact boot inputs, transformation, QEMU, debugger, layout, host, A64 checker and modelled kernel semantics. The [seL4 verification matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) provides no matching implementation proof for this derived kernel. No claim covers general absence of ambient authority, timing channels, arbitrary context changes, peer isolation, hardware or hosted Linux. New configurations must repeat these checks before relying on them.

## Debugger integration

**22 December 2026 · M3 on `582146f4d3fe`.** The 21 December source snapshot `30661b5fe23a10659315e9a1b4c8980a4c6379cbb0c89616374b1e07ed475eea` used a strict decoder for individual processor registers. Its separate memory reader still accepted whitespace. Four bytes followed by eight spaces in an eight-byte read decoded to the same fault address as the full little-endian value `0x200004`. The debug trial accepted four such shortened samples in a controlled replay. This counterexample concerns the reader. We have no indication that historical QEMU replies contained padding.

The [M3 observer](../../experiments/m3-permissions/observer.py) now uses [E1’s reader](../../tools/verification/qemu_remote.py) for the packet protocol and exact-length memory reads. Both source manifests include the shared file. For a general register reply, require the entire payload to decode as hexadecimal and at least 268 bytes for X0–X30, SP, PC and PSTATE. Entry and subsequent stops use the same check. Additional complete register bytes are permitted. The contracts, guest code, kernel transformation and proof models are unchanged.

Run `./kuzelan m3 check` for the [regression tests](../../experiments/m3-permissions/test_observer.py). The memory control uses the correct packet checksum. The register controls exercise both entry and breakpoint stops. For a live negative control, in a disposable copy substitute `04002000` followed by eight spaces for the first memory reply at `task + 0x110` in [the debug trial](../../experiments/m3-permissions/debug_trial.py), after packet validation and before decoding. Require rejection on that sample. The strict reader rejected the first substitution. The clean primary gate passed 51 tests, 52 grant controls, 95 release controls and two debug controls. The separate v2 comparison passed 16 tests and both model proofs.

**Independent repeat.** A reviewer on the same Apple Silicon host ran `./kuzelan m3 all` without the 12 v2 files and `./kuzelan m3 compare` without the 23 v3 files. Both passed. The reviewer checked the recorded source, image and proof hashes, the one-bit change in slot 1 at all four stops and the live notification states 0 → 2 → 0. The guest and proof identities still match the 21 December results. These are fresh checks of the same single-task configuration.

The reviewer also replaced each hexadecimal digit in an eight-byte memory reply and a 268-byte register reply in turn with each of six ASCII whitespace bytes, `g`, NUL and `0xff`. The reader rejected all 144 memory and 4,824 register cases with valid packet checksums. A separate live trial rejected a fault address containing only the first three bytes and ten spaces. These checks detect missing or malformed data. The observer still trusts QEMU to report the actual state.

## Rechecking the review findings

**22 December 2026 · working tree on `544afc405034`.** Both local gates passed with the 52-file and 41-file manifests above. The primary run passed 53 tests, 52 grant controls, 95 release controls and two debug controls. All 22 release trials matched. The separate comparison passed 17 tests. The guest images and three generated proofs retained their earlier digests. Restoring the previous platform file in a disposable export stopped `./kuzelan m3 single` before acceptance.

**QEMU compatibility.** The original observer failed with `missing CPU register` on Ubuntu 24.04 ARM64, QEMU 8.2.2. Its Arm register description uses `SCTLR` and `CNTKCTL` for `SCTLR_EL1` and `CNTKCTL_EL1`. [The reader](../../experiments/m3-permissions/cpu_profile.py) translates only those two spellings before checking uniqueness, number range, 64-bit width and completeness. Providing both spellings is ambiguous and must fail.

For an observation-only repeat, use the pinned stock and restricted images and a fresh clean proof from the same inputs. On Ubuntu 24.04 with Python 3.12.3 and QEMU 8.2.2, run both unit suites. Use the [single observer](../../experiments/m3-permissions/single_observer.py) on each image, then use the [trial builder](../../experiments/m3-permissions/trial_image.py), observer and policy as in [enforcement](../../experiments/m3-permissions/enforcement.py) for each release case. Local ARM64 and emulated x86-64 containers both passed 53 and 17 tests, accepted restricted v3, rejected stock processor settings and reproduced all 22 trials. The builds and Verus runs used macOS. The subsequent [hosted Linux run](https://github.com/kuzelan/kuzelan/actions/runs/51005469890) passed the full primary gate on `7e2a693` using the previous launcher.

**Independent repeat.** A fresh reviewer ran both gates on the same Apple Silicon host using cached tools in separate exports. The primary export omitted the 12 v2 files. The comparison omitted the 23 v3 files. Both passed. Reconstructing all three proof inputs from the recorded calls reproduced the reviewed digests. The reviewer confirmed the one-bit grant at all four stops, the allowed private write, the denied protected write and the notification transition 0 → 2 → 0. Four valid register descriptions passed and 36 invalid descriptions failed. Changing `entry`, `handover` or `first_dispatch` separately stopped acceptance, as did restoring the old platform field. The reviewer checked the Linux logs against the tested inputs. No material findings remained in scope.

## Command migration

**22 December 2026 · working tree on `0a3ae9d5dd9e`.** The [launcher](../../kuzelan) and the M1, M2 and M3 runners now appear in both source manifests. The [new digests](#reproduce) cover 53 primary and 42 comparison inputs. The initialiser, model statements, guest bytes and platform policy are unchanged.

Local and independent runs passed `./kuzelan m3 all` and `./kuzelan m3 compare`. The reviewer used separate exports without the opposite version’s files. All three generated proof digests matched. The 22 trials reproduced the private write and readback, protected write fault, 13 processor traps and notification states 0 → 2 → 0. The debug inspection still returned 2. Withholding the middle entry slot reading in a disposable copy returned 1 without a grant record. These checks preserve the earlier one-task scope.

## Shared observer

The [M4.0 probe](M4.0.md) reuses the v3 checks with a separate pinned layout and build. M3 still selects the SDK layout by default, applies its original binary transformation only to the exact original loader and retains both debug and stock controls. On the M4.0 branch the local historical gates passed 53 and 17 tests, both v3 handover proofs, the v2 proofs and all 22 release trials. The v3 task, loader and proof identities stayed unchanged. Changes to the root launcher affect source manifests even when no model statement changes.

## SDK controls for the upstream rerun

**24 December 2026 · `c66246a`.** Both [historical controls](../decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge) exited zero in a clean Apple Silicon worktree with cached tools and empty evidence. The release runs used the [Microkit 2.4.0 seL4 17.0.0 ELF and configuration](M3-release.md#reproduce) from `62e345c240a15671484530b4e6e069ce266c28d7`. Only restricted v3 used the [boot transformation](#m36--direct-processor-access). All files in both [source manifests](#reproduce) matched the checkout.

**Primary gate.** `env -u PYTHONPATH ./kuzelan m3 all` passed 53 tests and reproduced the v1 rejection. In [M3.3](M3-grant.md) only the middle guest had send in task slot 1 at all four observations. A fresh boot restored the clean loader and receive-only slot. Both clean 24-call proofs verified and replayed 12 named functions each with zero errors under `--no-cheating`. Each rejected 11 proof mutations. The middle guest received no proof.

**Live trials.** The debug guest reached DebugHalt and the stock timer compare register changed from 0 to 90 and back. All 22 restricted trials matched, including the 13 named processor traps. The task wrote 90 to its private page and read back 90. A write to `0x400000` raised a permission fault (`0x938a004f`) with unchanged code. Across three fresh boots the same signal was denied, accepted and denied again, leaving notification states 0 → 2 → 0. The checks rejected 52 grant, 95 release and two debug controls.

**Historical comparison.** `env -u PYTHONPATH ./kuzelan m3 compare` passed 17 tests. All 31 calls matched the plan. Setup was inactive and the unbound task held receive only. The standalone and combined v2 proofs verified and replayed 10 and 23 functions respectively with zero errors under `--no-cheating`. The initialiser checks rejected four mutations and the scheduling checks rejected five. Reconstructing the three [proof inputs](#proof-inputs) from the recorded v3 and v2 calls reproduced their reviewed digests.

The [trust assumptions](#m39--independent-acceptance) still apply. V2 retains the stock processor exports and assumes the [pinned scheduler model and monotone clock](M3-scheduling.md). These runs provide no evidence for a replacement kernel or communication between guests.
