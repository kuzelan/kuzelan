---
title: Project status
type: status
status: active
tags: [operations, testing]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Project status

**[K0 is complete](milestones/K0.md#acceptance-record).** On 21 December 2026 the maintainer accepted the reviewed source and approved the initial local commit. Both independent review findings were fixed and retested.

All five [foundation experiments](../experiments/README.md) have recorded results. M1, M2, M2.5, M2.6 and M2.7 completed their stated acceptance criteria within their experimental scopes. M3 is complete for one task on one virtual CPU. There is no release or accepted system-wide isolation result. See the [charter](VISION.md) for the long-term goals.

**22 December 2026 · early milestone status audit at `d1121a9`.** The M1–M2.6 acceptance records support the scoped completion labels in the [roadmap](ROADMAP.md). For M2.5.5, the later [M3 inspection](verification/M3.md#inspection-result) checked the unchanged M2 guest's installed rights and rejected its policy match; the changed-priority guest's running priority remains unmeasured. The [matrix](verification/placement.md#coverage-by-milestone) retains the wider proof and deployment gaps. This documentation correction changes no executable or proof input. Recheck the notes with `python3 -B tools/documentation/check_docs.py --base HEAD` and `python3 -B tools/documentation/test_docs.py`.

**22 December 2026 · CI comparison after the status branch rewrite at `47e8fad`.** The [push run](https://github.com/kuzelan/kuzelan/actions/runs/51151365942) passed all 15 documentation tests, then failed because the old branch head `d63fee3` was unavailable to the documentation checker. Branch pushes now use the merge base with `origin/main` when the previous head is unavailable or outside the new history. Pull request comparison and manual dispatch retain their existing bases. Rewriting `main`, or losing the default-branch history needed for the fallback, still fails. This changes only CI base selection, not any experiment or proof input. Recheck with `python3 -B tools/documentation/test_docs.py` and `python3 -B tools/documentation/check_docs.py --base d1121a9` before reviewing the next hosted push run.

## Current sequence

**24 December 2026 · Upstream rerun at `29dacc7`.** The [pristine seL4 builds](verification/M4.0.md#upstream-build-comparison) at `8ba0f98` reproduced both historical binaries. One line marker changed in each preprocessed C file. No matching kernel proof applies.

- [M4.0](verification/M4.0.md#upstream-guest-rerun) repeated the SDK controls and verified both clean handovers on the source build. All 22 trials matched. Only the guest with extra send authority could signal.
- [M4.1](verification/M4.1.md#model-rerun) reproduced both reply orders in the bounded model. The model assumes intact bindings.
- [M4.2](verification/M4.2.md#upstream-rerun) matched the standalone build, 88 role trials and 69 exchanges. The service denied A’s forged B claim in both store configurations.
- [M4.3](verification/M4.3.md#upstream-rerun) reproduced disclosure when the host swapped ports. Detection came after delivery. Restoring the correct ports restored the denials.
- [M4.4](verification/M4.4.md#upstream-rerun) ran seven fault scenarios and clean restoration. The host refused stale replies after client and service restarts. All 23 altered records failed comparison.
- [M4.5](verification/M4.5.md#independent-upstream-repeat) independently repeated the complete sequence and restored the three clean guest images, permissions, port assignments and read results. In both runs the probe and three live records matched their own build manifest, and all build and fault source hashes matched `29dacc7`. This closes the local upstream rerun. M4 remains partial because the host supplies caller identity and controls reply delivery.

## Earlier milestone results

**[M4.5 · Clean restoration and independent repeat](verification/M4.5.md).** The first independent repeat at `b731934` remains historical evidence with 13 offline tests and 15 altered-record controls. After Claude's source-changing review fixes, a second reviewer ran from a clean detached `336b316` checkout and empty private evidence. The fresh M4.0 manifest SHA-256 `ea5ff40c89534a8dc301f02e24e411c851e0140bacfe1325188c3c752180aed9` matched the probe and final M4.4 record; all 25 source hashes matched. M3 and M4.0–M4.4 gates exited zero after DNS and Docker access retries. Nineteen offline tests, 23 altered-record controls, seven live scenarios and 88 role trials passed. The restricted clean restoration again had A/B ports 7/9, receive-only slot 1, unchanged forward-baseline loader identities, A0 Value(11), B0 Value(22), A2 Missing, and A/B buffer words 2/5635. The [independent record](verification/M4.5.md#post-review-independent-repeat-at-336b316) accepts the local patched-kernel M4.5 criterion at `336b316`. The patched kernel, trusted host and raw `u64` client reply remain assumptions. The upstream rerun and M4 system acceptance remain open.

**[M4.4 · Faulted host route gate](verification/M4.4.md).** At `336b316`, the post-review local `./kuzelan m4.4 check` and `all` runs exited zero. The final private record SHA-256 `819a4d2c4f9e734b7e269a6335918ddef7d445755ce27e52dff940e4388f4e92` matches the fresh M4.0 manifest and all 25 source hashes. Nineteen offline tests, the M4.2 read proof and host table, 88 role trials, seven live scenarios, a fresh three-call restoration and 23 rejected actual-record alterations passed locally. The gate dispatched before each service inbox write. A0/B0 request order changed at service positions 10 and 11 under the same service-owned grant; reversed replies, B-only restart, stale rejection, bounded loss and cancellation were observed through the trusted host. After a service fault, only the service rebooted; a fresh A0 completed while the original client pids still answered debugger reads. B remained blocked at SEND, and its old reply was refused by the gate. [Decision 0019](decisions/0019-trusted-route-gate.md) keeps four-route, three-reply and generation-255 limits offline. The pinned guest accepts raw `u64` replies, and host restart disjointness and upstream rerun remain open. [M4.5](verification/M4.5.md) records the historical independent local repeat at `b731934`; the original `321516e` M4.4 record is historical too. [Independent repetition](verification/M4.5.md#post-review-independent-repeat-at-336b316) of the changed source passed. M4 overall remains incomplete.

**[M4.3 · Swapped ports](verification/M4.3.md).** At `4058f52`, a fresh local `./kuzelan m4.2 misbind` run after `./kuzelan m4.0 all` exchanged the host socket assignments with the same guest images and request bytes. All five 23-request scenarios passed the independent comparison, including clean restoration. A received B0's value or its absence, and B received A0's value. The host comparison identified both wrong connections after delivery; the clients did not. All 16 altered records were rejected. The M4.2 build and live regressions passed. Independent read-only review found no material defect in the source and recorded trace. The host observer is trusted.

**[M4.2 · Enforcement](decisions/0018-observed-relay.md).** A [fresh independent repeat](verification/M4.2.md#independent-repeat-after-the-ci-fix) passed at `fcaa7b6` after the standalone CI build fix. The reviewer ran `env -u PYTHONPATH ./kuzelan m4.2 build`, `./kuzelan m4.0 all` and `env -u PYTHONPATH ./kuzelan m4.2 all`, then checked the source-built kernel, role images and 69 live transfers. Hosted verification is pending. The relay trusts the host to preserve the input. The [upstream checklist](decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge) now includes both M4.2 gates. A production transport remains open.

**[M4.0 · Single-task baseline](verification/M4.0.md).** At `784faef`, the [provisional kernel](decisions/0017-source-kernel.md) passed the local build and guest tests, including fresh clean, extra and restored boots. Reproduce with `./kuzelan m4.0 all` after [setup](../experiments/m4.0-platform/README.md). Trust the host and kernel semantics. [Upstream replay](decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge), kernel proof and live image qualification remain open.

**[M4.1 · Bounded caller model](../experiments/m4.1-callers/README.md).** [Route proof and host traces](verification/M4.1.md) at `e8e5a39` require intact messages and serialized endpoint state. Run `./kuzelan m4.1 all` after M1 setup. Live binding, restart and communication remain open.

**[M3 complete for one task on one virtual CPU](milestones/M3.md).** M3.1 defined the contract. [M3.2](verification/M3.md) rejected the debug image. [M3.2a–m](verification/M3-scheduling.md) established the two-thread comparison. [M3.2n–q](verification/M3-single.md) proved safe handover for one user thread under arbitrary scheduling delays. [M3.3](verification/M3-grant.md) and [M3.4](verification/M3-reproduction.md) detected and reproduced an extra right on the [v3 baseline](decisions/0015-v3-baseline.md). [M3.5](verification/M3-enforcement.md) tested the effect of that right. The [M3.6–M3.9 review](verification/M3-review.md) required a restricted v3 kernel, complete boot and fault checks and successful call histories in both proofs. **[M4 is in progress](milestones/M4.md).** The [assumption rule](verification/README.md#assumption-rule) applies throughout [M4–M15](ROADMAP.md). See the [verification matrix](verification/placement.md).

The [decision](decisions/0007-roadmap.md) allows conditional models and synthetic experiments while a third-party guarantee is missing. Record assumptions and leave dependent claims open. No layout, runtime, service catalogue or production board has been chosen for deployment.

## M2.7 reference result

**Reference replay complete.** The [reviewed run](verification/M2.7.md#historical-replay) reproduced the published kernel proofs for the classic single-core BCM2711 configuration. All 14 sessions completed and the audit resolved five named facts. Kuzelan's M2.6 build reproduces the same preprocessed C and configuration header. The compiled Pi image and all QEMU guests remain outside that result.

**Kuzelan’s AWS replay passed.** The [12-thread Linux run](verification/M2.7.md#current-worker-attempt) completed all 14 sessions, including KuzelanAudit. The audit checked six conditional facts. Local and independent review confirmed the sources, exported statements and five controls. All six facts depend on Isabelle’s code-evaluation oracle. [Decision 0009](decisions/0009-remote-replay.md) describes the additional trust and costs.

The controller lost access after six required sessions. The worker finished independently. Recovery of the same attempt confirmed the result, removal of temporary resources and settlement of the reservations. The [four-thread local replay and deliberate interruption exercise](milestones/M2.7.md#tooling-follow-up) remain open. Neither blocks M3.

## Licensing and K0 review

[Decision 0008](decisions/0008-licensing.md) adopts BSD-2-Clause for original software, CC BY 4.0 for original documentation and GPL-2.0-only for the dependent Isabelle audit. The maintainer confirmed the original migrated work. See the [file assignments](../REUSE.toml), [third-party inventory](../THIRD_PARTY.md) and [contribution sign-off](../CONTRIBUTING.md#licensing-and-sign-off).

The [milestone history](research/milestone-history.md) maps both earlier plans to the current acceptance IDs. The two new checks leave the evidence for services and execution layouts unchanged.

For K0.6 an independent reviewer reproduced offline checks from the source export. Fresh Rust, Verus and Microkit setup passed on the same host. The classic build used a cached Docker builder. The first [hosted Linux run](https://github.com/kuzelan/kuzelan/actions/runs/50758226091) passed the routine K0 gates. Independent reproduction of the full research sequence remains open. K0.7 covered reuse, contribution terms and private reporting. The [source release check](research/provenance.md#source-release-check) found no blocker for the reviewed source files. Recheck the actual package before publication. External code submissions remain closed.

## Last checked snapshot

**24 December 2026 · M3 SDK controls at `c66246a`.** The [fresh M3 runs](verification/M3-review.md#sdk-controls-for-the-upstream-rerun) passed both `env -u PYTHONPATH ./kuzelan m3 all` and `env -u PYTHONPATH ./kuzelan m3 compare`. The one-task result still depends on the host observer, A64 semantics and modelled kernel effects. The replacement kernel requires [separate evidence](decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge). In a fresh M4 worktree with an empty `.evidence/` directory, complete [setup](../experiments/m4.0-platform/README.md#repeat-the-single-task-probe) with the new source and build pins. In that same worktree, rerun `./kuzelan m3 all`, then `./kuzelan m3 compare`. Run `./kuzelan m4.0 all` only after both pass.

**22 December 2026 · M4 integration.** Combining `784faef` and `e8e5a39` changes the launcher digest. Use the [combined M3 manifests](verification/M3-review.md#reproduce) for that checkout. The [M2.7 command migration](verification/M2.7.md#command-migration) still applies to historical evidence. The proof inputs, guest instructions and kernel source edit are unchanged by integration. Local M1, M2, M2.5, M2.6, both M3 gates, the full M4.0 probe, M4.1, E1 offline checks and both M2.7 offline suites passed. The independent integration review confirmed both M3 manifests, the caller proof and the recorded grant, memory and signal outcomes. No cloud run or full kernel replay took place. Hosted verification is pending.

**22 December 2026 · Unified command on `0a3ae9d5dd9e`.** Run `./kuzelan --help` from the repository root. Each [experiment](../experiments/README.md) now owns its runner. Commands shown beside earlier results are present-day equivalents unless explicitly labelled as historical. The original runs used separate root launchers. Earlier observations retain their original paths, source digests and proof scope. Use the [matching checkout](verification/M2.7.md#command-migration) to review archived records. The [merged M3 PR](https://github.com/kuzelan/kuzelan/pull/3) passed both [push](https://github.com/kuzelan/kuzelan/actions/runs/51005421882) and [PR verification](https://github.com/kuzelan/kuzelan/actions/runs/51005469890) with the previous layout. Hosted verification of the unified command remains open.

Local checks passed for M1, M2, M2.5, M2.6, E1 and both [M3 configurations](verification/M3-review.md#command-migration). E1 rebuilt its private QEMU after the recipe changed, reproduced the stock fault and repeated the 8 GiB boot and allocation trials. The [M2.7 audit probe](verification/M2.7.md#command-migration) and offline checks passed. Both historical worker records still match their original sources. No full kernel replay or cloud launch ran for this change.

A fresh reviewer repeated the M3 gates in separate exports, checked the M2 live interrupt and failure paths, reproduced M2.5 and exercised the minimal worker bundle offline. No material findings remained. Emulated Ubuntu x86-64 with Python 3.12.3 also passed the command, M3, E1 and M2.7 offline suites.

**22 December 2026 · M3 review follow-up on `544afc405034`.** [Current manifests and results](verification/M3-review.md#reproduce) preserve the previous inputs separately. `./kuzelan m3 all` and `./kuzelan m3 compare` passed locally. All six proof commands rejected changed mathematical statements. The platform policy now limits its claims to the seven readings and 13 required denials. [Ubuntu observation checks](verification/M3-review.md#rechecking-the-review-findings) passed using the macOS images. A fresh reviewer reproduced both gates in separate exports and reconstructed the three proof inputs from live calls. No material findings remain for this one-task configuration. The subsequent hosted run passed on `7e2a693`.

The local M1, M2, M2.5, M2.6, E1 and offline M2.7 checks passed. E1 again reproduced the stock boot fault and the separate 8 GiB result. The [replay policy](verification/README.md#kernel-replay-policy) applies. This change leaves kernel proof inputs unchanged.

**22 December 2026 · M3 integration on `544afc405034`.** The [debugger check](verification/M3-review.md#debugger-integration) reproduces an incomplete memory reply that passed as a valid fault address. M3 now uses the E1 memory reader and checks the full register packet as hexadecimal. Local and independent runs on `582146f4d3fe` plus the M3 changes passed `./kuzelan m3 all` and `./kuzelan m3 compare`. The subsequent README update left all measured inputs unchanged. The reviewer reproduced both paths in separate exports and rejected 4,968 malformed replies. The guest and proof hashes stayed unchanged. The new source hashes and historical observations are recorded separately.

The routine M1, M2, M2.5, M2.6 and offline M2.7 checks passed locally. [E1](verification/M2-followup.md#root-task-memory) reproduced the stock startup fault, the separate 2 GiB control, the 8 GiB reference boot and all seven allocation trials using the fresh M2.6 build. No new kernel proof replay was required by the [replay policy](verification/README.md#kernel-replay-policy). The host, emulator and kernel assumptions remain unchanged. Hosted M3 verification was pending at that snapshot.

**22 December 2026 · [Six-fact replay](verification/M2.7.md#current-worker-attempt)** on `fee0909710a1` plus the M2-only changes. The AWS profile passed on source SHA-256 `21bc440e0561a761cc0ff4e61cf04ccdff5c21bcc64756a15f0c7c57d8975531`. Both C records and the header matched the Pi build. The new witness still assumes the initial layout. For offline rechecking use `./kuzelan m2.7 aws review RUN` with the private run ID and matching sources. Use `./kuzelan m2.7 check` and `./kuzelan m2.7 aws test` for routine checks.

**21 December 2026 · [M2.7 worker safeguards](verification/aws.md#prepare-once)** on `fee0909710a1` plus the M2 follow-up. The optional USD 45 allowance retains all prior notifications and checks both monthly monitors against the same subscriber. The controller charges the higher reading against the allowance alongside prior ledger entries. Run `./kuzelan m2.7 aws test` and `./kuzelan m2.7 check`. Billing can lag. The proof inputs, per-run reservations and shutdown controls are unchanged. A controller test cannot validate a new proof replay.

**21 December 2026 · [M2 follow-up](verification/M2-followup.md)** on `fee0909710a1` plus the M2.7 audit and standalone Pi experiment. The local HOL probe accepted the two positive runs and rejected the false goal, admission and skipped proof. The six-fact audit subsequently passed on the AWS worker.

[E1](verification/M2-followup.md#root-task-memory) uses the [shared debugger client](../tools/verification/qemu_remote.py). On the 8 GiB QEMU model, moving one user page raised ordinary untyped memory from 7.83 to 943.83 MiB. The best adjacent image reached 3,940.06 MiB. After [Pi setup](../experiments/e1-pi-boot/README.md#reproduce), run `./kuzelan e1 all` for the stock regression and `./kuzelan e1 memory` for allocation and denial. The host, emulator, loader and compiler remain trusted. Hardware behaviour, boot verification and binary correspondence remain open.

**21 December 2026 · M3.6–M3.9 on `fee0909710a1` plus local changes.** The whole-M3 review reopened snapshot `89805a19f59fbddfe2744fa108af88cab0164bc341a2d204a96638938943e310`. [Restricted v3](decisions/0016-platform-authority.md) changes six boot immediates in the generated kernel. The original guest retains the extra processor permissions. The [acceptance record](verification/M3-review.md) identifies both images and the proof and source inputs for that run. Local runs reproduced the stock excess, 13 trapped operations, the signal sequence, all boot and fault controls, and the strengthened v3 and historical v2 proofs. Independent review also found that a synthetic whitespace-only debugger reply passed as zero. Strict hexadecimal decoding and regression tests now reject it. Kernel effects, the transformation, host, debugger and instruction semantics remain trusted. Hosted M3 CI, hardware and communication remain open. M4 has not started.

**21 December 2026 · M3.5 on `fee0909710a1` plus local changes.** Preceding snapshot `edb8d7f30ac4bcd3b04c098b3454213bced26d1be4998c68654d66fa9346677d`. [Live trials](verification/M3-enforcement.md) exercised permitted memory access, three faults, an empty slot, the same signal under three grants and the debug halt request on both builds. The release task lacked halt authority. The disposable debug task reached kernel halt. On Apple Silicon `./kuzelan m3 all` passed 43 tests, the debug regression, grant restoration and all enforcement controls, including in a source export without v2. The separate v2 comparison passed. An independent reviewer repeated the full M3 gate in a fresh export. The emulator, exact kernel layout and host observer remain trusted. Hosted M3 CI, hardware, service identity and cross-VM enforcement remain open.

During concurrent local checks, M2’s synthetic stdout overflow test once failed to raise the expected error. It passed five isolated repeats and the complete `./kuzelan m2 all` rerun without changes. The cause remains undetermined. The M3.5 trials use the debugger directly and discard serial output.

**21 December 2026 · M3.4 on `fee0909710a1` plus local changes.** A fresh reviewer exported snapshot `89203e75d869c3a254861f39143cf612fe704f35c1cfd5b3ca7f71c9bd59f77b` and [reproduced the v3 inspection](verification/M3-reproduction.md) twice. The loader bytes, traces, task slot and clean proofs agreed. Withholding the middle guest’s raw entry slot reading stopped acceptance with exit 1 and no result. The lead repeated the control and `./kuzelan m3 all`. The same Apple Silicon host, cached tools and observer remain trusted. The experiment inputs are unchanged. At that snapshot hosted M3 CI and live enforcement were open.

**21 December 2026 · M3.3 on `fee0909710a1` plus local changes.** Preceding snapshot `0693f997db09f5fd2e46f05a068f47aa0fe8b17ef3116433f801566fcbc927c0`. [Three separate QEMU boots](verification/M3-grant.md) gave PASS → REJECT → PASS on Apple Silicon. The task had send in slot 1 only on the middle boot. Both clean builds reproduced the v3 image and proof. The primary gate passed 40 tests and 18 additional observation and restoration controls, including in an export without v2. The separate v2 comparison passed. A fresh code reviewer reproduced the three boots and rejected three additional observation changes. This relies on the observer and release layout. At that snapshot hosted CI, independent milestone reproduction and live enforcement were open.

**21 December 2026 · V3 baseline on `fee0909710a1` plus local changes.** The preceding M3.2q snapshot was `21deec770b3d44186ea7d728c8b1d94a989d314ba7b55d044ff220b494d14082`. The [direct build](verification/M3-single.md#independent-build) passed `./kuzelan m3 check`, `./kuzelan m3 single` and `./kuzelan m3 all` on Apple Silicon in an export without v2. The original v3 loader, contract and proof hashes matched. The primary suite ran 37 tests. The optional v2 comparison passed 16 tests without v3, with unchanged image and proof hashes. Independent review repeated both exports and rejected a changed v3 contract. Trusted kernel effects, A64 behaviour and single-user scope remain unchanged. At that snapshot hosted CI, the live extra grant and enforcement were still open.

**21 December 2026 · M3.2n–q on `fee0909710a1` plus local changes.** Previous M3.2m snapshot `915c8791f0bbc97da2d27486d1262246eff948d5e5e3aba0dd576b5c901b61a2`. [Decision 0014](decisions/0014-single-handover.md) keeps both release handovers. On Apple Silicon the [v3 experiment](verification/M3-single.md) passed five QEMU stops, 24 setup calls, ten Verus checks, 43 observation challenges, nine proof controls and clean replay. The combined gate passed 50 tests and repeated the v1 rejection and v2 proofs. Independent review matched the plan and proof digests and rejected nine further changes. Kernel effects, correct exception return, instruction semantics and the host remain trusted. No progress, multicore, hosted Linux or live enforcement result.

**21 December 2026 · M3.2j–m on `fee0909710a1` plus local changes.** The preceding M3.2i snapshot was `1361f8f10fcd6bc182c4a3b3d4284333a6bd5e228f8fcfb050aa21a204f98836`. Its counterexample blocked progression pending the [scheduling proof](verification/M3-scheduling.md). The unchanged image passed with four scheduler samples, 41 tests, 21 combined Verus checks, seven proof controls and clean replays on Apple Silicon. Independent review matched the combined digest and rejected eight further changes. Kernel correspondence, the host, monotone time and fault-free instruction execution remain dependencies. An unsupported time reversal or forced suspension can still expose early dispatch. No changed guest, hosted Linux result or live enforcement trial.

**21 December 2026 · M3.2f–i on `fee0909710a1` plus local changes.** The preceding M3.2e snapshot was `21c891bfc350cc52ef286768f84e5e6d30b7de0c0feaaffec6357c1775b9dbd7`. The [same v2 image](verification/M3-release.md#reproduce) passed fresh inspection on Apple Silicon. [Initialiser checks](verification/M3-initialiser.md) covered 31 calls, ten Verus checks, four rejected proof mutations and a clean replay. Independent review reconstructed the proof input from the trace and rejected five additional mutations. Trust the instruction checker, boot and ABI, kernel effects, continuous setup eligibility and closed user system. The runnable child could start too early without that eligibility. Hosted Linux reproduction and live enforcement are open.

**21 December 2026 · M3.2a–e on `fee0909710a1` plus local changes.** The [release baseline](verification/M3-release.md) passed locally on Apple Silicon. Two independent builds from a separate source export on this host produced the same image. The preceding M3.2 debug snapshot was `828f54a0ee9879932dea10dc2c595183c44277417746d83d6ab557e84f8f50c3`. The v1 policy and M2 guest retain their original result. The [new setup](decisions/0011-release-baseline.md) trusts a small Rust initialiser, the pinned ABI, kernel bookkeeping and host observer. No hosted Linux run, enforcement result or new kernel proof is claimed.

**21 December 2026 · M3.2 inspection on `fee0909710a1` plus local changes.** The preceding M3.5 planning snapshot was `37cf0b3d8db106ac2805d442a7038f63bd70f944dc5e9ca08ce7167cfb16fc8a`. The [inspection](verification/M3.md#inspection-result) keeps the original image and policy pins. On Apple Silicon, `./kuzelan m3 inspect` rejected the image (exit 2). `./kuzelan m3 all` reproduced that result and detected changes to copies of the observations. Independent review reproduced the baseline and identified four unlisted cache operations. The reviewer rechecked the updated comparison and all 21 tests. Trust the host, debug kernel bookkeeping and target-specific decoders. Continued setup inactivity, effective enforcement and hosted Linux reproduction remain open.

**M3.5 planning update.** The [enforcement criteria](milestones/M3.md#demonstrate-permission-enforcement) extend M3 without changing the guest, inspector or contract. The preceding M3.2 working snapshot was `97ec3cffa5c01fe2005fe79b015c82a5d80ebf05462222183a3fd9d663b97919`. Its [two observations](verification/M3.md) retain their original scope. Live enforcement remains untested.

**21 December 2026 · Earlier M3 feasibility run on `fee0909710a1`.** The [M3.1 policy and M3.2 probe](verification/M3.md) use the unchanged M2 guest and kernel. Six tests and repeated local QEMU samples passed, including an independent rerun. The reviewer identified a source attribution race. The launcher now checks the input hashes before and after the run. Trust the host and pinned decoder. The monitor shares the task entry address, so the observer checks both executable fingerprints. That sample left embedded capDL, other slots, aliases and retained setup paths unchecked. The first hosted run predates M3. No M3 Linux result or new kernel proof is claimed.

The approved K0 source snapshot had SHA-256 `7c7542c6d1ad5a620afce172b576e12957b4b04c01cb14fff774be3f43ffe29c`. The initial commit adds the acceptance record and updates documentation only relative to that snapshot. The snapshot digest includes Markdown, so it differs from the digest of the committed tree. No experiment, proof input or verification tool changed.

The [routine checks](#reproduce) and REUSE audit passed on snapshot `c9efd32716c56da27cf241798540aca43edaf8a57e50f351708e9f448c6687f0` with the cached local builder. The subsequent documentation edits clarify the review and release scope.

At source SHA-256 `fafc0a63bff348c50488d6849db829b9720de4ec194e0c2ba9fa11d5919192ed`, the revised [M2.5.5](verification/M2.5.md#review-and-reproduction-record) and [M2.6.4](verification/M2.6.md) checks passed on clean outputs. Both rejected changes that previously passed. These are local checks on captured bytes and generated inputs. Installed rights remain open.

The independent review covered [roadmap](ROADMAP.md) snapshot `3939e832ed2a21ea847a45daef3b2196df2c31c140a6de87beba13954a02b169` and the reorganisation at `f4df2258e64a53bdcd9281b895017c1770c9f5683c8f695c91a13971f7fdf19f`. The roadmap update changed no experimental inputs.

The [experiment index](../experiments/README.md) groups each implementation with its instructions. [Shared tooling](../tools/README.md) covers documentation, evidence review and AWS operations. That first reorganisation kept the separate root launchers. The last snapshot before that move was `8ac2708820a31452af52c89dacca839012b87fe0db13cf0df24cdfca6198e145`. Its reader revalidated the AWS archive and cleanup before the move.

At the time of the directory move, the Rust read and proof, both boot tasks, SDK and classic source pins, kernel generator and Isabelle audit were byte-for-byte unchanged. The relocated launcher and reader use new input paths. The [archived replay](verification/M2.7.md#rechecking-the-archived-result) remains tied to its original bundle. The initial checks after the move were offline. The [later probe](verification/M2-followup.md#proof-records) exercised the revised audit on HOL.

The [earlier AWS result](verification/M2.7.md#earlier-aws-replay) belongs to launch snapshot `c59a47e8c3f76efbb362221bf110cb5b2aec0f176b1a046d75d163250008cbf0`. The controller safeguards and recovery notes preserved the exact worker bundle at that time. The recovery edits after snapshot `d6dc2b6a5995ef816d6b978a6607daf85c5f7a8d473d8cc151c6b07d07c5b314` record recovery and review only.

The reference snapshot `9139f44c22886ab8eb87a8ea55750200a6a48fbe7f0e8a661f4dcebcd568eb0c` preceded the AWS controller. The controller change added a worker and updated the launcher and reader. The kernel pins, generator, audit theory and target configuration are unchanged. Seventeen replay tests and 64 offline AWS tests passed. These checks exercise the tools only.

The licensing snapshot `c2b5c7cacdd65010ac0d52fdc39d32469f254d509925d5aa1f5fb5592d6ba897` passed the routine local and licensing checks. Its 13 replay-harness tests checked the tools only. The reference result above comes from the earlier full replay.

The unified roadmap snapshot `1f7b0151f77f9ada2a370fee69d08e777ba5f252309b0cf86405c4d26fbcdd49` passed the local host and documentation checks and replay harness. The boot checks used identical executable inputs.

The earlier placement snapshot `38af94958facbe41c05db8b48810c0972fcf8b718bfd240dbf9bdcc5a7ffe72a` passed the routine local checks with cached tools. Only the one-task boots were observed.

The earlier roadmap snapshot `8a072d9b4e2cca4d16a535beb4ad447f0d777023e704ef5cf0807fc58dd462f0` passed the host gate, documentation checks and replay harness. Both boot experiments used the same executable inputs.

The initial K0 review independently repeated the routine checks on Apple Silicon at source SHA-256 `2acd9a9321afd51e22a5c4afebbc744546e4c82dbefc00b67f21991547eeb858` using a disposable copy and local tools. The results below belong to that snapshot. Keep each later digest from `./kuzelan m1 all` with its own review log outside the hashed source.

| Scope | Local observations and limits |
| --- | --- |
| [Host read](verification/M1.md) | Positive tests and implementation proof, deliberate row swap and clean rerun. Trusted caller fixture, no hostile process boundary. |
| [QEMU boot](verification/M2.md) | One Rust task reached the expected marker. The control failed correctly. No tenant service runs in this guest. |
| [Image substitution](verification/M2.5.md) | A different image produced identical serial output. The comparison caught it. |
| [Classic boot](verification/M2.6.md) | QEMU reached Rust, rejected the control and rebuilt identical bytes. The separate Pi C input and header match the expected SHA-256 values. No physical boot. |
| [Isabelle](verification/M2.7.md) | Thirteen local session and evidence checks passed. No full replay for this candidate. No inherited proof claim for the new session. |

## Review findings and remaining checks

- [M2.5](verification/M2.5.md#review-and-reproduction-record) now compares both later serial captures byte for byte with the original. Changing a diagnostic byte in the copied priority-1 log failed the comparison despite an unchanged READY marker.
- [M2.6](verification/M2.6.md) now requires both Pi input digests to match M2.7. The clean build matched. The controls rejected missing measurements and one-byte changes for each input.
- [M2.7 tooling](verification/M2.7.md#reproduce) now rejects the misplaced session database accepted during K0 review. Regression tests cover incorrect releases, runtimes, duplicates and links. The manual workflow now checks the unique local record. The live expiry test and the 12-thread proof replay passed. The manual hosted proof workflow and full local profile remain unverified.

## Reproduce

From a clean checkout, follow [setup](../README.md#run-locally). On a new machine run `./kuzelan m1 setup` and `./kuzelan m2 setup` with network access first. The classic build requires a trusted local Docker daemon and separate `./kuzelan m2.6 setup`. Run `./kuzelan m4.0 setup` to fetch the upstream archive. The [M2.7 checks](../experiments/m2.7-kernel-proofs/README.md#check-the-tools) require libzstd 1.x.

```sh
python3 -B tools/documentation/check_docs.py
python3 -B tools/documentation/test_docs.py
python3 -B tools/command/test_command.py
./kuzelan m1 all
./kuzelan m2 all
./kuzelan m2.5 check
./kuzelan m2.6 all
./kuzelan e1 check
./kuzelan m2.7 check
./kuzelan m2.7 aws test
./kuzelan m3 all
./kuzelan m3 compare
./kuzelan m4.0 all
./kuzelan m4.1 all
./kuzelan m4.2 build
./kuzelan m4.2 all
./kuzelan m4.2 misbind
./kuzelan m4.4 check
./kuzelan m4.4 all
```

Before committing a change run `python3 -B tools/documentation/check_docs.py --base HEAD`. Full kernel replay follows the [manual policy](verification/README.md#kernel-replay-policy). Use the [AWS review procedure](verification/aws.md#review-and-recovery) to check existing evidence offline.

## Next action

To reproduce the 24 December run at `29dacc7`, start in a fresh checkout with `./kuzelan m4.0 setup` after M1 and M2 setup, then run `./kuzelan m3 all` and the remaining [ordered checks](decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge). Use the [two upstream records](verification/M4.5.md#independent-upstream-repeat) for comparison. The [M5 shared-kernel experiment](milestones/M5.md) needs fresh startup, authority and enforcement evidence for its own layout. The three-VM result does not qualify it.
