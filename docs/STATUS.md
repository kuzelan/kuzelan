---
title: Project status
type: status
status: active
tags: [operations, testing]
milestones: [K0, M1, M2, M2.5, M2.6, M2.7, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15]
---

# Project status

**[K0 is complete](milestones/K0.md#acceptance-record).** On 21 December 2026 the maintainer accepted the reviewed source and approved the initial local commit. Both independent review findings were fixed and retested.

All five [foundation experiments](../experiments/README.md) have recorded results. M1, M2, M2.5 and M2.6 remain partial. M2.7 achieved its reference replay objective. There is no release or accepted system-wide isolation result. See the [charter](VISION.md) for the long-term goals.

## Current sequence

The [roadmap](ROADMAP.md) gives each experiment one milestone. **M3 is the next technical step.** Inspect installed rights on the existing task before implementing IPC. Then study [three separate VMs](milestones/M4.md) and [one shared core](milestones/M5.md). The [verification matrix](verification/placement.md) credits the boot observations to M2 and M2.6. M3 through M15 remain proposed.

The [decision](decisions/0007-roadmap.md) allows conditional models and synthetic experiments while a third-party guarantee is missing. Record assumptions and leave dependent claims open. No layout, runtime, service catalogue or production board has been chosen for deployment.

## M2.7 reference result

**Reference replay complete.** The [reviewed run](verification/M2.7.md#historical-replay) reproduced the published kernel proofs for the classic single-core BCM2711 configuration. All 14 sessions completed and the audit resolved five named facts. Kuzelan's M2.6 build reproduces the same preprocessed C and configuration header. Neither QEMU boot nor the compiled Pi image inherits the result.

**Kuzelan’s AWS replay passed.** The [12-thread Linux run](verification/M2.7.md#current-worker-attempt) completed all 14 sessions, including KuzelanAudit. The audit checked six conditional facts. Local and independent review confirmed the sources, exported statements and five controls. All six facts depend on Isabelle’s code-evaluation oracle. [Decision 0009](decisions/0009-remote-replay.md) describes the additional trust and costs.

The controller lost access after six required sessions. The worker finished independently. Recovery of the same attempt confirmed the result, removal of temporary resources and settlement of the reservations. The [four-thread local replay and deliberate interruption exercise](milestones/M2.7.md#tooling-follow-up) remain open. Neither blocks M3.

## Licensing and K0 review

[Decision 0008](decisions/0008-licensing.md) adopts BSD-2-Clause for original software, CC BY 4.0 for original documentation and GPL-2.0-only for the dependent Isabelle audit. The maintainer confirmed the original migrated work. See the [file assignments](../REUSE.toml), [third-party inventory](../THIRD_PARTY.md) and [contribution sign-off](../CONTRIBUTING.md#licensing-and-sign-off).

The [milestone history](research/milestone-history.md) maps both earlier plans to the current acceptance IDs. The two new checks leave the evidence for services and execution layouts unchanged.

For K0.6 an independent reviewer reproduced offline checks from the source export. Fresh Rust, Verus and Microkit setup passed on the same host. The classic build used a cached Docker builder. Reproduction on another machine remains open. K0.7 covered reuse, contribution terms and private reporting. The [source release check](research/provenance.md#source-release-check) found no blocker for the reviewed source files. Recheck the actual package before publication. External code submissions remain closed.

## Last checked snapshot

**22 December 2026 · [Six-fact replay](verification/M2.7.md#current-worker-attempt)** on `fee0909710a1` plus the M2-only changes. The AWS profile passed on source SHA-256 `21bc440e0561a761cc0ff4e61cf04ccdff5c21bcc64756a15f0c7c57d8975531`. Both C records and the header matched the Pi build. The new witness still assumes the initial layout. For offline rechecking use `./m27 aws review RUN` with the private run ID and matching sources. Use `./m27 check` and `./m27 aws test` for routine checks.

**21 December 2026 · [M2.7 worker safeguards](verification/aws.md#prepare-once)** on `fee0909710a1` plus the M2 follow-up. The optional USD 45 allowance retains all prior notifications and checks both monthly monitors against the same subscriber. The controller charges the higher reading against the allowance alongside prior ledger entries. Run `./m27 aws test` and `./m27 check`. Billing can lag. The proof inputs, per-run reservations and shutdown controls are unchanged. A controller test cannot validate a new proof replay.

**21 December 2026 · [M2 follow-up](verification/M2-followup.md)** on `fee0909710a1` plus the M2.7 audit and standalone Pi experiment. The local HOL probe accepted the two positive runs and rejected the false goal, admission and skipped proof. The six-fact audit subsequently passed on the AWS worker.

[E1](verification/M2-followup.md#root-task-memory) uses the [shared debugger client](../tools/verification/qemu_remote.py). On the 8 GiB QEMU model, moving one user page raised ordinary untyped memory from 7.83 to 943.83 MiB. The best adjacent image reached 3,940.06 MiB. After [Pi setup](../experiments/e1-pi-boot/README.md#reproduce), run `./e1 all` for the stock regression and `./e1 memory` for allocation and denial. The host, emulator, loader and compiler remain trusted. Hardware behaviour, boot verification and binary correspondence remain open.

The approved K0 source snapshot had SHA-256 `7c7542c6d1ad5a620afce172b576e12957b4b04c01cb14fff774be3f43ffe29c`. The initial commit adds the acceptance record and updates documentation only relative to that snapshot. The snapshot digest includes Markdown, so it differs from the digest of the committed tree. No experiment, proof input or verification tool changed.

The [routine checks](#reproduce) and REUSE audit passed on snapshot `c9efd32716c56da27cf241798540aca43edaf8a57e50f351708e9f448c6687f0` with the cached local builder. The subsequent documentation edits clarify the review and release scope.

At source SHA-256 `fafc0a63bff348c50488d6849db829b9720de4ec194e0c2ba9fa11d5919192ed`, the revised [M2.5.5](verification/M2.5.md#review-and-reproduction-record) and [M2.6.4](verification/M2.6.md) checks passed on clean outputs. Both rejected changes that previously passed. These are local checks on captured bytes and generated inputs. Installed rights remain open.

The independent review covered [roadmap](ROADMAP.md) snapshot `3939e832ed2a21ea847a45daef3b2196df2c31c140a6de87beba13954a02b169` and the reorganisation at `f4df2258e64a53bdcd9281b895017c1770c9f5683c8f695c91a13971f7fdf19f`. The roadmap update changed no experimental inputs.

The [experiment index](../experiments/README.md) groups each implementation with its instructions. [Shared tooling](../tools/README.md) covers documentation, evidence review and AWS operations. The root launchers still run from the workspace root. The last pre-move snapshot was `8ac2708820a31452af52c89dacca839012b87fe0db13cf0df24cdfca6198e145`. Its reader revalidated the AWS archive and cleanup before the move.

At the time of the directory move, the Rust read and proof, both boot tasks, SDK and classic source pins, kernel generator and Isabelle audit were byte-for-byte unchanged. The relocated launcher and reader use new input paths. The [archived replay](verification/M2.7.md#rechecking-the-archived-result) remains tied to its original bundle. The initial checks after the move were offline. The [later probe](verification/M2-followup.md#proof-records) exercised the revised audit on HOL.

The [earlier AWS result](verification/M2.7.md#earlier-aws-replay) belongs to launch snapshot `c59a47e8c3f76efbb362221bf110cb5b2aec0f176b1a046d75d163250008cbf0`. The controller safeguards and recovery notes preserved the exact worker bundle at that time. The recovery edits after snapshot `d6dc2b6a5995ef816d6b978a6607daf85c5f7a8d473d8cc151c6b07d07c5b314` record recovery and review only.

The reference snapshot `9139f44c22886ab8eb87a8ea55750200a6a48fbe7f0e8a661f4dcebcd568eb0c` preceded the AWS controller. The controller change added a worker and updated the launcher and reader. The kernel pins, generator, audit theory and target configuration are unchanged. Seventeen replay tests and 64 offline AWS tests passed. These checks exercise the tools only.

The licensing snapshot `c2b5c7cacdd65010ac0d52fdc39d32469f254d509925d5aa1f5fb5592d6ba897` passed the routine local and licensing checks. Its 13 replay-harness tests checked the tools only. The reference result above comes from the earlier full replay.

The unified roadmap snapshot `1f7b0151f77f9ada2a370fee69d08e777ba5f252309b0cf86405c4d26fbcdd49` passed the local host and documentation checks and replay harness. The boot checks used identical executable inputs.

The earlier placement snapshot `38af94958facbe41c05db8b48810c0972fcf8b718bfd240dbf9bdcc5a7ffe72a` passed the routine local checks with cached tools. Only the one-task boots were observed.

The earlier roadmap snapshot `8a072d9b4e2cca4d16a535beb4ad447f0d777023e704ef5cf0807fc58dd462f0` passed the host gate, documentation checks and replay harness. Both boot experiments used the same executable inputs.

The initial K0 review independently repeated the routine checks on Apple Silicon at source SHA-256 `2acd9a9321afd51e22a5c4afebbc744546e4c82dbefc00b67f21991547eeb858` using a disposable copy and local tools. The results below belong to that snapshot. Keep each later digest from `./m1 all` with its own review log outside the hashed source.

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
- [M2.7 tooling](verification/M2.7.md#reproduce) now rejects the misplaced session database accepted during K0 review. Regression tests cover incorrect releases, runtimes, duplicates and links. The manual workflow now checks the unique local record. The live expiry test and the 12-thread proof replay passed. Hosted CI and the full local profile remain unverified.

## Reproduce

From a clean checkout, follow [setup](../README.md#run-locally). On a new machine run `./m1 setup` and `./m2 setup` with network access first. The classic build requires a trusted local Docker daemon and separate `./m26 setup`. The [M2.7 checks](../experiments/m2.7-kernel-proofs/README.md#check-the-tools) require libzstd 1.x.

```sh
python3 -B tools/documentation/check_docs.py
python3 -B tools/documentation/test_docs.py
./m1 all
./m2 all
python3 -B experiments/m2.5-verification-boundary/test_image_substitution.py -v
./m26 all
./e1 check
./m27 check
./m27 aws test
```

Before committing a change run `python3 -B tools/documentation/check_docs.py --base HEAD`. Full kernel replay follows the [manual policy](verification/README.md#kernel-replay-policy). Use the [AWS review procedure](verification/aws.md#review-and-recovery) to check existing evidence offline.

## Next action

Run `./m2 all` after [setup](../README.md#run-locally) to reproduce the single-task boot. Start [M3.1](milestones/M3.md#acceptance-criteria) by writing the expected authority graph of the single M2 task [independently of the generator](architecture/capabilities.md). Recover the installed state and require detection of an extra right. If required state is unobservable, revisit the initialiser before implementing IPC.
