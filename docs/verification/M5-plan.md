---
title: M5 · Shared-kernel test plan and open gates
type: verification
status: proposed
tags: [capabilities, isolation, sel4, testing]
milestones: [M1, M3, M4, M5]
---

# M5 · Shared-kernel test plan and open gates

[Milestone](../milestones/M5.md) · [Candidate decision](../decisions/0020-m5-shared-kernel.md) · [M4 comparison](M4.5.md) · [M3 startup boundary](M3-single.md) · [Threat model](../security/THREAT-MODEL.md)

The [M5.0 generated-graph probe](M5.0.md) rejected the stock platform. A subsequent restricted image packages the provisional source-built kernel load bytes in a new three-domain loader. The local debugger observed installed rights, four user entries, two changed-image controls and four injected resume failures on that image. Those observations are partial startup and authority evidence; they do not establish arbitrary-schedule safety, a read workload or any M5 acceptance ID.

## Current gate status on 25 December 2026

The integrated upstream source-kernel candidate has runnable local gates for the clean image: `./kuzelan m5.0 all`, `./kuzelan m5.1 all --m40 FRESH_M40_RECORD`, `./kuzelan m5.1-values all --record FRESH_M51_RECORD`, `./kuzelan m5.2 all --m40 FRESH_M40_RECORD` and `./kuzelan m5.3 all --record FRESH_M51_RECORD`. The launcher command `./kuzelan m5.5` still runs the earlier instrumented progress experiment; its sampled time is not the current bound. Use the standalone command in the [post-Yield timer note](M5.5-icount.md) for that bound. The [status](../STATUS.md) and each verification note identify exact local records and gaps.

The [M5.1 overlap](M5.1-overlap.md) and [reversed-completion control](M5.1-reverse.md) exercise two supported call orders. The [distinct no-Grant offer](M5.2-transfer.md) was normalized by the kernel; a [test-only builder extension](M5.2-grant-positive-builder.md) separately observed a real Grant-enabled transfer into an empty service slot, application denial, and a matched no-Grant contrast. The clean image has no Grant transfer right. [M5.3 direct trials](M5.3-direct.md), [completed A/B disabled-FPU fault delivery](M5.3-fp-completion.md) and [VSpace syscall controls](M5.3-vspace.md) narrow the exact-image boundary, while the kernel, builder, initialiser and monitor remain trusted. The [M5.4 surplus-right control](M5.4.md) observed ordinary reads and rejected the named excess. The [M5.5 post-Yield bracket](M5.5-icount.md) bounded one B reply while A's spin loop remained active in the image; A's budget was depleted at B issue, so the bracket does not measure competing A execution during the call. Client timer access remained denied. Exact-model whole-PR reviews are complete; independent live reproduction and lead acceptance remain open, and no M5 acceptance ID is closed. The original planning observations below retain their own dates and source identities.

## Baseline and status

Planning input is remote `main` at merge `c66246aba95f5bb17c32cfd42f0155c442f1c88d`, with M4 PR #6 merged. `research/m5` was created at exactly that commit in a clean worktree. At the planning revision no M5 kernel image, proof, installed-right inventory, live read or progress measurement existed. The later [M5.0](M5.0.md) generated a stock image, rejected its platform settings and observed a provisional restricted image. No accepted M5 service image exists. M4's independently repeated A0/B0/A2 record at `336b316` belongs to **three VMs and a trusted host relay**. M4 remains partial, with its patched-kernel and upstream gaps. Its request history is the comparison input only.

| Call order | M4 route `(port, generation, number)` | Untrusted pair `(claim, key)` | Trusted data grant | M4 result | M5 comparison |
| --- | --- | --- | --- | --- | --- |
| A0 | `(7, 0, 0)` | `(A, 0)` | `(A, 0)` | Value(11) to A | A's installed call badge and kernel reply |
| B0 | `(9, 0, 0)` | `(B, 0)` | `(B, 0)` | Value(22) to B | B's distinct installed badge and kernel reply |
| A2 | `(7, 0, 1)` | `(A, 2)` | `(A, 2)` | Missing to A | A's installed call badge and kernel reply |

The port tuple is M4 history, not an M5 identifier. The generated and observed restricted M5 graph has A and B full badges `0x8000000000000003` and `0x8000000000000004`, respectively. Those observations are tied to the stand-in role ELF; the eventual service image must be inspected afresh.

At this planning snapshot, an independent specification review did not complete. The coordinator's design challenge was provisional, and that planning record alone could not support independent M5 acceptance.

## Falsifiers and checks in order

| Gate | Required observation or falsifier | Acceptance affected |
| --- | --- | --- |
| Startup before transport | Enumerate all setup orders and one failure at each transition. Show no unfinished runnable user and no route from any released user to setup authority. Tie the model to compiled setup calls, actual initial state and live stops. Deliberately release one user early and require rejection. | Layout acceptance; M5.1–M5.5 |
| Image and platform | Pin the exact kernel, source edit or upstream replacement, builder, configuration, loader, role ELFs and load bytes. Repeat default and broken controls if using the M4 patch. Inspect each domain's processor settings before and after switches, named traps, memory and notification enforcement. | Layout acceptance; M5.1–M5.5 |
| M5.1 | On one kernel, A0 returns Value(11) to A, B0 Value(22) to B, and A2 Missing to A. Observe the endpoint/badge, service input, grant, store result, kernel reply and both clients' buffers on the pinned image. Repeat with A/B overlap and reverse completion where supported. | M5.1 |
| M5.2 | A claims B with B0 present and absent; absent grant and mismatched grant deny present and absent targets. Wrong key, malformed label, length and upper bits deny before policy lookup within a declared operation bound. Malformed **delivered** cap metadata also denies before policy lookup. On the clean no-Grant endpoint, valid sender-offered cap metadata is kernel-normalized without transfer; an invalid offered CPtr may fail in the kernel before service entry and is not a service denial. A disposable Grant-enabled image tests the opposite transfer path with a distinct offered cap and empty receiver slot. No client byte supplies its own identity or data grant; the requested key selects among grants held in trusted service configuration. | M5.2 |
| M5.3 | Compare intended rights with generated capDL and instantiated TCB roots, CNodes, endpoint badges and rights, frame mappings, aliases, IPC buffers, reply objects, monitor/setup retention, possible transfers and scheduling authority. Prohibited store access, other-binding use and cap mint/transfer fail at named kernel or service checks on the clean image; a test-only Grant variant demonstrates that an added transfer right would change installed authority before service denial. Record permitted kernel-mediated operations as well: own-VSpace flush succeeds, an unmapped store-address flush is a no-op, and a map label on the VSpace root is illegal. | M5.3 |
| M5.4 | In a disposable build give A an unintended B-badged call right or enable a notification path. Ordinary A0/B0 may still pass; the independent authority comparison must name the surplus right. Restore clean source and repeat on a new image. | M5.4 |
| M5.5 | In a disposable build map one service store frame into A. Require a named frame-alias mismatch before any read is credited. Restore cleanly. Then saturate A's budget while B issues B0. Declare a virtual-time and scheduling bound before running; record both issue and receipt times and repeat. Separate confidentiality, interference and availability conclusions. | M5.5 |

Every live gate needs a fresh ignored `.evidence/` record with complete source and image hashes, QEMU command, endpoint configuration, raw observations, derived comparison and negative-control results. Run the relevant check in an export without inherited `PYTHONPATH`. A failed boot, missing sample, source mismatch or observer error is **unknown**, never evidence of denial. Keep raw logs and build products outside published source.

## M1 assumption map to check on the actual path

| M1 context premise | Candidate owner or open requirement |
| --- | --- |
| Authenticated caller | Kernel-provided invocation badge, whose exact installed capability and exclusive holder must be observed. Remote-user authentication is outside M5. |
| Optional one-key grant | Service-owned trusted table and issuer; record configuration and any authority able to replace it. Client bytes carry no grant. |
| Store ownership and immutability during a read | Service-only frame mappings and an immutable borrow in the service read body; inspect aliases and possible remaps. |
| Only two untrusted request bytes | Exact label, length, extra-cap and upper-bit validation before lookup. Test direct kernel calls. |
| Reply to current invoker | Protected-call reply state, inspected pending route and client buffer. Check fault, cancellation and interleaving paths. |
| Sequential read result | Recheck the unchanged M1 policy on the service's compiled path. Scheduling, timing and resource exhaustion need separate evidence. |

## Reproduction at planning revision `3aaa5b4`

For the plan, from `research/m5` run `python3 -B tools/documentation/check_docs.py --base c66246a` and `python3 -B tools/documentation/test_docs.py`. The later `./kuzelan m5.0 all` checks a generated graph and rejects the stock platform. The restricted and observe commands in [M5.0](M5.0.md) check the provisional shared-kernel image; no executable M5.1 acceptance gate exists yet. Add the next implementation command beside its experiment and record it here before claiming an acceptance ID. The existing `./kuzelan m3 all` and `./kuzelan m3 compare` remain historical controls, not M5 qualification. Run them again if shared startup or observation code changes.

On 22 December 2026, the coordinator ran the two documentation commands locally: the structural check accepted 107 Markdown files and all 15 documentation tests passed. `git diff --check` passed. Self-review compared the M4 route tuple to [M4.1](M4.1.md#observations), the clean restoration to [M4.5](M4.5.md), the single-user proof boundary to [M3](M3-single.md#m32p--proof-and-limits), and the source-kernel dependency to [Decision 0017](../decisions/0017-source-kernel.md). These are document checks and source readings, not an independent review, a fresh M3 rerun or M5 implementation evidence.

For planning commit `3aaa5b4`, both the [push workflow](https://github.com/kuzelan/kuzelan/actions/runs/51160068300) and [draft-PR workflow](https://github.com/kuzelan/kuzelan/actions/runs/51160157469) completed successfully. These were the repository's existing hosted gates, before M5.0 was added. They do not provide independent M5 review or a shared-kernel observation.

The known dependency at this planning snapshot was the absence of a reviewed multi-user startup construction tied to an exact image. A model could investigate it, but M5.1 and later live acceptance required startup and image gates. Independent review of this plan also remained open at that snapshot.
