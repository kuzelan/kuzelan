# Run a Kuzelan experiment

Choose a question, then open its directory for the code, setup and expected failure case. From the repository root use `./kuzelan --help` to list experiments and `./kuzelan m3 --help` to see one experiment’s actions. The [launcher](../kuzelan) passes the remaining arguments to that experiment’s `run.py`. Start with [host setup](../README.md#run-locally) for M1 or [QEMU prerequisites](../README.md#boot-the-m2-task) for the boot experiments.

| Question | Experiment | First check after setup |
| --- | --- | --- |
| Can one caller read another tenant’s value? | [M1 · Verified Rust read](m1-verified-read/README.md) | `./kuzelan m1 demo` |
| Does a Rust task start on seL4? | [M2 · Microkit boot](m2-microkit-boot/README.md) | `./kuzelan m2 demo` |
| Can a different image print the same message? | [M2.5 · Verification boundary](m2.5-verification-boundary/README.md) | `./kuzelan m2.5 check` |
| What changes when we build classic seL4 ourselves? | [M2.6 · Classic boot](m2.6-classic-boot/README.md) | `./kuzelan m2.6 demo` |
| Which kernel configuration has a reproducible proof? | [M2.7 · Kernel proofs](m2.7-kernel-proofs/README.md) | `./kuzelan m2.7 check` tests the reader offline |
| Can the reference Pi kernel reach user mode on the emulated board? | [E1 · Pi boot](e1-pi-boot/README.md) | `./kuzelan e1 setup-8g` then `./kuzelan e1 boot-8g` for the local machine. Use [`./kuzelan e1 memory`](e1-pi-boot/README.md#root-task-memory) for root allocation and denial. `./kuzelan e1 all` reproduces the stock fault |
| Do installed permissions match the contract? | [M3 · Installed permissions](m3-permissions/README.md) | `./kuzelan m3 all` checks debug rejection, [v3 grant restoration](../docs/verification/M3-grant.md) and [live enforcement and processor controls](../docs/verification/M3-review.md) after M1 and M2 setup. [Repeat independently](../docs/verification/M3-reproduction.md). `./kuzelan m3 compare` reproduces [v2](../docs/verification/M3-scheduling.md) separately |
| Can a source build enforce the processor policy? | [M4.0 · Upstream kernel](m4.0-platform/README.md) | `./kuzelan m4.0 check` |
| Can a delayed reply reach the wrong caller? | [M4.1 · Bounded caller model](m4.1-callers/README.md) | `./kuzelan m4.1 all` |
| Can a forged request reveal B0? | [M4.2 · Enforcement](m4.2-enforcement/README.md) | `./kuzelan m4.2 build` |
| What happens if the host swaps caller ports? | [M4.3 · Swapped bindings](m4.2-enforcement/README.md#swapped-port-control) | `./kuzelan m4.2 misbind` after M4.0 |
| Can a trusted host retire stale routes before a guest write? | [M4.4 · Faulted route gate](m4.4-faults/README.md) | `./kuzelan m4.4 check`; after M4.0 setup and `./kuzelan m4.0 all`, run `./kuzelan m4.4 all` for the three-VM test |
| Can the original restricted clean configuration be restored and repeated independently? | [M4.5 · Restoration record](../docs/verification/M4.5.md) using the [M4.4 experiment](m4.4-faults/README.md) | From an empty private evidence directory, run `./kuzelan m4.0 all` then `./kuzelan m4.4 all` and compare the fresh probe, rights, calls and both buffers |
| Can Microkit generate distinct local call badges without a store alias? | [M5.0 · Shared-kernel graph probe](m5.0-layout/README.md) | After M2 setup run `env -u PYTHONPATH ./kuzelan m5.0 all`; this rejects the stock platform and makes no M5 acceptance claim |
| Can distinct local endpoints preserve the A0/B0/A2 read history? | [M5.1 · Protected-call read](m5.1-read/README.md) | After fresh M4.0 controls run `env -u PYTHONPATH ./kuzelan m5.1 all --m40 FRESH_M40_EVIDENCE`; startup, adversarial and independent review gates remain open |
| Can forged and malformed local calls bypass the service policy? | [M5.2 · Adversarial calls](m5.2-adversarial/README.md) | After fresh M4.0 controls run `env -u PYTHONPATH ./kuzelan m5.2 all --m40 FRESH_M40_EVIDENCE`; two metadata cases expose a failed wire-validity gate |

M1 runs on the host. M2.5 changes a copy of M2. M2.6 builds a second QEMU image and a separate Pi kernel. E1 boots the Pi kernel with a synthetic root task. The M2.7 replay covers the matching kernel C under its assumptions. M3 inspects the quiet M2 image and separately tests a restricted one-task guest. The [M4.4 upstream run](../docs/verification/M4.4.md#upstream-rerun) and [M4.5 independent repeat](../docs/verification/M4.5.md#independent-upstream-repeat) at `29dacc7` used three VMs and a trusted host. The [earlier repeat at `336b316`](../docs/verification/M4.5.md#post-review-independent-repeat-at-336b316) used the patched kernel. The guests still accept raw replies. The [verification matrix](../docs/verification/placement.md) shows where each result stops.

Keep the implementation and its README together here. The [engineering guide](../docs/README.md) links to research, acceptance criteria, walkthroughs and verification records. The [shared tools](../tools/README.md) support documentation checks, evidence review and optional remote execution. See the [roadmap](../docs/ROADMAP.md) for proposed experiments.
