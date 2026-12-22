# Run a Kuzelan experiment

Choose a question, then open its directory for the code, setup and expected failure case. Run commands from the repository root. Start with [host setup](../README.md#run-locally) for M1 or [QEMU prerequisites](../README.md#boot-the-m2-task) for the boot experiments.

| Question | Experiment | First check after setup |
| --- | --- | --- |
| Can one caller read another tenant’s value? | [M1 · Verified Rust read](m1-verified-read/README.md) | `./m1 demo` |
| Does a Rust task start on seL4? | [M2 · Microkit boot](m2-microkit-boot/README.md) | `./m2 demo` |
| Can a different image print the same message? | [M2.5 · Verification boundary](m2.5-verification-boundary/README.md) | Run the [substitution test](m2.5-verification-boundary/README.md) |
| What changes when we build classic seL4 ourselves? | [M2.6 · Classic boot](m2.6-classic-boot/README.md) | `./m26 demo` |
| Which kernel configuration has a reproducible proof? | [M2.7 · Kernel proofs](m2.7-kernel-proofs/README.md) | `./m27 check` tests the reader offline |
| Can the reference Pi kernel reach user mode on the emulated board? | [E1 · Pi boot](e1-pi-boot/README.md) | `./e1 setup-8g` then `./e1 boot-8g` for the local machine. Use [`./e1 memory`](e1-pi-boot/README.md#root-task-memory) for root allocation and denial. `./e1 all` reproduces the stock fault |
| Do installed permissions match the contract? | [M3 · Installed permissions](m3-permissions/README.md) | `./m3 all` checks debug rejection, [v3 grant restoration](../docs/verification/M3-grant.md) and [live enforcement and processor controls](../docs/verification/M3-review.md) after M1 and M2 setup. [Repeat independently](../docs/verification/M3-reproduction.md). `./m3 compare` reproduces [v2](../docs/verification/M3-scheduling.md) separately |

M1 runs on the host. M2.5 changes a copy of M2. M2.6 builds a second QEMU image and a separate Pi kernel. E1 boots the Pi kernel with a synthetic root task. The M2.7 replay covers the matching kernel C under its assumptions. M3 inspects the quiet M2 image and separately tests a restricted one-task guest. The [verification matrix](../docs/verification/placement.md) shows where each result stops.

Keep the implementation and its README together here. The [engineering guide](../docs/README.md) links to research, acceptance criteria, walkthroughs and verification records. The [shared tools](../tools/README.md) support documentation checks, evidence review and optional remote execution. See the [roadmap](../docs/ROADMAP.md) for proposed experiments.
