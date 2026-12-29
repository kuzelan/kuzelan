# Kuzelan

## What if you could mathematically demonstrate how your system behaves?

Kuzelan is an open-source systems research project built on the [seL4 microkernel](https://sel4.systems/).

We want people to be able to assemble their own computing environments from reusable components, independently verify their behaviour and permissions, and establish whether their guarantees hold when those components work together.

Our research explores how these guarantees can be preserved across different execution environments, from components sharing a single processor core to independent kernel instances and dynamically allocated pools of cores.

Imagine installing a thumbnail converter on your server. It needs one document and a way to return the result. If a malicious file takes over the converter, can it read the next person's document? Could a late reply send your thumbnail to someone else?

Our goal is to make those questions answerable even when nobody has proved the converter itself correct.

Kuzelan has completed its [initial open-source research review](docs/milestones/K0.md#acceptance-record). The [licences](#licensing) cover the source and documentation. There is no published release.

## Three foundations

### Formally verified foundations

The seL4 community has produced machine-checked mathematical proofs of correctness and security properties for [specific kernel configurations](https://docs.sel4.systems/projects/sel4/verified-configurations.html). We build on that [ongoing research](https://sel4.systems/Research/), reuse existing work where its assumptions fit and aim to contribute improvements upstream.

[Kuzelan Kernel](https://github.com/kuzelan/kernel) is a separate, early experiment. It asks whether we can prove, down to the machine instructions, that a small RISC-V kernel keeps two clients apart. It uses no seL4 code, inherits no seL4 proofs and does not run yet.

### Reusable services with checkable guarantees

Imagine choosing a pre-built storage service, message broker or resource allocator and getting a precise statement of what it does, [the permissions it requires](docs/decisions/0010-permission-contract.md), the conditions it relies on and a way to check the proof yourself.

A storage service might prove that changing another user's data cannot affect the result of your read. A broker might prove that a reply goes only to the request that created it. An allocator might prove that it never hands out more memory than a component's budget allows.

**Do those guarantees still hold when we connect the services?** A correct storage service can return the wrong person's document if another component gives it the wrong identity. Checking how the pieces fit together is central to Kuzelan.

### Isolated application execution

We're exploring [WebAssembly (Wasm)](https://webassembly.org/docs/security/) as a portable way to run custom and third-party applications. The converter could receive just two operations, one to read its input and one to return a thumbnail. We'd still need to check how the runtime implements those operations, limits resource use and clears state between requests.

## The architecture we're exploring

```text
       Developer applications and third-party code
                            │
            Isolated runtimes (Wasm candidate)
                            │
              Capability-based interfaces
                ┌───────────┼───────────┐
             Storage     Messaging   Networking
                └───────────┼───────────┘
                   seL4 microkernel
                            │
                    Your hardware
```

This is a research design. A given application would receive only the interfaces it needs. We're also investigating when multiple seL4 instances on one machine would improve isolation and what would have to separate their memory, devices and interrupts.

## What you can verify today

[Choose an experiment](experiments/README.md) to find its code, commands, expected output and limits. Each implemented milestone has its own directory. The [shared tools](tools/README.md) check the documentation and review proof records.

In our [first experiment](docs/verification/M1.md), two callers each have a value under the same key. Verus checks the executable Rust read against a mathematical specification. If we hold the caller's row, identity, grant and request fixed, changing the other row cannot change the returned status or value. The test fixture supplies the trusted identity and grant.

Try the [wrong-row experiment](docs/experiments/wrong-row.md). The altered program compiles and returns a perfectly plausible integer. It belongs to the wrong person. Both the regression test and the proof detect the error.

The read runs on the host. Our [separate boot experiments](docs/architecture/kernel.md) start a Rust task on seL4 in QEMU. There is no integrated converter, selected Wasm runtime or production release.

The [M2.7 reference replay](docs/verification/M2.7.md#historical-replay) reproduced the published proofs for a specific Raspberry Pi 4B kernel configuration. We can compare the C source and configuration generated by our build with those proof inputs. The [Pi boot experiment](experiments/e1-pi-boot/README.md) reaches user mode with that kernel on a local 8 GiB QEMU model. The stock 2 GiB Pi model faults during startup. Boot and the compiled binary remain outside the proof.

## Research questions

The [roadmap](docs/ROADMAP.md) starts with the read and boot experiments. [M3](docs/milestones/M3.md) uncovered a startup problem. The [debug task](docs/verification/M3.md) sees its code as read-only, yet setup can still write to the same physical memory. The [restricted v3 guest](docs/verification/M3-review.md) passes the current inspection. The task runs with one receive-only capability, and setup has no shared pages with it. The [handover](docs/decisions/0015-v3-baseline.md) uses just one thread. If setup is interrupted, the task has no separate thread on which to start early. Our [assumption rule](docs/verification/README.md#assumption-rule) blocks dependent work when a counterexample remains unresolved.

[M3.3](docs/verification/M3-grant.md) gave a disposable task permission to send as well as receive. It started normally. Inspection caught the extra right and a fresh clean build restored the original permissions. [M3.4](docs/verification/M3-reproduction.md) independently reproduced all three boots. In [M3.5](docs/verification/M3-enforcement.md) the task tried to send. The kernel denied it, accepted it with that extra right and denied it again after restoration. The [independent review](docs/verification/M3-review.md) found a second route to authority. A receive-only task could still change a guest timer. Restricted v3 disables the tested cache and timer operations at boot. [M4.0](docs/verification/M4.0.md) repeats the one-task checks on a kernel built from [unmodified upstream source](docs/decisions/0017-source-kernel.md). [M4.2](docs/verification/M4.2.md) runs two clients and the read service in separate VMs through a [trusted host relay](docs/decisions/0018-observed-relay.md). [M5](docs/milestones/M5.md) will compare the shared-core layout.

Can another developer [reuse the read service](docs/milestones/M6.md)? Can an independent check catch a [misconnected broker](docs/milestones/M7.md) when both components pass their own tests? The proposed [converter experiment](docs/milestones/M9.md) brings these questions together. We would first convert a document successfully, then substitute hostile code and test what it can read, where it can reply and how the system recovers.

Later milestones examine physical partitions, a service spanning cores, dynamic pools and [independent deployment](docs/milestones/M15.md). The [verification matrix](docs/verification/placement.md) shows the evidence for each milestone. We can study a protocol under explicit assumptions while a dependency remains unproved.

A reproducible counterexample is a useful result. See the [research method](docs/ROADMAP.md#research-method) for how we compare existing work, repeat experiments and identify improvements to offer upstream.

## How to read a guarantee

A proof applies to a specific property under stated conditions. For a pre-built service we would also need to connect the reviewed implementation to the binary you install. See [component evidence](docs/verification/README.md#evidence-for-a-pre-built-component) and the [guest runtime proposal](docs/architecture/guest-runtime.md).

[Engineering guide](docs/README.md) · [Vision](docs/VISION.md) · [Architecture](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Current status](docs/STATUS.md)

[Contributing](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md) · [Source and licensing review](docs/research/provenance.md)

## Licensing

Copyright © 2026 Kuzelan contributors. Each licence covers the material listed below.

| Material | Licence |
| --- | --- |
| Original software, configuration, tests, tools and independent Verus proofs | [BSD-2-Clause](LICENSE) |
| Original documentation, including this README and other Markdown files | [CC BY 4.0](LICENSES/CC-BY-4.0.txt) |
| Isabelle audit session in `experiments/m2.7-kernel-proofs/replay/audit/`, including its [theory](experiments/m2.7-kernel-proofs/replay/audit/KuzelanAudit.thy) and [session definition](experiments/m2.7-kernel-proofs/replay/audit/ROOT) | [GPL-2.0-only](LICENSES/GPL-2.0-only.txt) |

[REUSE.toml](REUSE.toml) maps files to their SPDX identifiers. The [third-party inventory](THIRD_PARTY.md) covers external inputs and their separate terms. The first planned distribution contains source and build instructions only. Read the [contribution terms](CONTRIBUTING.md#licensing-and-sign-off) before submitting work.

## Read and maintain the documentation

Open this checkout as an Obsidian vault or browse the [engineering guide](docs/README.md) in GitHub. The [writing guide](docs/CONTRIBUTING.md) covers tags, templates and what to update with code. Run `python3 -B tools/documentation/check_docs.py --base HEAD` to check working changes. Omit `--base HEAD` for a source export without Git history. The checker needs only Python 3.10+ and Git.

## Run locally

Use `./kuzelan EXPERIMENT ACTION` from the repository root. The [command](kuzelan) needs only Python 3.10+ to list experiments. Each [experiment directory](experiments/README.md) contains its own `run.py`, prerequisites and checks. Use the milestone number as written, including the dot in `m2.6` and `m2.7`.

```sh
./kuzelan --help
./kuzelan m3 --help
```

For M1 use native Apple Silicon macOS or x86-64 Linux, rustup with its proxies on PATH, a system linker, curl and unzip. Only M1 setup needs network access. It installs Rust 1.100.1 with Clippy and rustfmt under `.tools` and checks the SHA-256 of the [Verus release](https://github.com/verus-lang/verus/releases/tag/release/0.2026.12.13.c2ee748) before extraction. This release bundles Z3 4.16.0. Do not disable OS security settings. No Cargo dependencies.

```sh
./kuzelan m1 setup
./kuzelan m1 demo
./kuzelan m1 all
```

The [expected output](experiments/m1-verified-read/demo.expected) includes these cases.

```text
A reads key 0 -> Value(11)
B reads key 0 -> Value(22)
A claims B -> Denied
```

Try `./kuzelan m1 negative-control`. In a disposable copy the read returns 22 to A. The test and the proof must both detect the mistake. An unrelated compiler failure cannot pass this check.

| Command | Gate |
| --- | --- |
| `./kuzelan m1 check` | Format, Clippy with warnings denied, frozen build and five named tests. Cargo's frozen mode locks dependencies and runs offline. |
| `./kuzelan m1 prove` | Verify [core.rs](experiments/m1-verified-read/src/core.rs) in full with `--no-cheating`. Check exact counts and per-function SMT results. |
| `./kuzelan m1 demo` | Build and run the fixed cases. Compare exact stdout to [demo.expected](experiments/m1-verified-read/demo.expected) and reject a tenant argument. |
| `./kuzelan m1 negative-control` | Swap the row index in a temporary source copy. Require a successful build, the specific 22 versus 11 failure and only the read postcondition failure. |
| `./kuzelan m1 all` | Run check, prove and demo, then the control, check the source digest and repeat all positive gates on the original. Any missing or unexpected result fails the gate. |

Each command prints exits and a source digest covering paths, executable bits and file contents, including untracked additions. Root Git, tool, evidence, build and vault state directories (`.git`, `.tools`, `.evidence`, `target`, `.obsidian`, `.trash`) and Finder metadata are excluded. Every documentation note remains in scope. Keep generated logs in .evidence. To check a clean revision, export it with `git archive HEAD` into an empty directory, then run setup and all there.

## Boot the M2 task

Use native Apple Silicon with QEMU 11.1.3 or Ubuntu 24.04 x86-64 with QEMU 8.2.2. See the [boot recipe](docs/experiments/rust-boot.md) for prerequisites and the [coverage record](docs/verification/M2.md) for the exact tested configuration.

```sh
./kuzelan m2 setup
./kuzelan m2 run
```

Watch the terminal for the **KUZELAN OS** banner and `KUZELAN:M2:RUST:HEARTBEAT 1`, then 2, 3 and so on. The Rust task prints these inside QEMU. Press **Ctrl+C** to stop. The serial console is read-only.

Use `./kuzelan m2 demo` for the five-second startup check. Its quiet image prints `KUZELAN:M2:RUST:READY` once. The launcher stops QEMU and displays the captured trace. Run `./kuzelan m2 all` to test the observer and live console, reject a control image and check that a clean rebuild matches the original. Local acceptance traces and reports go under `.evidence/m2/`. M2 does not run the M1 service.

## Check the M2.5 architecture decision

After M2 setup run `./kuzelan m2.5 check`. It inspects the pinned SDK and boots three disposable copies. The test requires identical serial bytes across all three boots, a different image hash for the priority change and a matching clean rebuild. See the [verification review](docs/milestones/M2.5.md) and [decision for M3](docs/decisions/0003-verification-architecture.md).

## Compare classic seL4 in M2.6

After M2 setup, start a trusted local Docker daemon. Run `./kuzelan m2.6 setup` once, then `./kuzelan m2.6 demo` to see the separate capDL loader and Rust child. Run `./kuzelan m2.6 all` for the real control, clean rebuild, Pi 4B kernel build and Microkit cost comparison. The Pi build must reproduce the C and configuration header digests pinned by M2.7. Read the [evidence](docs/verification/M2.6.md) and [decision](docs/decisions/0004-classic-comparison.md). Neither QEMU image has a matching system proof.

## Boot the Pi reference kernel in E1

Run `./kuzelan e1 check` for offline tests. On Apple Silicon with the [E1 prerequisites](experiments/e1-pi-boot/README.md#reproduce), run `./kuzelan e1 setup-8g` and `./kuzelan e1 memory`. The [root memory experiment](experiments/e1-pi-boot/README.md#root-task-memory) shows how moving the same 4 KiB user image raises ordinary memory available for allocation from 7.83 to 943.83 MiB. It also tests larger layouts.

## Replay ARM64 kernel proofs in M2.7

The [Kuzelan AWS replay](docs/verification/M2.7.md#current-worker-attempt) passed all 14 sessions, including the [six-fact audit](docs/verification/M2-followup.md#proof-records). The result covers the 12-thread Linux proof profile. A full four-thread local replay remains open. The reader requires [libzstd](experiments/m2.7-kernel-proofs/README.md#check-the-tools). After `./kuzelan m2.6 setup`, run `./kuzelan m2.7 setup` to prepare the local Isabelle environment. Run `./kuzelan m2.7 probe` for five HOL controls or `./kuzelan m2.7 all` for the resource-intensive classic BCM2711 replay. Review the resulting directory with `python3 -B tools/verification/review_m27.py DIRECTORY` and follow the [independent checks and limitations](docs/verification/M2.7.md#reproduce).

If your machine lacks the memory or time for this replay, an [optional AWS worker](docs/verification/aws.md) can run Isabelle on a disposable Linux host. Run `./kuzelan m2.7 aws test` offline to exercise the controller. A live launch requires a dedicated account, an explicit spending limit and a separate [review of the returned evidence](docs/verification/aws.md#review-and-recovery). The classic Pi kernel remains the proof target.

## Inspect permissions and test enforcement in M3

After `./kuzelan m1 setup` and `./kuzelan m2 setup` run `./kuzelan m3 all`. The [primary experiment](experiments/m3-permissions/README.md) runs the unit tests, debug regression, three-boot restricted v3 comparison and live permission trials. It derives a local kernel image from the pinned SDK and keeps the original kernel as a control. See [M3.6–M3.9](docs/verification/M3-review.md) for the current hashes and proof limits.

- `./kuzelan m3 inspect` reproduces the [original debug rejection](docs/verification/M3.md) and returns 2.
- `./kuzelan m3 grant` reproduces [M3.3](docs/verification/M3-grant.md). Expect PASS → REJECT → PASS. Both clean boots must pass inspection and proof. The middle boot must expose extra send in task slot 1. Follow the [M3.4 procedure](docs/verification/M3-reproduction.md#reproduce) to check the traces and challenge a missing observation.
- `./kuzelan m3 enforce` repeats the [live trials](docs/verification/M3-enforcement.md). Check direct memory accesses, the empty slot, the signal result, processor traps and debug authority in disposable VMs.
- `./kuzelan m3 single` runs just the [clean v3 baseline](docs/verification/M3-single.md), including the handover proof and controls.

For historical comparison, `./kuzelan m3 compare` runs the v2 tests, inspection and [scheduler-dependent proof](docs/verification/M3-scheduling.md). The original `./kuzelan m3 release` and `./kuzelan m3 prove` commands still target v2.

## Reproduce the M4 experiments

- [M4.0](experiments/m4.0-platform/README.md) builds upstream seL4 at `8ba0f98` and retains two historical controls. After M1, M2 and M4.0 setup, run `./kuzelan m4.0 all` to reproduce the four build cases and the one-task QEMU checks. Review [the upstream rerun checklist](docs/decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge).
- [M4.1](experiments/m4.1-callers/README.md) models two callers sharing a service. After M1 setup, run `./kuzelan m4.1 all` for the verified Rust transitions and reply traces in both orders. The model assumes intact port bindings.
- [M4.2](experiments/m4.2-enforcement/README.md) checks every two-byte request against the service policy. After M1 and M2 setup, run `./kuzelan m4.2 build` for the CI check. For three live guests, run `./kuzelan m4.0 all` followed by `./kuzelan m4.2 all`.
- [M4.3](docs/verification/M4.3.md) exchanges the host's A and B port assignments while keeping the same requests and guest images. After `./kuzelan m4.0 all`, run `./kuzelan m4.2 misbind` to observe the two wrong connections and the restored baseline.

## What the proof covers

The [M1 specification](docs/milestones/M1.md) defines a single immutable read. Verus checks that the [executable function](experiments/m1-verified-read/src/core.rs) implements the policy and that changing the other tenant's row cannot affect the result. The fixture supplies identity and grants. The proof does not establish authentication or isolation of hostile native code.

See the [verification record](docs/verification/M1.md) for the precise claim, trust assumptions, negative control and limits. The [host-first decision](docs/decisions/0001-host-proof.md) explains why the [boot experiment](docs/milestones/M2.md) treats kernel startup and proof coverage separately.

Read the [engineering conventions](AGENTS.md) and [project charter](docs/VISION.md) before contributing.
