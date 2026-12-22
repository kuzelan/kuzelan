---
title: Source and licensing review
type: research
status: partial
tags: [documentation, testing, security]
milestones: [K0]
---

# Source and licensing review

The maintainer confirmed authorship of the original work migrated from the private predecessor and authorised its use in Kuzelan under the [project licences](../../README.md#licensing). That confirmation covers the maintainer's work only. Third-party material retains its applicable terms. [Decision 0008](../decisions/0008-licensing.md) describes the boundaries.

The intended first distribution contains source, documentation and build instructions. The [K0 review](../STATUS.md#licensing-and-k0-review) found no source or notice blocker in the reviewed snapshot. The maintainer [approved the initial local commit](../milestones/K0.md#acceptance-record) on 21 December 2026. Repeat the [source release check](#source-release-check) on the actual package before publication. Publication and opening external code contributions are separate decisions.

## Review scope

Consult the [third-party inventory](../../THIRD_PARTY.md) alongside the [SPDX assignments](../../REUSE.toml).

| Input | Source and role | Review before distribution |
| --- | --- | --- |
| Host read, tests and proof | [Rust source](../../experiments/m1-verified-read/src/core.rs) and [locked workspace](../../Cargo.lock) with no external Cargo packages | Check the BSD-2-Clause software and CC BY 4.0 documentation assignments against the final files. |
| Proof and build tools | [Rust pin](../../rust-toolchain.toml), [Verus and bundled Z3](../../experiments/m1-verified-read/run.py), QEMU | External executables. Record the exact distribution and terms if ever shipped. |
| Microkit | [Release and notices](boot-paths.md#dependency-review) and [SDK hashes](../../experiments/m2-microkit-boot/run.py) | Inspect runtime linkage, headers and linker script before shipping an image. Review kernel obligations separately. |
| Classic boot | [Seven upstream inputs](../../experiments/m2.6-classic-boot/sources.json) and [builder recipe](../../experiments/m2.6-classic-boot/Dockerfile) | Review seL4, capDL, musllibc, seL4_libs, seL4_tools, sel4runtime and util_libs notices at the pinned revisions. Check any adapted examples and pyfdt separately. |
| Kernel replay | [Isabelle, Poly/ML, l4v](../../experiments/m2.7-kernel-proofs/run.py), [generator](../../experiments/m2.7-kernel-proofs/replay/generate.sh) and [audit theory](../../experiments/m2.7-kernel-proofs/replay/audit/KuzelanAudit.thy) | Keep the GPL-2.0-only session distinct from the BSD-2-Clause launcher. Review redistribution of generated theories, source bundles and prover heaps independently. |
| Optional remote proof worker | [Controller](../../tools/aws/m27_aws.py), [bootstrap](../../tools/aws/m27_bootstrap.sh) and [worker](../../experiments/m2.7-kernel-proofs/replay/remote_worker.py) | Include reusable code and synthetic fixtures only. Exclude account files, ledgers, launch records, evidence and credentials. Check the uploaded source list separately. |
| Community and branding | [Organisation handbook](https://github.com/kuzelan/.github) | Keep identity assets and code licensing decisions distinct. |

No SDK, upstream source archives, installed toolchain, generated kernel, raw proof archive or private account configuration belongs in the source distribution. Setup fetches third-party inputs separately. Confirm the current terms at source before release. Retain relevant notices and provenance when importing any further material.

## Archive inspection

The local review found a `COPYRIGHT` file in the pinned musllibc archive, a `LICENSES/` directory in capDL and both `LICENSE.md` and `LICENSES/` in the other five classic archives and the Microkit SDK. Multiple licences appear in these directories. Determine which files enter each deliverable, including generated code and linked runtime components. This inspection identifies where to start a review. It does not establish distribution rights.

## Source release check

1. Review the actual file list, including new files, for imported or adapted material. Trace each exception to its original file and revision. Preserve required attribution, changes and licence notices. Check diagnostic strings and examples as well as source code.
2. Run `reuse lint` from the repository root using the [REUSE tool](https://reuse.software/). Check the three licence texts, [Cargo metadata](../../Cargo.toml), [documentation notice](../LICENSE) and audit scope against the [decision](../decisions/0008-licensing.md). A successful lint checks metadata coverage. It cannot establish authorship or clear a binary release.
3. Reproduce the [local checks](../STATUS.md#reproduce) from the candidate. Verify that caches, generated outputs, credentials and private review material are absent from the proposed source package. Record unresolved findings before sign-off.
4. Apply the [contribution policy](../../CONTRIBUTING.md#licensing-and-sign-off) to external submissions when they open. Review new dependencies and any future binary release separately.

## Migration boundary

The original host implementation and test cases are retained. The package, serial identifiers, domains, Docker image tags and local audit session have new names. Regenerate binary hashes and compare proof inputs rather than relabelling old logs. The [replay policy](../verification/README.md#kernel-replay-policy) applies even when only a proof harness has changed. The private predecessor and its raw records remain separate.
