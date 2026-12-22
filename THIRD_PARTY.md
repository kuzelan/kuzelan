# Third-party inputs

Kuzelan's [licences](README.md#licensing) cover the project's own contributions. Upstream code, documentation, identifiers and artwork retain their respective terms. The source tree contains build recipes and references to external inputs. Setup obtains the tools and upstream archives separately.

## Source and proof boundaries

- The [Rust workspace](Cargo.lock) contains only Kuzelan. The [host read](experiments/m1-verified-read/src/core.rs) uses Verus specifications during verification. Check the terms of any Rust runtime, standard library, compiler support code or verification libraries included in a future binary.
- The [Microkit task](experiments/m2-microkit-boot/task.rs) calls the provided runtime. The [classic task](experiments/m2.6-classic-boot/task.rs) uses seL4 system calls. The [loader specification](experiments/m2.6-classic-boot/spec.c) describes the capDL objects. The [seL4 licensing policy](https://sel4.systems/Legal/license.html) distinguishes ordinary user-level calls from changes to the kernel and its proofs.
- The [Microkit](experiments/m2-microkit-boot/serial_observer.py) and [classic](experiments/m2.6-classic-boot/observe.py) observers and their tests recognise short diagnostic markers from the boot loaders, seL4, the initialiser and the Microkit monitor. These identify expected upstream output.
- The [Isabelle session](experiments/m2.7-kernel-proofs/replay/audit/ROOT) depends on InfoFlowC. Its [audit](experiments/m2.7-kernel-proofs/replay/audit/KuzelanAudit.thy) imports [InfoFlowC_Image_Toplevel](https://github.com/seL4/l4v/blob/3f1683ca0e020a137c9c9ab3873eaecb0f8fa75f/proof/infoflow/refine/InfoFlowC_Image_Toplevel.thy), marked GPL-2.0-only by Proofcraft Pty Ltd in 2026. Kuzelan applies [GPL-2.0-only](LICENSES/GPL-2.0-only.txt) to that session. The [l4v repository](https://github.com/seL4/l4v/blob/3f1683ca0e020a137c9c9ab3873eaecb0f8fa75f/LICENSE.md) contains other licences as well. Check file headers and metadata when reusing individual theories.
- Upstream manuals and examples have their own terms. For instance, the [Microkit project](https://github.com/seL4/microkit/blob/2.4.0/LICENSE.md) uses [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) for documentation. Retain attribution and applicable share-alike terms for adaptations. A link to a manual does not apply Kuzelan's documentation licence to it.

## Boot and build inputs

The [Microkit launcher](m2) pins [SDK 2.4.0](https://github.com/seL4/microkit/releases/tag/2.4.0). The runtime, interface header and linker script carry BSD-2-Clause notices. The SDK also supplies a kernel, loader, initialiser and monitor. Inspect those components individually for each image.

The [classic manifest](experiments/m2.6-classic-boot/sources.json) fixes seven archives by revision and SHA-256. These notes identify where to check actual inputs. A repository can contain files under several licences.

| Input | Selected terms and review scope |
| --- | --- |
| [seL4](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/LICENSE.md) | Kernel sources generally GPL-2.0-only. User-level syscall headers generally BSD-2-Clause. |
| [capDL](https://github.com/seL4/capdl/tree/55d2ef24aeb6de08f6bfc27ed1942eec54164a62/capdl-loader-app) | The loader entry point, specification header and CMake helper examined use BSD-2-Clause. Review generated specifications separately. |
| [musllibc](https://github.com/seL4/musllibc/blob/b0005f86fecbd6d0257b15363a5b013446914265/COPYRIGHT) | MIT overall. Keep the full copyright file, including component-specific notices. |
| [seL4_libs](https://github.com/seL4/seL4_libs/blob/1239a25c9f9e7e05a7cb1172ab655f0b3bdbba94/LICENSE.md) | Check the linked library files and their BSD-2-Clause and other notices. |
| [seL4_tools](https://github.com/seL4/seL4_tools/tree/6481cc931d18968cd8f93ccce941af01998a6169/elfloader-tool) | AArch64 ELF loader sources include GPL-2.0-only files. Check the loader separately from the development tools. |
| [sel4runtime](https://github.com/seL4/sel4runtime/blob/86489cf6efab9f314964e79468c036e9035394c7/LICENSE.md) | Includes BSD-2-Clause and MIT components. Identify the linked subset. |
| [util_libs](https://github.com/seL4/util_libs/blob/ef49a397b7044fc38b609a99a8c6265a97913b8e/LICENSE.md) | Mixed BSD, MIT and GPL terms. Inspect each linked library and selected source file. |

The [host setup](m1) obtains Rust and Verus with Z3. QEMU provides emulation and a device tree. The [classic](experiments/m2.6-classic-boot/Dockerfile) and [proof](experiments/m2.7-kernel-proofs/replay/Dockerfile) builders use Debian packages and build tools including pyfdt 0.3. [Replay](m27) obtains Isabelle, Poly/ML and l4v. The [evidence reader](tools/verification/review_m27.py) uses the host’s libzstd 1.x shared library to decompress Isabelle source records. The [E1 build recipe](experiments/e1-pi-boot/qemu8.py) also obtains [QEMU 11.1.3](https://download.qemu.org/), Ninja and setuptools separately. It modifies two QEMU source files in a private build. Preserve the original notices and review the applicable GPL terms and corresponding source before distributing any patched emulator. The [verification](.github/workflows/m1.yml) and [manual replay](.github/workflows/m27.yml) workflows reference GitHub Actions and host packages. The [optional AWS replay](docs/verification/aws.md) uses AWS CLI v2 on the controller, a Canonical Ubuntu 24.04 image and [worker packages](tools/aws/m27_bootstrap.sh) including Docker and the AWS SDK for Python. These dependencies remain external to the proposed source distribution.

## Before distributing anything else

For each proposed artefact, trace the actual linked and embedded files, generated code and device trees back to their versions and licences. Include applicable copyright notices, licence texts, disclaimers and modification notices. For distributed GPLv2 binaries, our preferred approach is to supply the complete corresponding source and applicable build and installation scripts alongside them, following [GPLv2 section 3](https://opensource.org/license/gpl-2-0). A revision list alone is insufficient.

Review images, toolchains, builder containers, generated theories, prover heaps and proof archives separately. Keep private logs and local caches out of distributions. This inventory is for source review. A binary release needs its own component list and notice bundle.
