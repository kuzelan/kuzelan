# M4.0 · Build the restricted kernel from upstream seL4

Can we disable native user cache operations and timer exports for the
[M4](../../docs/milestones/M4.md) QEMU experiment without editing a linked kernel?

## Reproduce

Use Python 3, QEMU 11.1.3 and a trusted local Docker daemon. The offline
checks exercise the result classifier with synthetic inputs. Setup reuses
the [M2.6](../m2.6-classic-boot/README.md) builder and original source for
the historical controls. It runs `./kuzelan m2.6 setup` if either is missing.
It downloads the separate upstream archive into `.tools/m40/` and checks its
SHA-256 before installation. Only setup uses the network.

```sh
./kuzelan m4.0 check
./kuzelan m4.0 setup
./kuzelan m4.0 build
```

The [runner](run.py) regenerates the device tree for a single Cortex-A53,
virt-8.2, GICv2, 2 GiB, TCG and no NIC. Its digest must match the reviewed
input. Each [build](build.sh) uses a fresh network-disabled container and
a checked, unmodified archive. Use AArch64 EL2, MCS and one CPU. All four
`KernelArmExport{PCNT,PTMR,VCNT,VTMR}User` options are off in every case.

## Build matrix

[Upstream 8ba0f98](https://github.com/seL4/seL4/commit/8ba0f98b6fd20a74b8eae9cf8ce9eee3d91c291d)
defines the disabled mask as zero. [Historical 6afa59f](https://github.com/seL4/seL4/commit/6afa59fbcddffdb7029ab5559c10a0cad5caaa74)
leaves it empty. The runner checks the exact header for each revision.

| Directory | Source | User cache option | Required outcome |
| --- | --- | --- | --- |
| `historical` | 6afa59f | Default on | Build the reference ELF |
| `broken` | 6afa59f | Off | Reproduce both GCC errors in `armv_vcpu_boot_init` and `vcpu_disable`, with no ELF |
| `upstream` | 8ba0f98 | Default on | Match the reference configuration and ELF |
| `restricted` | 8ba0f98 | Off | Match the previously patched ELF and build the guest from this case only |

See the [exact preprocessed C comparison](../../docs/verification/M4.0.md#upstream-build-comparison).
A historical archive cannot substitute for the upstream input.

Each run creates a fresh private directory under `.evidence/m40-build/`.
Look for `manifest.json` after all four outcomes pass. It records the inputs,
builder image ID, header identities, exit codes and output digests. Keep
the logs and binaries private. A digest mismatch, missing sample, unrelated
build failure or unexpected success in the historical OFF control blocks acceptance. The
[offline controls](test_build.py) exercise these distinctions.

The builder uses the M2.6 Docker recipe. Package versions can change when
rebuilding it. Investigate any mismatch before reviewing new pins. Trust
the host, local daemon, toolchain and measurement code. Compilation
provides no runtime or proof claim for this kernel. Recheck the exact
loaded payload, grants, startup and effective processor permissions
separately for each guest.

The local GCC 12.2 build reports a kernel LOAD segment with RWX permissions
for both settings. This is a property of the ELF. The actual mappings
and user access still need independent inspection.

Follow [Decision 0017](../../docs/decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge)
to rerun the dependent experiments. The original four-case recipe with
the temporary edit remains reproducible at Kuzelan `c66246a`.

[Experiment index](../README.md) · [M3 evidence](../../docs/verification/M3-review.md)

## Repeat the single-task probe

On the tested Apple Silicon host, run `./kuzelan m1 setup`, `./kuzelan m2 setup` and
`./kuzelan m4.0 setup` once. Then use the following commands from the root.

```sh
./kuzelan m3 all
./kuzelan m3 compare
./kuzelan m4.0 all
```

The first two commands use the historical SDK. The last command runs the
four build controls again, then [packages and inspects](probe_guest.py)
the source-built release guest. It requires three separate grant boots,
both clean handover proofs and 22 fresh enforcement trials. Inspect
`probe.json` beside `manifest.json`. The former binds the latter by
SHA-256 and carries the raw observations, source digests and negative
control names. A build manifest alone gives no guest credit.

See [M4.0 evidence and limitations](../../docs/verification/M4.0.md).
The [pinned layout](candidate.py) is specific to this ELF, compiler and
one user task. Any change needs fresh review before updating pins.
