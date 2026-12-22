# M4.0 · Build a provisional seL4 kernel from source

Can we disable native user cache operations and timer exports for the
[M4](../../docs/milestones/M4.md) QEMU experiment without editing a linked kernel?

## Reproduce

Use Python 3, QEMU 11.1.3 and a trusted local Docker daemon. The offline
checks exercise the result classifier with synthetic inputs. Setup reuses
the [M2.6](../m2.6-classic-boot/README.md) source archive and builder.
If either cache entry is missing it runs `./kuzelan m2.6 setup` with network
access. Run that setup explicitly to replace a stale cache or missing image.

```sh
./kuzelan m4.0 check
./kuzelan m4.0 setup
./kuzelan m4.0 build
```

The [runner](run.py) regenerates the device tree for a single Cortex-A53,
virt-8.2, GICv2, 2 GiB, TCG and no NIC. Its digest must match the reviewed
input. Each [build](build.sh) uses a fresh network-disabled container.
The pinned source is [seL4 6afa59f](https://github.com/seL4/seL4/tree/6afa59fbcddffdb7029ab5559c10a0cad5caaa74).
The shared options select AArch64 EL2, MCS and one CPU. All four
`KernelArmExport{PCNT,PTMR,VCNT,VTMR}User` options are off in every case.

## Temporary source change

In two containers only, the build gives the empty disabled
`SCTLR_NATIVE_USER_CACHE_OPS` macro in
[vcpu.h](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/include/arch/arm/armv/armv8-a/64/armv/vcpu.h#L149-L162)
the value zero, the edit proposed by [seL4 PR 1892](https://github.com/seL4/seL4/pull/1892).
This lets the kernel compile when `KernelAArch64UserCacheEnable=OFF`.
The runner checks both header digests and the original source archive.
The shared cache and SDK stay unchanged. No boot offsets are patched.

| Directory | Source | User cache option | Required outcome |
| --- | --- | --- | --- |
| `upstream` | Original | Default on | Build the reference ELF |
| `patched` | Temporary edit | Default on | Same configuration, preprocessed C and ELF as the reference |
| `broken` | Original | Off | Reproduce the two expected GCC errors in `armv_vcpu_boot_init` and `vcpu_disable`, with no ELF |
| `restricted` | Temporary edit | Off | Build the pinned candidate ELF |

Each run creates a fresh private directory under `.evidence/m40-build/`.
Look for `manifest.json` after all four outcomes pass. It records the inputs,
builder image ID, header identities, exit codes and output digests. Keep
the logs and binaries private. A digest mismatch, missing sample, unrelated
build failure or unexpected upstream success blocks acceptance. The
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
to retire the edit and rerun the dependent experiments. Keep the original
failure control tied to this source.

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
