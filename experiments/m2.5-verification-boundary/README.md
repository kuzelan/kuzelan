# M2.5 · Can the boot message identify the image?

Two different images can both print `KUZELAN:M2:RUST:READY`. This experiment shows why a boot observation alone cannot tell us which configuration ran.

From the repository root with [M2 prerequisites](../m2-microkit-boot/README.md), run

```sh
./m2 setup
python3 -B experiments/m2.5-verification-boundary/test_image_substitution.py -v
```

[The test](test_image_substitution.py) inspects the SDK profiles and uses the [M2 launcher](../../m2) to boot three disposable builds. It changes the domain priority in a copy of [system.xml](../m2-microkit-boot/system.xml) and restores the original. The task and QEMU command stay fixed.

All three boots must reach READY and produce byte-for-byte identical serial logs. A regression test changes a diagnostic byte or a line ending while keeping READY intact. Both changes must fail the comparison. The middle image must have a different hash, the comparison must reject it, and the restored build must match the first. Look in `.evidence/m25-*/` for the logs and manifests. Comparing local hashes cannot establish which rights the initialiser installed or authenticate a remote machine.

[Milestone](../../docs/milestones/M2.5.md) · [Evidence](../../docs/verification/M2.5.md) · [What M3 needs to inspect](../../docs/milestones/M3.md) · [All experiments](../README.md)
