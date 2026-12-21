# M2.7 · Replay the classic kernel proofs

Can we reproduce the upstream Isabelle/HOL proofs for the single-core BCM2711 kernel C? The [M2.6 Pi build](../m2.6-classic-boot/README.md) supplies the reference hashes for the preprocessed C and configuration header. Neither QEMU image is the proof target.

## Check the tools

Run these offline from the repository root with Python 3.10 or newer. They use synthetic records and require no AWS account.

```sh
./m27 check
./m27 aws test
```

A passing check means the tools recognised the test cases, including rejected records. To run Isabelle, follow the [local replay instructions](../../docs/verification/M2.7.md#reproduce) for Docker, storage and memory requirements. After setup, `./m27 probe` checks a true, false and restored goal. Only `./m27 all` runs the full local proof.

## Follow the proof

1. [The launcher](../../m27) pins the sources and prover. [Dockerfile](replay/Dockerfile) and [generate.sh](replay/generate.sh) prepare the proof inputs and check them against the reference.
2. [ROOT](replay/audit/ROOT) defines the audit session. [KuzelanAudit.thy](replay/audit/KuzelanAudit.thy) checks five named facts and their dependencies. The [session checker](replay/gate.py) and [tests](replay/test_gate.py) distinguish completed sessions from partial runs.
3. For local output run `python3 -B tools/verification/review_m27.py DIRECTORY` with the printed directory. Use the [reader](../../tools/verification/review_m27.py) and source snapshot matching the run. The reader checks the record under the stated host assumptions.

The [optional worker](replay/remote_worker.py) uses the [AWS procedure](../../docs/verification/aws.md). The reviewed AWS run completed 14 sessions before the directory move. Its source paths and bundle digest are part of that record. Keep documentation outside `replay/` because the runner inventories that directory.

[Milestone](../../docs/milestones/M2.7.md) · [Evidence and limits](../../docs/verification/M2.7.md) · [Replay policy](../../docs/verification/README.md#kernel-replay-policy) · [All experiments](../README.md)
