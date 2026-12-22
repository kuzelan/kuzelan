# M2.7 · Replay the classic kernel proofs

Can we reproduce the upstream Isabelle/HOL proofs for the single-core BCM2711 kernel C? The [M2.6 Pi build](../m2.6-classic-boot/README.md) supplies the reference hashes for the preprocessed C and configuration header. The [E1 boot](../e1-pi-boot/README.md) and both Arm virt images remain outside this proof.

## Check the tools

Run these offline from the repository root with Python 3.10 or newer and the libzstd 1.x shared library (`libzstd1` on Ubuntu or Homebrew `zstd` on macOS). The database checks use its single-frame decompressor with a fixed output limit. The tests use synthetic records and require no AWS account.

```sh
./kuzelan m2.7 check
./kuzelan m2.7 aws test
```

A passing check means the tools recognised the test cases, including rejected records. Follow the [local replay instructions](../../docs/verification/M2.7.md#reproduce) for Docker, storage and memory requirements. Only `./kuzelan m2.7 all` runs the full local proof.

### Exercise the audit separately

`./kuzelan m2.7 probe` needs just the pinned Isabelle release archive from setup in `.tools/m27/release.tar.gz` and the reader prerequisites above. It checks the archive digest before extraction. Five fresh HOL builds run with `quick_and_dirty=false` and `skip_proofs=false`. Expect exits **0 → 1 → 1 → 1 → 0**.

1. Prove True and invoke the same audit function used in the kernel session.
2. Try to prove False with TrueI. Require rejection at the proof method.
3. Attempt to admit False with `sorry`. Require the batch prover's admission error.
4. Supply an oracle-created fact directly to the audit function. Require its specific skipped-proof error.
5. Rebuild the original theory. Check the restored source and exported True proposition in the session database.

The failed theories are confined to the disposable probe session. Each control has its own source copy, command, log and exit record. A crash, missing command or unrelated error invalidates the check. The full replay repeats these controls before generating the kernel inputs.

## Follow the proof

1. [The launcher](run.py) pins the sources and prover. [Dockerfile](replay/Dockerfile) and [generate.sh](replay/generate.sh) prepare the proof inputs and check them against the reference.
2. [ROOT](replay/audit/ROOT) defines the audit session. [KuzelanAudit.thy](replay/audit/KuzelanAudit.thy) checks the original five facts plus the conditional `init_C_layout.Init_C_non_empty` witness. The witness requires machine and layout premises. It establishes no instance of the machine assumptions or the information-flow premises. The [session checker](replay/gate.py) and [tests](replay/test_gate.py) require well-formed completion records.
3. For a new local replay run `python3 -B tools/verification/review_m27.py DIRECTORY` with the printed directory. Use the [reader](../../tools/verification/review_m27.py) and source snapshot matching the run. It checks both the launcher records and Isabelle's own source entries in the UmmTypes, CKernel, KuzelanAudit and restored KuzelanProbe databases. The two C entries must match the pinned preprocessor input byte for byte. The host's later cpp output remains a dependency.
4. Inspect `audit` in `verified.json`. For each fact compare its name, rendered proposition including premises, text SHA-256 and oracle names with the accepted research claim. The reader requires agreement with the `kuzelan/audit.tsv` export in `KuzelanAudit.db`. It rejects skipped proofs. Other oracles, locale assumptions and axioms require review. The textual digests support comparisons across runs with the same printer. They cannot establish non-vacuity or authenticate a compromised host.

The [optional worker](replay/remote_worker.py) uses the [AWS procedure](../../docs/verification/aws.md). The [six-fact replay](../../docs/verification/M2.7.md#current-worker-attempt) completed all 14 sessions after the original directory move and before the [unified command](../../docs/verification/M2.7.md#command-migration). The [five-fact replay](../../docs/verification/M2.7.md#earlier-aws-replay) retains its own source paths and bundle digest. Keep documentation outside `replay/` because the runner inventories that directory.

[Milestone](../../docs/milestones/M2.7.md) · [Evidence and limits](../../docs/verification/M2.7.md) · [Replay policy](../../docs/verification/README.md#kernel-replay-policy) · [All experiments](../README.md)
