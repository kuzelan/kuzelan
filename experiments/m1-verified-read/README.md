# M1 · Verify a tenant-bound read

Two callers ask for key 0. Can changing B’s row affect A’s answer? The host program supplies a trusted caller and grant. Verus checks the executable read against a policy and compares two stores that agree on the caller’s row.

From the repository root with the [host prerequisites](../../README.md#run-locally), run

```sh
./kuzelan m1 setup
./kuzelan m1 demo
./kuzelan m1 all
```

A gets `Value(11)`, B gets `Value(22)` and A claiming to be B gets `Denied`. The full check swaps the row in a temporary copy. It must compile, return 22 where 11 was expected and fail the read postcondition. The unchanged original must pass again.

- [src/core.rs](src/core.rs) holds the policy, executable read and Verus proofs. Start here to inspect the guarantee.
- [src/main.rs](src/main.rs) and [src/demo.rs](src/demo.rs) run the examples. [demo.expected](demo.expected) fixes the exact output.
- [src/tests.rs](src/tests.rs) exercises the Rust implementation. [Cargo.toml](Cargo.toml) defines the package in the [root workspace](../../Cargo.toml).

The theorem concerns return values. It assumes caller identity and grant issuance. It says nothing about timing, IPC or deployed code. The QEMU tasks run separately.

[Launcher](run.py) · [Milestone](../../docs/milestones/M1.md) · [Wrong-row walkthrough](../../docs/experiments/wrong-row.md) · [Evidence](../../docs/verification/M1.md) · [All experiments](../README.md)
