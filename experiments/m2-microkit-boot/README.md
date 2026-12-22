# M2 · Boot one Rust task with Microkit

Can a Rust task reach its entry point on seL4? QEMU starts a single-core Arm virtual machine. The Microkit loader starts seL4 and its monitor, then the task prints a message over the serial console. The M1 read service stays on the host.

From the repository root with the [supported QEMU version](../../README.md#boot-the-m2-task), run

```sh
./kuzelan m2 setup
./kuzelan m2 demo
./kuzelan m2 all
```

Look for `KUZELAN:M2:RUST:READY` after the monitor starts. The full run checks that replacing READY with CONTROL fails the same observation, then rebuilds the original image. Inspect the traces and hashes under `.evidence/m2/`. For a visible heartbeat use `./kuzelan m2 run` and stop with Ctrl+C. That uses a separate live configuration.

- [task.rs](task.rs) contains the Rust entry point and live mode. [system.xml](system.xml) and [live.xml](live.xml) describe the two images.
- [serial_observer.py](serial_observer.py) bounds the recording and checks startup order. [Observer tests](test_observe.py) and [live tests](test_live.py) exercise failures as well as success.

The marker alone cannot identify an image or show installed permissions. [M2.5](../m2.5-verification-boundary/README.md) demonstrates why.

[Launcher](run.py) · [Milestone](../../docs/milestones/M2.md) · [Boot walkthrough](../../docs/experiments/rust-boot.md) · [Evidence](../../docs/verification/M2.md) · [All experiments](../README.md)
