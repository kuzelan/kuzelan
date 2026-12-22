---
title: Rust startup signal and missing-marker control
type: experiment
status: complete
tags:
  - boot
  - rust
  - testing
milestones:
  - M2
---

# Rust startup signal and missing-marker control

## Reproduce

From a clean checkout use Python 3.10+, rustup proxies, curl, tar and `qemu-system-aarch64` on PATH. The measured host used native Apple Silicon with Homebrew QEMU 11.1.3. The Linux CI recipe uses Ubuntu 24.04 x86-64 [qemu-system-arm](https://packages.ubuntu.com/noble/qemu-system-arm) with upstream version 8.2.2. The runner rejects other versions. The [setup script](../../experiments/m2-microkit-boot/run.py) checks the SDK archive against the release SHA-256 and provisions Rust 1.100.1, rustfmt and the bare-metal target in `.tools`. Do not disable host security checks.

```sh
./kuzelan m2 setup
./kuzelan m2 demo
./kuzelan m2 all
```

Only setup downloads tools. Demo builds one fresh image. The full gate tests the [observer](../../experiments/m2-microkit-boot/serial_observer.py) and [live console](../../experiments/m2-microkit-boot/test_live.py), then runs three quiet builds in separate temporary directories. Run `./kuzelan m2 negative-control` to repeat the three builds without the other tests. Run `./kuzelan m1 all` separately after [M1 setup](../../README.md#run-locally).

## Watch the task run

After setup, run `./kuzelan m2 run` from the repository root. Keep this terminal open. QEMU sends the serial stream directly to it. Look for the Rust banner and heartbeat after the loader, kernel and monitor messages.

```text
KUZELAN OS
seL4 17.0.0  |  Microkit 2.4.0  |  AArch64
Rust task running. Press Ctrl+C to stop.

KUZELAN:M2:RUST:HEARTBEAT 1
KUZELAN:M2:RUST:HEARTBEAT 2
```

Each new number shows that the task executed again. Expect a line roughly once per second. The number counts iterations. The live image keeps running until you press **Ctrl+C**. A QEMU message about signal 15 is normal during that stop. The launcher waits for QEMU to exit and prints `Kuzelan stopped.` An unexpected emulator exit fails the command.

This is a read-only terminal view with no shell, graphical window or saved transcript. A stalled task may leave the console open with no new lines. Use `./kuzelan m2 demo` for a bounded check with a recorded result. The [live build](../decisions/0002-microkit-boot.md#live-console) uses a separate scheduling configuration and never emits the acceptance marker.

## What counts as startup?

QEMU loads a raw system image at 0x70000000. The loader, kernel and monitor share the first serial port with the task. The emulator monitor is disabled. Its stderr is captured separately. Each observation starts a fresh process with no network adapter or interactive input. The checker looks for these exact stages in order, allowing other diagnostic lines between them.

```text
LDR|INFO: loader for seL4 starting
Bootstrapping kernel
Booting all finished, dropped to user space
MON|INFO: Microkit Monitor started!
KUZELAN:M2:RUST:READY
```

The task line must be unique, newline-terminated and last. Observe the full five-second monotonic window from launch, even after the first marker, to catch conflicts. Each stream is capped at 65,536 bytes. After observation the harness sends SIGTERM and requires exit 0 or termination by that signal within one second. Forced termination or any other status invalidates either marker. The logs are retained.

## Deliberate violation

In a disposable copy only, replace the literal in [Rust init](../../experiments/m2-microkit-boot/task.rs) with `KUZELAN:M2:RUST:CONTROL`. The same checker runs without knowledge of the build variant. It must reject this boot with exit 2, meaning all required predecessor stages and the control line were present but readiness was absent. Missing phases, early exit, timeout without a complete trace, launch failure and output overflow cannot count. The outer gate demands checker exits 0, 2, 0. It also requires distinct control binaries and matching hashes for both clean builds.

Look in the printed `.evidence/m2/` run directory for the manifest, per-build report, raw serial output, stderr and result JSON. The temporary images are discarded. See [observations and limits](../verification/M2.md).
