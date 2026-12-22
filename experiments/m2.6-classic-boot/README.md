# M2.6 · Boot classic seL4 and build a Pi reference

What changes if we assemble the system ourselves? QEMU loads an ELF image containing classic seL4, a capDL loader and one Rust child. A separate build produces Raspberry Pi 4B kernel inputs to compare with [M2.7](../m2.7-kernel-proofs/README.md).

From the repository root with [M2 prerequisites](../../README.md#boot-the-m2-task) and a trusted local Docker daemon, run

```sh
./kuzelan m2 setup
./kuzelan m2.6 setup
./kuzelan m2.6 demo
./kuzelan m2.6 all
```

The child prints `KUZELAN:M26:RUST:READY` after capDL setup. The full run expects the observer to accept, reject the control and accept the restored image. It also compares the SHA-256 digests of the Pi build’s `kernel_all_pp.c` and `gen_config.h` with the [M2.7 pins](../m2.7-kernel-proofs/run.py). It checks that a missing measurement or a one-byte change to either input fails the comparison. Look under `.evidence/m26/` for the builds, serial logs, Microkit comparison and Pi inputs. M2.6 only compiles the Pi kernel. [E1](../e1-pi-boot/README.md) boots it separately on a local 8 GiB QEMU machine. The QEMU image has different hardware and configuration from the proof target.

- [sources.json](sources.json), [Dockerfile](Dockerfile) and [build.sh](build.sh) pin and build the upstream sources. [CMakeLists.txt](CMakeLists.txt) assembles the QEMU system.
- [spec.c](spec.c) requests the initial objects and capabilities. [task.rs](task.rs) and [task.ld](task.ld) define the child and its memory layout.
- [observe.py](observe.py) shares [M2 serial capture](../m2-microkit-boot/serial_observer.py) and checks the classic boot sequence. [test_observe.py](test_observe.py) tests the classifier. [checks.py](checks.py) checks packaging and the kernel profile.

[Launcher](run.py) · [Milestone](../../docs/milestones/M2.6.md) · [Evidence](../../docs/verification/M2.6.md) · [All experiments](../README.md)
