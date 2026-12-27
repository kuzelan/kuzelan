# M6 · Reuse the read service

Can another application use the accepted [M5.1 read service](../m5.1-read/README.md) without changing it? Start with the [service contract](../../docs/architecture/read-service.md). The [plan](../../docs/verification/M6-plan.md) lists every gate and what would refute it.

## M6.1 · Check the contract

[`contract.json`](contract.json) is written by hand. It lists every capability slot that A, B and the service may hold, and the only component that may map the store page.

Run from the repository root:

```sh
./kuzelan m6 check
```

This works offline. It compares the pinned source digests and tests the comparison on seeded changes.

The live check needs [M1 and M2 setup](../../README.md#run-locally), Docker and QEMU on Apple Silicon. Replace the record names with the directories each command prints:

```sh
env -u PYTHONPATH ./kuzelan m4.0 setup
env -u PYTHONPATH ./kuzelan m4.0 all
env -u PYTHONPATH ./kuzelan m5.1 all --m40 .evidence/m40-build/FRESH
env -u PYTHONPATH ./kuzelan m6 contract --record .evidence/m51-read/FRESH
```

It boots four images from the M5.1 record and stops each one before any component runs. It then reads the capability tables and page mappings from kernel memory and compares them with the contract.

| Image | Expected result |
| --- | --- |
| Clean and restored | No difference |
| Extra notification right | Rejected. The output names A, the slot, the object and the right. |
| Store page mapped into A | Rejected. The output names A and the address. |

Any other difference, a failed boot or a changed input fails the run. Results go to a new private directory under `.evidence/m61-contract/`.

A pass means the installed rights match the file at that one stop. It does not show that the prose contract is complete, and it does not prove the service, the kernel or the debugger that reads the memory. See the [verification record](../../docs/verification/M6.1.md).

## M6.2 · Rebuild the service

Can someone else build the same service from source? Start with the prerequisites for [M1](../../README.md#run-locally) and [M2](../../docs/experiments/rust-boot.md#reproduce) on Apple Silicon or x86-64 Linux. The [CI job](../../.github/workflows/m1.yml) is the Linux recipe. From an empty checkout, with network access for the first two commands:

```sh
./kuzelan m1 setup
./kuzelan m2 setup
./kuzelan m6 rebuild
./kuzelan m1 all
```

`m2 setup` also requires the pinned QEMU version, although the rebuild does not use it.

`rebuild` prints the compiler version and the SDK and source digests, compiles the service and requires the pinned file for that host and the same loaded bytes on both. The Linux file differs from the accepted one by a linker label that is never loaded.

`m1 all` replays the proof of `read`. It then swaps the two tenants' rows in a copy and requires the proof to fail.

A pass shows that this source produces the tested bytes. It does not show that the compiler is correct, and the proof still covers only `read`. See the [verification record](../../docs/verification/M6.2.md).
