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

## M6.3 · Run the job queue

Does a different application work on the same service with the same rights? A developer who had only the contract and a [small package](queue/PACKAGE.md) wrote a [job queue](queue/APPLICATION.md). Their [source](queue/queue.rs), [system description](queue/queue.system) and [log](queue/LOG.md) are kept as delivered.

This needs Apple Silicon, Xcode's command line tools and the fresh M4.0 and M5.1 records from [M6.1](#m61--check-the-contract). The two records must belong together:

```sh
env -u PYTHONPATH ./kuzelan m6 queue --m40 .evidence/m40-build/FRESH --record .evidence/m51-read/FRESH
```

The command builds two queue programs from one source and combines them with the service file from the M5.1 record. It then:

1. requires every loaded service byte in both boot images, and in the queue image's memory before any program runs
2. runs the unmodified M5 checks and the contract comparison on both
3. requires both installed snapshots to equal the one in the M5.1 record
4. records each request and reply at the service
5. compares each queue's result with a separate calculation from the brief
6. requires the recorded queue image, so another program needs its own record

A should admit 11 jobs and B 22. A's claim to B must be denied. Results go to a new private directory under `.evidence/m63-queue/`.

A pass covers these two images under one schedule. It does not check overlapping calls or requests made after the queue finishes, and it does not prove the queue. See the [verification record](../../docs/verification/M6.3.md).

## M6.4 · Change the stored values

Do both applications see exactly the change that was made, and nothing about the other tenant? This uses the same two records and prerequisites as M6.3:

```sh
env -u PYTHONPATH ./kuzelan m6 fixtures --m40 .evidence/m40-build/FRESH --record .evidence/m51-read/FRESH
```

The table is compiled into the service. The command makes two copies of the accepted service, each with one instruction word changed. It builds three images for each table: the M5.1 clients, the M5.2 client that claims B's cell, and the job queue.

| Table | Expected change |
| --- | --- |
| Original | A0 is 11, B0 is 22, A2 is missing. The queue admits 11 and 22 jobs. |
| A0 is zero | A0 reads as zero. A's queue admits no jobs. |
| B0 is absent | B0 is missing. B's queue uses its default of four jobs. |
| Original again | Same bytes and same results as the first time |

A's claim to B must be denied every time, with the same reply. Results go to a new private directory under `.evidence/m64-fixtures/`. Its `record.json` lists every digest.

A pass covers these tables under one schedule. It does not test response time or a queue whose own limit is denied. See the [verification record](../../docs/verification/M6.4.md).

## M6.5 · Add an unauthorised right

Can the permission check find a wrong connection that every ordinary read misses? This uses the same two records and prerequisites as M6.3:

```sh
env -u PYTHONPATH ./kuzelan m6 binding --m40 .evidence/m40-build/FRESH --record .evidence/m51-read/FRESH
```

The command builds the job queue, an altered copy and the job queue again. In the altered copy A holds a second call capability with B's badge. The pinned image builder refuses to make this, so the command adds a channel with an unused number and then changes one byte of the boot image.

| Image | Expected result |
| --- | --- |
| Clean and restored | No difference, and the same calls and results |
| Altered | The same calls and results as the clean image. The check names A, slot 76, the service, B's badge and the rights, and nothing else. |

Results go to a new private directory under `.evidence/m65-binding/`.

A pass covers this one added capability. See the [verification record](../../docs/verification/M6.5.md).
