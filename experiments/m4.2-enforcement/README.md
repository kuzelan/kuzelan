# M4.2 · Enforce the read at the service

Can A learn whether B0 exists by claiming B or appending a grant?
See the [contract](../../docs/milestones/M4.md#acceptance-criteria),
[platform choice](../../docs/decisions/0018-observed-relay.md) and
[verification record](../../docs/verification/M4.2.md).

From the repository root run `./kuzelan m1 setup` once, then
`./kuzelan m4.2 host`. The shorter `./kuzelan m4.2 check` runs Rust tests
only. Inspect `ingress.json` in the printed private evidence directory.
Require exit 0, all contexts and both clean proofs with the three expected
failures between them. A compiler error or unexpected function list fails.

[Ingress](ingress.rs) takes the original length and the first two bytes.
The adapter must preserve the length before bounding the copy. The reply
is one little-endian u64. Zero means malformed length, one Denied, two
Missing and three in the low byte means Value with the u32 in bits 8–39.
Unused high bits must be zero. This checks the service function given its
inputs. The host gate cannot establish the origin of those inputs.

## Rebuild the two runtimes

After M1 and M2 setup, run `./kuzelan m4.2 build` to repeat the CI step.
The runner locates the M3 helpers without a custom `PYTHONPATH`.
It runs the host gate and [builds both roles](roles.py) twice from the same
[entry and service source](service.rs). Require the two pinned 3,584-byte
suffixes and check every trial instruction at its designated site.
These are executable page fragments. Boot and relay evidence is separate.

## Run the three guests

For an independent repeat, use a clean checkout of the revision under review and follow the [M4.0 prerequisites](../m4.0-platform/README.md#repeat-the-single-task-probe). Begin with an empty evidence directory and cached pinned tools.

```sh
env -u PYTHONPATH ./kuzelan m4.2 build
./kuzelan m4.0 all
env -u PYTHONPATH ./kuzelan m4.2 all
```

The live runner selects the newest M4.0 `probe.json`. Match its manifest digest to the fresh build and to `live.m40_manifest_sha256` in the printed `ingress.json`. Compare the runtime hashes with the standalone build. Check 22 trials on each of four images and 23 exchanges for each of the present, absent and restored stores. Compare the service result and both client buffers. Keep raw records private. The debugger sockets are trusted test transport. Follow the [upstream checklist](../../docs/decisions/0017-source-kernel.md#retire-the-patch-after-upstream-merge) for comparisons with the historical patched build.

## Swapped port control

After `./kuzelan m4.0 all`, run `./kuzelan m4.2 misbind` for [M4.3](../../docs/verification/M4.3.md). The command reuses the pinned guests and host proof. It runs the unchanged requests through clean and exchanged port assignments with B0 present and absent, then restores the clean assignment. Inspect both wrong connections, every result and both client buffers in the private record. The clients cannot identify the host binding from the raw replies. The independent host comparison reports the mistake after delivery.
