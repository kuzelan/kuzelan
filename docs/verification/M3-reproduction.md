---
title: M3.4 · Independent reproduction of the v3 permission check
type: verification
status: complete
tags: [capabilities, isolation, sel4, testing]
milestones: [M3]
---

# M3.4 · Independent reproduction of the v3 permission check

21 December 2026 · [Milestone](../milestones/M3.md#acceptance-criteria) · [V3 baseline](../decisions/0015-v3-baseline.md) · [Threat model](../security/THREAT-MODEL.md) · [Matrix](placement.md#m3-evidence-by-configuration)

**Tested · independently reproduced on the same host.** A separate review agent rebuilt all three [M3.3 guests](M3-grant.md#result) from a source export. All reached the same wait. Only the middle task had permission to send. Withholding one required reading left the result unknown, even with the extra right visible in the decoded table.

**Current replay.** The original results below predate the platform review. For a new run use the [restricted v3 image and proof identities](M3-review.md#reproduce). The original SDK kernel remains a rejected control for direct processor permissions.

## Reproduce

The reviewer used the 193-file working tree on `fee0909710a1` before this documentation update. Its [source digest](../../experiments/m1-verified-read/run.py) was `89203e75d869c3a254861f39143cf612fe704f35c1cfd5b3ca7f71c9bd59f77b`. The base commit alone lacks M3. The recipe below uses the current command paths. For the original record use the original export and its root launchers. Export the working sources from the repository root, including new files. Start without Git metadata, previous results or build outputs.

```sh
out=$(mktemp -d) || exit 1
python3 -B - "$out" <<'PY'
import runpy, shutil, sys
from pathlib import Path

out = Path(sys.argv[1])
project = runpy.run_path("experiments/m1-verified-read/run.py")
project["digest"]()
for path in project["sources"]():
    (out / path).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, out / path)
PY
cd "$out" || exit 1
python3 -B -c 'import runpy; runpy.run_path("experiments/m1-verified-read/run.py")["digest"]()'
./kuzelan m1 setup
./kuzelan m2 setup
./kuzelan m3 grant
```

Require matching source digests before and after copying. Follow the [host prerequisites](../../README.md#run-locally) and [QEMU setup](../../README.md#boot-the-m2-task). The reviewer reused the existing pinned `.tools` directory in place of the two setup commands. The [release target](M3-release.md#reproduce) and [v3 tools](M3-single.md#reproduce) were unchanged. Apple Silicon ran QEMU 11.1.3 TCG, one Cortex-A53 vCPU, Microkit 2.4.0 release and seL4 17.0.0 AArch64 MCS. The privileged host observer read guest state through the debugger.

The whole-tree digest includes documentation. For this historical snapshot, check all 41 paths and SHA-256 values in each record’s `sources` against the export. The SHA-256 of `json.dumps(sources, sort_keys=True, separators=(",", ":")).encode()` was `b1f5ad39cb11c5d9a7e31ac795f3de9d71bb4c564eacde1fe3556a8264f142fb`. Separately compare the SDK, kernel, configuration, QEMU, command, build and [image identities](M3-grant.md#result). Keep the raw records private. [M3.5](M3-enforcement.md#inputs-and-identity) extended the launcher and observer. The [current input digests](M3-review.md#reproduce) supersede both inventories. The plan is unchanged. The new kernel and proof have different identities.

## Observations

`./kuzelan m3 grant` exited 0. In the new directory printed by the command, check the ordered filenames and SHA-256 of each file against `grant.json`. Independently compare the following readings with the [full loader, plan, contract, task and proof digests](M3-grant.md#result). All matched. Hashes below are prefixes.

| Record | Loader | Plan from trace | Copy mask | Slot 1 low word | Policy result | Clean proof |
| --- | --- | --- | --- | --- | --- | --- |
| `single.json` | `ca6ad84b201d` | `381ed8ab2cf0` | 2 | `0x3400008060259800` | PASS · receive | Replayed |
| `extra.json` | `e357090546d9` | `b934d9d73d72` | 3 | `0x3600008060259800` | REJECT · receive and send | Inapplicable |
| `restored.json` | `ca6ad84b201d` | `381ed8ab2cf0` | 2 | `0x3400008060259800` | PASS · receive | Replayed |

1. **Trace.** Pack the count 24 and the 24 eleven-word rows in `live.trace` as little-endian unsigned 64-bit words. Zero-pad to 4096 bytes. Only byte `0x730` changed in the middle plan, the rights mask in call 21. The restored page matched the first byte for byte.
2. **Holder.** At `before`, boot slot 264 identifies the prepared task table. At `landing`, `entry` and `wait`, follow user TCB `0xbfc07400` through `user.slots["0"]` to that table at `0x60259000` with 58 guard bits and radix 6. Its only occupied slot was 1 at `0x60259020`. Boot slot 265 retained send throughout in a separate table.
3. **Rights.** At all four stops compare the decoded slot with the second physical read in `slot_words`. The high word (badge) was zero. For low word `w`, `w >> 59` was 6 and `(w & ((1 << 57) - 1)) - (1 << 39)` was the same notification at `0x60259800`. Bit 58 (receive) stayed set. Bit 57 (send) was set only in the middle run.
4. **Behaviour and proof.** The task data page digest changed from the expected initial marker to the completed marker on every boot. The task issued receive on slot 1 at `0x400370` and was the sole waiter with saved PC `0x400374` while idle ran. Both clean [proof records](M3-single.md#m32p--proof-and-limits) matched, including ten verified functions, nine rejected changes and a clean replay. The middle record had `proof: null`.

## Missing observation control

In a separate process in the export, remove just the second physical reading at entry on the middle boot. Leave the decoded slot, guest and contract intact. This exercises the [actual inspection](../../experiments/m3-permissions/single_observer.py) before the launcher writes any records. Editing a saved file tests a different boundary.

```sh
python3 -B - <<'PY'
import runpy, sys

sys.path.insert(0, "experiments/m3-permissions")
import single_observer

capture = single_observer.capture
count = 0

def omit_sample(*args):
    global count
    live = capture(*args)
    count += 1
    if count == 2:
        print("Withheld entry slot words", live["entry"].pop("slot_words"), flush=True)
    return live

single_observer.capture = omit_sample
sys.argv = ["experiments/m3-permissions/run.py", "grant"]
runpy.run_path("experiments/m3-permissions/run.py", run_name="__main__")
PY
```

Require the injection message with `(3891110629416998912, 0)`, exit **1**, `M3 check failed: incomplete handover evidence. No acceptance.` and no new result directory. The [contract](../../experiments/m3-permissions/contract-v3.json) classifies incomplete evidence as **unknown**. Without that read the observer cannot cross-check the slot at entry. Neither PASS nor a measured REJECT is justified. The regular [controls](../../experiments/m3-permissions/test_grant.py) also withhold the wait snapshot.

## Review and limits

For a second three-boot run the reviewer retained each temporary `loader.img` in memory around [capture](../../experiments/m3-permissions/single_observer.py). The bytes stayed unchanged during each inspection. Only loader byte `0x24a7c0` differed between the first and middle images (2 → 3). The restored image matched the first byte for byte. Replacing bytes 8–15 in the final page with the reversed bytes of `KUZEBOOT` or `KUZEDONE` reproduced the observed data page hashes.

For the omission test the independent reviewer checked the intact middle capture first and delivered a copy with the reading removed. The lead repeated the omission above in another clean export and ran `./kuzelan m3 all` in the working tree. Both omissions stopped acceptance. For both sets of results, the lead decoded the raw slot words and regenerated the clean Verus inputs from the live traces. Their digests matched the [v3 proof input](M3-single.md#reproduce). The primary gate passed 40 tests, the original debug rejection and all 18 grant controls.

The reviewer and lead used the same host, tools and observer. Reproduction on another machine remains open. The address layout and [v3 assumptions](M3-single.md#m32p--proof-and-limits) still apply. File hashes check consistency. They cannot establish freshness or host integrity. A changed input, missing sample or inconsistent restoration blocks this result for that run. No new theorem or kernel coverage follows. Restoration used a new boot. No task attempted to signal. [M3.5](M3-enforcement.md) subsequently tested enforcement on separate disposable guests.
