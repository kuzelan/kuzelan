# M5.2 · Adversarial local calls

The historical 14-image run on the pinned Apple Silicon host is recorded in the [local result](../../docs/verification/M5.2.md). A is a raw `seL4_Call` client with one case per image. The current 15-image source adds an in-range absent A2 grant case and a fourth trusted service configuration. `./kuzelan m5.2 check` runs five synthetic observer tests without QEMU. The [case plan](../../docs/verification/M5.2-plan.md) and [integrated local result](../../docs/verification/M5.2.md#integrated-launcher-repeat) distinguish the new run from the historical images.

After `./kuzelan m2 setup` and a fresh `env -u PYTHONPATH ./kuzelan m4.0 all`:

```sh
env -u PYTHONPATH ./kuzelan m5.2 all --m40 .evidence/m40-build/REPLACE_WITH_FRESH_DIRECTORY
```

The command first rebuilds and validates the normal M5.1 image, then pins each variant ELF, generated graph, loader and source-kernel payload. It observes installed authority, both service callback messages, kernel reply objects, service traces and A and B's returned buffers. It accepts either callback arrival order but requires one call and one return per client. For each malformed request, it steps the pinned service callback from entry through return and rejects any divergent instruction or path over 42 instructions. It deliberately corrupts a copied image record and requires the artifact check to reject it. Evidence is written under ignored `.evidence/m52-adversarial/`.

In the 15-image local run, twelve variants returned Denied, including absent A2 with the grant removed. Three raw tag metadata variants returned authorised A0=11 after seL4 normalized their tags before service entry. Two placed endpoint CPtr 75, the invoked cap itself, in A's IPC cap slot. The observer checks that the delivered tag has no cap metadata and all installed CSpaces and VSpaces remain unchanged after the call. It does not sample the receiver's cap-or-badge word or compare a Grant-enabled positive control, so the unchanged authority does not establish the general transfer rule. B returned B0=22 in every image. The compiled malformed callback path took 36 or 42 instructions on these images; this is an operation observation, not a time or scheduler guarantee. The original sender-tag Denied expectation confused sender and receiver metadata. M5.2 acceptance, partial-effect multi-user startup, broader processor enforcement, general transfer analysis, scheduler bounds and independent reproduction remain open.
