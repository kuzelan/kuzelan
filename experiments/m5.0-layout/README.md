# M5.0 · Generated shared-kernel graph probe

This probe asks whether Microkit 2.4.0 can **generate** a three-domain graph
with two distinct protected-call badges and a store frame mapped only by the
service. It uses the unchanged M2 Rust task in all three domains. The `all`
graph-generation action contains no M1 service, makes no calls and does not
boot a guest. The separate `observe` action boots the restricted image to
inspect installed state. The stock SDK kernel
is an expected **rejected platform control** because user cache operations and
physical timer exports are enabled. No M5 acceptance ID passes here.

Run on the pinned Apple Silicon host after `./kuzelan m2 setup`:

```sh
env -u PYTHONPATH ./kuzelan m5.0 all
```

The runner extracts a fresh release SDK subset from the checked M2 archive,
compiles the unchanged M2 task with Rust 1.100.1, builds the clean system with
Microkit and saves a source and artifact manifest under ignored
`.evidence/m50-layout/`. It checks the XML, task ELF, generated capDL and loader
against the reviewed digests. Its independent [policy comparator](policy.py)
checks the client and service CSpaces, full badges and low-six-bit IDs,
endpoint rights, TCB roots, fault and scheduling bindings, FPU-disabled flags,
store frame references and the monitor's retained TCB controls.

The negative controls generate an extra notification path and a store alias
in A from changed XML, and alter A's badge in a copy of the generated graph.
The comparator must name each mismatch. A final clean build must reproduce
the original bytes. A malformed or missing observation cannot count as a
denial. The generated capDL is still **builder output**. M5.3 requires
independent inspection of installed seL4 state and live prohibited attempts.

For the provisional restricted kernel, first run `./kuzelan m4.0 all` in this
worktree. Pass the directory printed by that run, for example:

```sh
env -u PYTHONPATH ./kuzelan m5.0 restricted --m40 .evidence/m40-build/REPLACE_WITH_FRESH_DIRECTORY
```

The restricted action validates the M4.0 source-build manifest, one-task
control record and exact restricted kernel artifacts. It copies them only into
a fresh SDK extraction, builds the three-domain image, checks its generated
graph and negative controls, and finds the complete source-built kernel load
segment inside the new loader. Its record is under ignored
`.evidence/m50-restricted/`. The M4.0 one-task controls establish the kernel
input; they do not establish three-user startup or live reads. The unchanged
M2 task is still only a stand-in.

Then inspect the exact restricted image and its disposable controls:

```sh
env -u PYTHONPATH ./kuzelan m5.0 observe --record .evidence/m50-restricted/REPLACE_WITH_FRESH_DIRECTORY
```

The observer stops at the packaged initialiser's `start_threads` symbol,
reads the kernel's installed CSpaces, TCBs, scheduling contexts and mappings,
then watches monitor, service, B and A enter. It rechecks each role's CSpace,
VSpace, priority and FPU flag at entry. The changed notification and store-map
images must fail the installed-state comparison; the restored clean image must
pass. Four fresh boots inject an invalid CPtr at each `seL4_TCB_Resume` call,
check the kernel error and compare installed authority after the partial
resume. The debugger controls and source pins are in `observe.py`. The record
is `observe.json` alongside the image. These are local QEMU observations,
not an implementation proof, an arbitrary-schedule proof, a test of failures
before `start_threads`, or a live read. The setup authority retained by the
suspended initialiser and the monitor's TCB rights remain trusted components.

The later [M5 startup campaign](../../docs/verification/M5-startup.md) uses the
M5.1 read image rather than this graph probe. Run its offline model and live
failure replay separately from the repository root:

```sh
env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py check
env -u PYTHONPATH python3 -B experiments/m5.0-layout/startup.py all --record FRESH_M51_RECORD
```

The live command requires a fresh, source-matched M5.1 evidence directory.

The pinned [Microkit builder](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/tool/microkit/src/capdl/builder.rs#L1229-L1276)
creates the endpoint caps. The [runtime](https://github.com/seL4/microkit/blob/b2558a900c036bded0b7c54437fcebbdff96f937/libmicrokit/src/main.c#L156-L189)
uses the low six badge bits. The [pinned capDL initialiser](https://github.com/seL4/rust-sel4/blob/c819c27b076130cba9821c4555f23773e4b0bffd/crates/sel4-capdl-initializer/src/initialize.rs#L83-L112)
sets up CSpaces before `start_threads`; that source reading is a startup
hypothesis, not an executed or image-matched proof. The initialiser can resume
some finished domains before failing on a later resume. The monitor retains
TCB authority. [Decision 0020](../../docs/decisions/0020-m5-shared-kernel.md)
and the [verification note](../../docs/verification/M5.0.md) list the next
gates.

[Experiment index](../README.md) · [M5 milestone](../../docs/milestones/M5.md)
