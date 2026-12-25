# M5.1 overlapping calls with reversed completion

This disposable control changes A's delay before its first read, adds a delay
after the service initialises its store, and swaps A/B priorities below the
service. The client request bytes, M1 read source, service policy, endpoint
bindings, kernel and initialiser stay the same. The observer requires both
client syscalls before the first service receipt, then B0's correct return
before A0's. A2 must still return Missing. This is a scheduling variant, not
the baseline M5.1 image.

After building fresh matching M4.0 and M5.1 records in the same checkout and
installing the pinned SDK with `./kuzelan m2 setup`, run from the repository
root:

```sh
env -u PYTHONPATH python3 -B experiments/m5.1-reverse/run.py all \
  --record .evidence/m51-read/FRESH_RECORD \
  --m40 .evidence/m40-build/FRESH_RECORD \
  --output-dir .evidence/m51-reverse/FRESH_RUN
```

The output directory must not already exist. The default overlap helper is
`experiments/m5.1-overlap/run.py`; this control needs that experiment in the
same checkout. `--overlap-source` can select an identical local helper copy
when testing isolated slices. The runner records the helper hash and rejects
an input change. `build` and `observe` can be run separately with the same
arguments for inspection, but `all` performs both. Keep generated records and
loader images private under ignored `.evidence` or another private directory.

The gate builds two byte-identical loaders from the same variant XML and role
ELFs, compares the generated graph to the expected priorities and installed
authority before either boot, and pins the restricted kernel payload. It
checks actual x0–x7 at each client issue, the service's kernel-derived channel
and reply-object TCB, every returned tag/value, the three final buffers and
service trace rows, and unchanged service-store bytes. Any missing stop, wrong
binding, wrong value, changed loader or incomplete restoration fails.

The two added loops intentionally change when callbacks become runnable.
They are neither a timing guarantee nor evidence about arbitrary scheduler
orders. QEMU debugger breakpoints can perturb scheduling. The initialiser,
monitor, compiler, Microkit runtime and kernel implementation remain trusted.
The M1 host proof does not cover this IPC path.

[Verification record](../../docs/verification/M5.1-reverse.md) ·
[M5.1 overlap experiment](../m5.1-overlap/README.md) ·
[M5.1 read experiment](../m5.1-read/README.md)
