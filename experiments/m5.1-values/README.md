# M5.1 present A2 value controls

The [M5.1 read image](../m5.1-read/README.md) returns `Missing` for A2. This separate control asks whether a present A2 cell containing `0` or `u32::MAX` returns `Value` with that exact number through the same kernel protected-call path. The [verification note](../../docs/verification/M5.1-values.md) records the observed image identities and limits.

The runner requires Apple Silicon, the pinned Microkit 2.4.0 SDK, a completed M5.1 local observation record, and its matching M4.0 restricted-kernel record under ignored `.evidence/`. It checks the original M5.1 source and image identities, changes just the service's initial A2 cell in a temporary source, and compiles new service ELFs. A and B, the M1 read source, initialiser, monitor, XML, and source-built kernel retain their pinned identities. The variant builder compares generated authority and full kernel load bytes before QEMU runs. The observer checks installed authority, the service's physical store bytes, delivered channel and request, kernel reply object, service grant and policy trace, client return registers and result buffers. It rebuilds and boots the original image after both variants. Private images and logs stay under ignored `.evidence/m51-values/`.

From the repository root, first run the offline transform and encoding checks:

```sh
python3 -B experiments/m5.1-values/run.py check
```

For live observation, first run the existing M5.1 gate with a fresh M4.0 record, then pass the completed M5.1 record directory:

```sh
env -u PYTHONPATH ./kuzelan m5.1 all --m40 .evidence/m40-build/REPLACE_WITH_FRESH_DIRECTORY
env -u PYTHONPATH python3 -B experiments/m5.1-values/run.py all --record .evidence/m51-read/REPLACE_WITH_FRESH_DIRECTORY
```

`build --record ...` stops before QEMU and reports no live result. `all` succeeds only when A0 is `Value(11)`, B0 is `Value(22)`, A2 is `Value(0)` or `Value(4294967295)` on its respective image, and the restored original returns A2 `Missing`. A wrong source, image, authority, store byte, call order, reply or absent callback fails. This tests two fixed values on this one QEMU layout. It does not prove the IPC implementation or cover arbitrary stores, startup schedules, cross-switch enforcement, or peer progress.
