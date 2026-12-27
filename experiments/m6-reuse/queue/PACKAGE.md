# Job queue on the read service

You are the developer of a new application. Read [the application brief](APPLICATION.md) first, then [the service contract](../../../docs/architecture/read-service.md). Work only from this directory. If something is missing or unclear, write the question in your log, make the best choice you can and carry on.

| Item | What it is |
| --- | --- |
| `APPLICATION.md` | What to build |
| `docs/read-service.md`, `contract.json` | The service interface, grants, table contents and required permissions |
| `docs/0010-permission-contract.md` | How permission contracts are read |
| `docs/M1.md`, `docs/M5-acceptance-assessment.md` | What has been proved and tested so far |
| `service.elf` | The read service. Do not change it. |
| `sdk/` | Microkit 2.4.0 with the restricted seL4 kernel already in place |

Links inside `docs/` point to a repository you do not have.

## Build recipe

```sh
BOARD="$PWD/sdk/microkit-sdk-2.4.0/board/qemu_virt_aarch64/release"
export RUSTUP_HOME="$PWD/../rust/rustup" CARGO_HOME="$PWD/../rust/cargo" RUSTUP_TOOLCHAIN=1.100.1
rustc --edition 2024 --target aarch64-unknown-none-softfloat -D warnings \
  -C panic=abort -C opt-level=s -C link-arg=-T$BOARD/lib/microkit.ld \
  -L native=$BOARD/lib -l static=microkit SOURCE.rs -o OUTPUT.elf
sdk/microkit-sdk-2.4.0/bin/microkit SYSTEM.xml --board qemu_virt_aarch64 --config release \
  --search-path DIRECTORY_WITH_ELFS -o loader.img -r report.txt --capdl-json capdl.json
```

The release kernel prints nothing. To boot the image:

```sh
qemu-system-aarch64 -machine virt-8.2,virtualization=on,gic-version=2 -cpu cortex-a53 \
  -accel tcg -smp 1 -m 2G -nodefaults -display none -monitor stdio -serial null -nic none \
  -no-reboot -device loader,file=loader.img,addr=0x70000000,cpu-num=0
```
