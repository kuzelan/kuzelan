# E1 · Can the classic Pi reference reach user mode?

**The unchanged reference kernel reached user mode on a local 8 GiB QEMU machine.** The [M2.6 Pi kernel](../m2.6-classic-boot/README.md) uses the [BCM2711 default](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/plat/bcm2711/config.cmake#L23-L36) of 8 GiB. The [stock QEMU Pi 4B](https://www.qemu.org/docs/master/system/arm/raspi.html) has 2 GiB. E1 keeps both results and a separate 2 GiB kernel control. Only the 8 GiB kernel matches the [M2.7 C and configuration inputs](../../docs/verification/M2.7.md#exact-inputs).

## Reproduce

From the repository root, `./kuzelan e1 check` runs offline [controls](test_pi_boot.py) for input drift, debugger responses, address translation, abort evidence, user execution, image layouts and allocation checks. It needs Python only. For live trials use the [M2 prerequisites](../../README.md#boot-the-m2-task), macOS arm64, Rust 1.100.1, QEMU 11.1.3 and a trusted local Docker daemon. The routine Linux M2 runner uses QEMU 8.2.2 and runs only the offline controls for E1.

```sh
./kuzelan m2 setup
./kuzelan m2.6 setup
./kuzelan e1 setup-8g
./kuzelan e1 boot-8g
```

The [launcher](run.py) runs `./kuzelan m2.6 all` before a live check. Use `./kuzelan e1 boot-8g --build DIR` with an existing M2.6 evidence directory to skip that build. The same option works with `./kuzelan e1 all` and `./kuzelan e1 memory`. All three checks remeasure the seL4 revision, builder, Pi record, C, header and ELF.

## Local 8 GiB machine

On Apple Silicon the [build recipe](qemu8.py) uses Xcode command line tools, Homebrew Python 3.13 with wheel, pkg-config, GLib, pixman, dtc and libtool in the default Homebrew prefix. Setup downloads QEMU 11.1.3, Ninja 1.13.0 and setuptools 84.2.1 into `.tools/e1/` and verifies SHA-256 before use. QEMU supplies Meson and its remaining Python build wheels. Each setup uses a new private source and build directory. Configure runs with downloads disabled. The recipe builds only the AArch64 system emulator with TCG and leaves the installed QEMU alone. See `active.json` there for the selected build, hashes and flags. When upgrading from the old launchers, repeat `./kuzelan e1 setup-8g` because the pinned recipe includes the command used in its error message.

The new `raspi4b-8g` class inherits `raspi4b` and selects [revision d03115](https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#raspberry-pi-revision-codes), retaining the same SoC and four CPU model. The CPU sees RAM at `[0, 0xfc000000)` and `[0x100000000, 0x200000000)` with matching offsets in the 8 GiB backing store. This leaves the 64 MiB peripheral window below 4 GiB clear. The kernel reserves further regions. Only the direct loader path is tested. Firmware, device tree boot, GPU and DMA behaviour remain open.

`./kuzelan e1 boot-8g` requires all of the following.

1. The installed Pi and the stock class in the local executable both fault at the same store. The monitor's memory tree must show the two RAM ranges, peripherals and interrupt distributor.
2. Two new 8 GiB machines use exactly the same ELF, loader shim, temporary tables, parking code and user page. Check RAM boundaries and the failed read immediately above 8 GiB. Require the same kernel entry, RAM table, EL2 translation and register samples up to the original faulting store. This time it must complete.
3. Observe return to user mode at `0x400000`, then the instruction effect at `0x400004` with x15 equal to `0x77`. Compare the entire BootInfo page at virtual `0x402000` with physical `0x1fffe3000`. Check its 21 header words, the root CNode’s slot 2 and a zero page at the corresponding low address `0x7ffe3000`. Require both successes to agree and repeat the installed Pi fault.
4. Match every BootInfo untyped descriptor to the installed capability in root CNode slots 20–69. Check that the regions do not overlap and that slot 70 is empty.

**Original boot layout.** This layout gives the initial task 17 normal untyped capabilities covering 8,208,384 bytes (7.83 MiB). The other 33 describe device regions. The [pinned boot code](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/kernel/boot.c) supplies device ranges first and stops handing out capabilities at the configured 50-entry limit. The physical memory map and the memory available for new kernel objects are different measurements. The baseline stops before allocation. [Vary the layout](#root-task-memory) to test larger grants and actual use.

Inspect `.evidence/e1/boot-8g-*/result.json` and `mtree.txt`. A pass records `reference_boot = EL0`. It establishes execution of one user instruction. The [proof boundary](../../docs/verification/M2-followup.md#pi-boot) still applies.

## Root task memory

Run `./kuzelan e1 memory` after setup, or `./kuzelan e1 memory --build DIR` to reuse an M2.6 build. This includes the 8 GiB baseline. **Moving the identical 4 KiB task from physical `0x800000` to `0x43b000` gives it 943.83 MiB of normal untyped memory.** That address immediately follows the kernel’s load segment, including its zero-filled tail. The entry stays at virtual `0x400000`. The original one-page experiment remains available through `./kuzelan e1 boot-8g`.

The kernel splits each free range into aligned power-of-two blocks, largest first at each address. After 33 device descriptors and one 64 KiB reclaimable boot block, only 16 entries remain. The original placement splits a large block at 8 MiB and exhausts the slots by 12 MiB. Placing the task next to the kernel removes the first small block. Ending a larger image at a useful boundary removes several more. The [model](root_memory.py) enumerates 1 through 4,020 contiguous image pages at that start, allowing for the 4,096 root slots, paging structures, image frames and all 50 untypeds. It boots every new maximum.

| Image pages | Exclusive physical end | Normal MiB at entry | Free slots at entry | Physical page written |
| ---: | --- | ---: | ---: | --- |
| 1 | `0x43c000` | 943.83 | 4,026 | `0x3b000000` |
| 5 | `0x440000` | 1,967.81 | 4,022 | `0x40000000` |
| 69 | `0x480000` | 2,991.56 | 3,958 | `0x80000000` |
| 197 | `0x500000` | 3,503.06 | 3,830 | `0xc0000000` |
| 453 | `0x600000` | 3,758.06 | 3,574 | `0xe0000000` |
| 965 | `0x800000` | 3,884.06 | 3,061 | `0xf0000000` |
| 3,013 | `0x1000000` | 3,940.06 | 1,009 | `0xf8000000` |

The extra pages are zero-filled, mapped into the synthetic task and charged one slot each. Totals exclude them and device memory. **For a small loader, consider 197 pages (788 KiB)** if its contents fit. This leaves 3,830 slots and gives the task 3.42 GiB before allocation. The maximum costs 11.77 MiB of image space and leaves 1,009 slots. A single extra page beyond that boundary drops the measured total to 496.06 MiB. Recheck placement when the image changes. A real allocator would need to budget for more capability storage, page tables and other kernel objects.

### What the memory run checks

1. The [shim](boot.rs) reads physical start, end and offset from `0x94000` after the temporary tables. The original arguments must reproduce the baseline observations. For each layout the observer checks the loaded bytes, kernel arguments, BootInfo, image frame caps, every untyped cap and the first free slot. Device caps must remain identical. The predicted ordinary addresses and sizes must match the installed caps.
2. Boot each row again with a [one-thread allocation probe](allocate.rs) in the first page and require the same initial inventory. The task invokes the kernel directly with the pinned classic AArch64 ABI. It creates a 4 KiB frame from the last ordinary untyped, retries the occupied destination and requires `seL4_DeleteFirst`. Check the request, reply and both cap values after each call. Map the page read/write with execute-never requested at the next address after BootInfo. Check the initial zero word, the store of `0x5a17`, the user load and matching virtual and physical reads. This exercises one page in each layout. There is no second user thread or service IPC.
3. Boot the 3,014-page counterexample, then restore the original 8 GiB and stock observations. Missing samples, changed inputs, unexpected replies and incorrect caps fail the run. Inspect `.evidence/e1/memory-*/result.json` under `memory.layouts` for both boots of each row. See [the bound and proof scope](../../docs/verification/M2-followup.md#root-task-memory).

## Stock regression

Run `./kuzelan e1 all` to repeat the original 2 GiB experiment.

**Exit 0 means the blocker and both controls reproduced.** Expect `REFERENCE BOOT BLOCKED`. A timeout, silent serial line, unrelated error or missing measurement cannot satisfy the gate. A change that lets the reference boot also fails this regression and needs review. Inspect `.evidence/e1/all-*/result.json` for tool and source identities, commands, register and memory samples, and hashes. The adjacent directories hold raw loads and the comparison build. Treat the entire directory as private.

### What the stock observer checks

1. QEMU must reject `-m 8G` with its specific 2 GiB diagnostic. Each execution below starts a fresh 2 GiB machine with TCG. Before resuming, the [observer](pi_boot.py) reads back all loaded bytes, including zero-filled kernel memory. It reads the final RAM word at `0x7ffffff8` and requires physical read errors at `0x80000000` and `0x1fffc0000`.
2. The reference must enter the kernel at `0xffc0000000` and reach `init_kernel` at EL2 with the [expected arguments](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/arch/arm/64/head.S#L125-L143). At `init_freemem` the observer reads three installed memory ranges. The last covers `[0x100000000, 0x200000000)`. The [root server allocation](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/kernel/boot.c#L1077-L1114) takes space near the top.
3. At the first store clearing the [128 KiB root CNode](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/kernel/boot.c#L153-L220), the observer walks the kernel's current EL2 tables from `TTBR0_EL2`. Virtual `0x81fffc0000` maps to physical `0x1fffc0000`, beyond the emulated RAM. At vector `0xffc0010200`, require `ESR_EL2=0x96000050` (write, synchronous external abort), `FAR_EL2=0x81fffc0000` and `ELR_EL2=0xffc0000ee8` (the checked store instruction).
4. The comparison adds only `-DRPI4_MEMORY=2048` to a disposable copy of the M2.6 Pi build recipe. Its two memory ranges end at 2 GiB. Require `restore_user_context`, EL0 at `0x400000` with the expected code and BootInfo argument, then EL0 at `0x400004` with register x15 changed from zero to `0x77`.
5. Recheck the reference and repeat it with the same shim, page tables and user page. Require identical observations to step 2 and step 3.

The two builds share the same `gen_config.h`. Comparing their preprocessed C shows only the change in `avail_p_regs`. E1 pins both C inputs and both ELF files separately. The following SHA-256 prefixes identify the observed builds.

| Build | C | Header | ELF | Observed |
| --- | --- | --- | --- | --- |
| M2.6 reference | `30d1987d2a70` | `8a0926cac576` | `a3b6deea8b87` | EL2 abort twice |
| Disposable 2 GiB | `c3a00f43a870` | `8a0926cac576` | `ad8cd9d8ea93` | First EL0 instruction |

## Scope and assumptions

The M2.6 packaged system targets Arm virt. The baseline isolates the classic Pi kernel by loading its ELF segment at `0x200000`, a [small assembly shim](boot.rs) at `0x80000`, temporary tables at `0x90000` and one synthetic user page at `0x800000`. The shim assumes CPU 0 starts at EL3h with translation off. It uses no stack, switches to EL2h, enables translation and branches to the unmodified entry. CPUs 1–3 park separately. Only CPU 0 runs the single-core kernel. There is no DTB argument, Pi firmware, capDL loader, user-space device driver or service workload.

E1 trusts the local host and toolchain, QEMU's machine model and debugger, the shim and the [bounded debugger client](../../tools/verification/qemu_remote.py). The private socket has a 12-second deadline per VM. The observer uses hardware breakpoints and reads, without guest patches or serial output. QEMU reports a 62.5 MHz counter against the [54 MHz platform setting](https://github.com/seL4/seL4/blob/6afa59fbcddffdb7029ab5559c10a0cad5caaa74/src/plat/bcm2711/config.cmake#L48-L57). Timing, continued scheduling, hardware behaviour and binary correspondence remain unverified. The [seL4 verification matrix](https://docs.sel4.systems/projects/sel4/verified-configurations.html) excludes boot. These observations do not extend the kernel C replay. Booting with the matching memory layout leaves the other platform assumptions open.

[All experiments](../README.md) · [M2.6 evidence](../../docs/verification/M2.6.md) · [M2.7 evidence](../../docs/verification/M2.7.md)
