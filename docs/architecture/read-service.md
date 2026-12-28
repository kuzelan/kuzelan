---
title: Read service contract
type: architecture
status: proposed
tags: [capabilities, isolation, sel4, storage]
milestones: [M1, M5, M6]
---

# Read service contract

[M6 milestone](../milestones/M6.md) · [Why this service](../decisions/0023-reusable-service.md) · [Permission file](../../experiments/m6-reuse/contract.json) · [How it was checked](../verification/M6.1.md) · [Threat model](../security/THREAT-MODEL.md)

This page is for a developer who wants to call the read service from a new application, and for an operator who has to decide whether the result is safe.

## What it does

The service owns a small table with two tenants, A and B, and three keys. A caller asks for one cell and gets one of three answers.

| Status word | Meaning | Value word |
| --- | --- | --- |
| 0 | Denied | 0 |
| 1 | Missing. The caller may read this cell and it is empty. | 0 |
| 2 | Value | The stored `u32`. Zero is a legal value. |

The reply to a denied request never says why, and it is the same whether or not the target exists. Response time is not covered.

## Identity

| Item | Pin |
| --- | --- |
| Linked service | `service.elf`, SHA-256 `80bc72866d094d4ce0d047bc83ffceb6d0c70869b32fb40852542d7966843f28` |
| Service source | [`service.rs`](../../experiments/m5.1-read/service.rs), SHA-256 `c0aaa2ea20f0f5aa27cf50187e81774e7f77482de3beffed1bacdc848a233ef1` |
| Policy source | [`core.rs`](../../experiments/m1-verified-read/src/core.rs), SHA-256 `f76ef68f0e8fb3cbaad567984f0360365c994fb8db8ce1a94e9df523b260ac7b` |
| Fixtures compiled with it | [`demo.rs`](../../experiments/m1-verified-read/src/demo.rs), SHA-256 `5cbd872d8473459f8039e12d3c3b1f9848705b1cf77e0b716ba7cb66fb46cf07`. `core.rs` includes this file, but the linked service uses nothing from it. |
| Runtime | Microkit 2.4.0, `qemu_virt_aarch64`, release configuration, on the [restricted seL4 kernel](../verification/M4.0.md) |
| Compiler | Rust 1.100.1 for `aarch64-unknown-none-softfloat`, on Apple Silicon macOS. A Linux host [produces another file](../verification/M6.2.md#the-one-difference) with the same loaded bytes. |

Any other service ELF is a different component, even if its source looks the same. In the accepted image, every loaded byte of the file is unchanged. The image builder also wrote the protection domain's name, `service`, into memory that the file leaves as zero.

## Calling it

Make a protected procedure call on your channel to the service. The words below are message registers 0 and 1. With the required channel `id="1"`, the call capability is in slot 75.

The SDK provides this call as `microkit_ppcall`, an inline C function. It has no symbol to link to. The Rust client in M6 makes the system call itself. The register layout is in the SDK headers `sel4/sel4_arch/syscalls.h`, `sel4/syscall.h` and `sel4/shared_types_gen.h`. The SDK library also needs the client to define `init` and `notified`, even with notifications off.

| Direction | Label | Words | Content |
| --- | --- | --- | --- |
| Request | `0x4b5` | 1 | Bits 0–7 hold the claimed tenant (A is 0, B is 1). Bits 8–15 hold the key. All higher bits are zero. |
| Reply | `0x4b6` | 2 | Status word, then value word |

A valid reply has this label, exactly two words, no capabilities and one of the three rows in the [status table](#what-it-does). Its value fits in 32 bits. Treat anything else as a broken reply, and do not use its words.

The kernel tells the service which channel was used, and that alone decides who the caller is. The claimed tenant must match the caller. It never grants anything.

| Caller | Service channel | Keys it may read | Table contents |
| --- | --- | --- | --- |
| A | 3 | 0 and 2 | Key 0 is 11, key 1 is 111, key 2 is empty |
| B | 4 | 0 | Key 0 is 22, key 1 is 222, key 2 is empty |

Every other combination of caller, tenant and key is Denied. B asking for its own key 2 is Denied, although that cell is empty. So is a call on any other channel, and a request with the wrong label, the wrong length or a non-zero high bit.

- **Do not attach capabilities.** Without the Grant right, the kernel drops one that resolves and handles the request normally. If the slot number does not resolve, the kernel faults the caller. The request never arrives and the caller does not run again. When the slot number does resolve, the kernel also clears the tag bits that announced the capability. The service never sees them and [does not deny the request](../verification/M5.2.md).
- **Use a call, not a send.** The service processes a plain send and spends time on it, but the answer is lost.

## Limits

- Two callers. Their identities, grants and the table are compiled in. Nothing writes the table after startup. Other data needs a different service ELF with its own identity.
- One request at a time per caller. The kernel queues a second caller while the first is served.
- A call blocks with no timeout. If the service faults or never runs, the caller stays blocked. The monitor does not reply for it.
- Both callers share the service's budget of 1,000 µs in every 10,000 µs. One caller's requests can delay the other. No bound is established for that.
- Microkit allows a call only to a component with a [strictly higher priority](../verification/M5.1-overlap.md), so the service must outrank its callers.
- All three components run with `fpu="false"`. A client's first floating-point or SIMD instruction [faults to the monitor](../verification/M5.3-fp-completion.md), which does not reply, so the client goes no further. The restricted kernel also traps direct [cache and timer](../verification/M5.3-direct.md) instructions.
- A read is a snapshot. It reserves nothing and is not a lease, a counter or a claim on work.
- The service records its first 16 delivered messages for the test observer, including denials. It serves later messages without a record.

## Permissions

| Holder | Must hold | Must not hold | Who can change it |
| --- | --- | --- | --- |
| Service | Receive on its own endpoint, its reply object and its own address space. Of the four running components, it alone maps the store page, at `0x40000000`. | A capability to a client | The image builder and the initialiser. The monitor controls the thread. |
| Each caller | One call capability with send and grant-reply, carrying its own badge. Receive on its own notification, its reply object and its own address space. | Grant, a second call capability, the other caller's badge, a send right to the service's notification, or a mapping of the store page | The same three. A client has no capability that can change its own rights. |
| Grants and table | Compiled into the service | Any input from a request | Whoever builds the service ELF |

The [permission file](../../experiments/m6-reuse/contract.json) lists the exact slots. Any other occupied slot is a violation, even if every read still works. The kernel also holds bindings that a component cannot invoke, such as its fault endpoint and scheduling context. The [M5 installed-state check](../../experiments/m5.0-layout/observe.py) fixes those and the private memory pages.

The initialiser keeps writable aliases of the child images after startup. It, the monitor, the image builder, the kernel and the host running the emulator are trusted.

## What the evidence covers

The **Proved** and **Tested** rows are results. The [claim labels](../verification/README.md#how-to-classify-a-claim) say what each needs. The **Observed** and **Read in source only** rows are notes, not results.

| Evidence | Covers |
| --- | --- |
| **Proved** in Verus | The function `read` in `core.rs` returns the [M1 policy](../milestones/M1.md#contract) result for every table, context and request. This is a source proof. It does not cover the ELF. |
| **Tested** in M5 on this ELF | A0, B0 and A2. Eight denials sent by A. The kernel dropping offered capabilities that resolve. |
| **Tested** in M5 on rebuilt variants | A2 holding [zero and the largest `u32`](../verification/M5.1-values.md). [Four denials](../verification/M5.2.md) with A's grant removed or changed. Each ELF differs from this one in a table row or a grant, so these runs do not test this binary. |
| **Tested** in [M6.1](../verification/M6.1.md) on the accepted M5.1 image | The capability slots of A, B and the service, and which components map the store page, before any of them runs. |
| **Tested** in M6 on edited copies | [A0 holding zero, and B0 absent](../verification/M6.4.md), with the same denial of A's claim to B0. Each copy differs from this ELF in one instruction word. |
| **Tested** in M6 with a second application | [A0, B0, A2 and A's denied claim to B0](../verification/M6.3.md), with the same installed rights. |
| **Tested** in [M6.5](../verification/M6.5.md) on an edited job queue image | A second call capability with B's badge in A is named by the permission check. Ordinary reads do not reveal it. |
| **Tested** on the job queue's image in M6.3 and on every image in M6.4 and M6.5 | Every loaded byte of the service in memory equals its file, before any program runs. For the edited copies, the file is the copy. |
| **Observed** in scratch runs | A capability whose slot does not resolve, a plain send, and denials of B's requests for A's keys 0 and 2 and for its own keys 1, 2 and 3. Denial of one call on another channel. The name written by the image builder. These were review probes, not acceptance runs. |
| **Read in source only** | Denial of the remaining combinations of caller, tenant and key, and of calls on the other unused channels. Rejection of a delivered capability on this image. The monitor not replying after a service fault. |
| **Unverified** | Response time. A caller flooding the service. A service fault with a caller blocked. Cancellation during a call. The compiler, IPC path and kernel as an implementation of any of this. |

The proof is only useful if its inputs are right. The [M1 assumption map](../verification/M5-plan.md#m1-assumptions-on-the-clean-m51-path) names who supplies each one. [The plan](../verification/M6-plan.md#what-each-new-image-must-re-establish) says how a new image rechecks them.

## What the caller must do

1. Declare the channel with `id="1"` and `pp="true"` on your end, and `notify="false"` on both ends. Use service channel 3 for A and 4 for B.
2. Declare a 4 KiB memory region and map it at `0x40000000`, read and write, in the service only. The service fills it at startup.
3. Check that the reply is [valid](#calling-it) before you use its words.
4. Treat Denied, Missing and Value(0) as three different results.
5. Bound the value yourself. Any `u32` can arrive, including 4,294,967,295.
6. Test zero, large and broken replies yourself. The pinned table never returns them.
7. Have the final image inspected. A correct read does not show that the permissions are correct.

The current permission check also accepts only a narrow range of clients, so read this table before you write the system description. Two rows are more than that: Microkit fixes the [order of the priorities](#limits), and M5 tested isolation only with floating point disabled. The rest are limits of the check, not of the service. ELF file names are free.

| Property | Required |
| --- | --- |
| Protection domain names | `A`, `B` and `service` |
| Store region name | `store` |
| Priorities | A is 2, B is 1 and the service is 3 |
| Budget and period | 1,000 µs and 10,000 µs for all three |
| Floating point | `fpu="false"` |
| Client memory | One 4 KiB text page, one 4 KiB data page and the default stack. The runtime already uses about 2,100 bytes of text and 140 bytes of data. |
