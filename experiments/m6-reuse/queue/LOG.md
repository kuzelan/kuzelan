# Log

Entries are in the order they happened. Q = question, D = decision, G = guess, F = failure, DOC = remark on the documents, C = contract statement relied on.

## 1. Reading the package

Read in this order: README.md, APPLICATION.md, docs/read-service.md, contract.json, docs/0010-permission-contract.md, docs/M1.md, docs/M5-acceptance-assessment.md. Then the SDK file list.

- SHA-256 of `service.elf` is `80bc7286...843f28`. It matches the contract. (C: "Any other service ELF is a different component".)
- DOC: README says "Work only from this directory", but its build recipe points at `../rust/rustup` and `../rust/cargo`, outside the package. D: used only as the toolchain, through the two environment variables.
- DOC: APPLICATION.md links to `../../docs/architecture/read-service.md`. In the package it is `docs/read-service.md`. README warns only about links inside `docs/`.

## 2. Toolchain

- F1: a four-line `no_std` probe, built as in the README recipe, fails:
  `error[E0463]: can't find crate for core` / `note: the aarch64-unknown-none-softfloat target may not be installed`.
  The toolchain in `../rust/rustup` is rustc 1.100.1 (20ddd0171) with only the `aarch64-apple-darwin` libraries. `../rust/cargo` does not exist.
- DOC: the README recipe therefore cannot work as supplied. It does not say that the target has to be added.
- D: not running `rustup target add`, because it downloads from the web and the web is off limits. Next step is to see whether the machine's own `~/.rustup` holds the same compiler with this target. That directory is not on the off-limits list and says nothing about the service.
- Looked in `~/.rustup/toolchains` (directory listings and `rustc -vV` only). It has the same compiler, rustc 1.100.1 (20ddd0171), but also without the bare-metal target, and no `rust-src`. No other usable copy of `core` found.
- Q1: may the target be downloaded with `rustup target add aarch64-unknown-none-softfloat`? It needs the web, which the task puts off limits. D: do not download without permission. Ask, and meanwhile write everything that does not need the target.
- A1: asked the coordinator. Answer: the missing target was a packaging mistake; the coordinator installs `aarch64-unknown-none-softfloat` for 1.100.1 into `../rust/rustup`. **This is an input the instructions did not name**: the package as delivered could not build anything. Nothing was downloaded by me.
- The manual is a PDF and no PDF reader is installed. Wrote a small standard-library text extractor (`tmp/pdftext.py`). Its output is readable, though some spaces and ligatures are lost.
- The target now shows up in `../rust/rustup/toolchains/*/lib/rustlib`. Carrying on with the README recipe.

## 3. Design, before the first build

Questions the documents did not answer:

- Q2: what goes in the value word when a reply breaks the contract? APPLICATION.md gives only the status, 255. D: 0. The word may be absent (short reply), so an untrusted number should not look like data.
- Q3: what exactly counts as a reply that breaks the contract? read-service.md says to check the label and length, and its table gives the legal status and value pairs. No sentence joins the two. D: broken means any of: wrong label, wrong length, status above 2, non-zero value with Denied or Missing, value above `u32::MAX` with Value.
- Q4: may a reply carry capabilities? The reply table has no such column. G: no. D: compare the whole message-info word with label `0x4b6`, length 2 and zero capability fields. Layout from the SDK header `sel4/shared_types_gen.h`: label from bit 12, unwrapped 9-11, extra 7-8, length 0-6.
- Q5: which message registers hold the words, and which CPU registers? read-service.md does not say. G: word 0 is MR0 and so on, the usual seL4 meaning. CPU registers from `sel4/sel4_arch/syscalls.h`: x0 capability, x1 message info, x2-x5 MR0-MR3, x6 reply (0 for a call), x7 system call number. `seL4_SysCall` is -1 (`sel4/syscall.h`).
- Q6: how does Rust make the call? `microkit_ppcall` is `static inline` in `microkit.h`, so libmicrokit.a has no symbol to link to. The documents do not mention this. The manual only points to rust-sel4, which is not in the package. D: a small `svc #0` block. The capability is slot 75, from contract.json and `BASE_ENDPOINT_CAP` 74 + channel 1.
- Q7: how should an instance "stay idle" if `queue_done` never returns? A spin loop would burn A's whole budget in every period. D: wait on its own notification, slot 1 (contract.json: "receive"). Nobody can signal it, since the channels have `notify="false"`. `seL4_SysWait` is -9. G: the restricted kernel still allows this wait. To be tested.
- Q8: does the queue hold only admitted jobs, and what is "refused"? D: only admitted jobs; refused is 40 minus admitted. The brief says every job is either admitted or refused.
- Q9: do A's key 2 read and the request for B's key 0 still happen when A is closed or paused? D: yes, rules 2 and 4 have no condition.
- Q10: names of the ELF files. Not given. D: `a.elf` and `b.elf`.
- Q11: must both instances define `notified`? The contract does not say. The manual (chapter 6) requires it, and libmicrokit.a has an undefined reference to it. D: define an empty one.

Expected results, worked out by hand from the contract's table:

- A: limit 11, urgent limit 2 (key 2 is Missing). Jobs 1-11, with 5 and 10 urgent. Admitted 11, refused 29, sum 66, urgent 2. Array: 2, 2, 11, 1, 11, 29, 66, 2, 1, 0, 0, 0.
- B: limit 22, urgent limit 2. Jobs 1-14, 16-19 and 21-24. Admitted 22, refused 18, sum 265, urgent 2. Array: 2, 2, 22, 1, 22, 18, 265, 2, then four times u64::MAX.
- DOC: the contract's limits section says a read "reserves nothing and is not a lease". Reading once at start and never again fits that.

## 4. First build

- First build with `build.sh` passed: both ELFs, the image, the report and capdl.json, no warnings.
- DOC: the README recipe shows one `--search-path DIRECTORY_WITH_ELFS`, but `service.elf` is in the package and the new ELFs are not. `microkit --help` shows that several directories are accepted, so nothing was copied.
- The recipe has no way to choose a tenant. Added `--cfg tenant="a"` or `"b"`, and `--check-cfg`, because `-D warnings` would otherwise reject the unknown name.
- Read my own disassembly (system `objdump`, only on `a.elf`): the totals are computed from the queue in memory after the third call returns. It also showed a 256-byte copy of the queue. Changed the loop to iterate by reference; text shrank from 3664 to 3332 bytes for A and from 3352 to 3012 for B.
- Layout: one text page and one data page each, within the contract's client memory limits. (C: "One 4 KiB text page, one 4 KiB data page and the default stack".)
- `check_caps.py`: the generated slots of A, B and service equal contract.json exactly, and only the service maps `store`. This is the generated description, not the installed state.

## 5. Boot test

- Q12: how to find the arrays in physical memory? The documents say the monitor can read memory "once you know the physical address", but not how to get it. capdl.json has `paddr: None`, since the initialiser picks frames at boot. D: save all guest RAM with `pmemsave` and look for page-aligned copies of each ELF's data page: `__sel4_ipc_buffer` at offset 0 and `microkit_name` (patched by the tool to the domain name) in `.bss`.
- F2 (test script, not the application): the first `boot_test.py` run hung for two minutes. It waited for `12345` from the monitor's `print 12345`, but the monitor answers `0x3039`. Fixed the marker and dropped the echoed command lines. Stopped only the QEMU process that script had started.
- F3 (test script): `FileNotFoundError: ... tmp/ram.bin`. The monitor reads `SIZE /path` as a division. Quoting the path fixes it. The script now also prints whatever `pmemsave` answers.
- F4 (test script): "pages found: 0" for both instances. A raw search of the saved RAM found both arrays, so the boot was fine. My page filter had the IPC buffer address one hex digit short; report.txt gives 0xfffffff000. Fixed.
- **Boot test passed** (`boot_test.py`). One data page per instance, A at 0x60286000 and B at 0x60288000. Both arrays equal the values worked out by hand in section 3. 200 samples of `info registers` never showed user mode, so both instances are idle and the wait in Q7 works on the restricted kernel.

## 6. Reply test

- The service's table is fixed, so a normal boot reaches only: Value above zero, Missing for key 2, Denied for B's key 0. Modes 2, 3 and 4, the cap at 32 and every contract check stay untested. The contract offers no test variant of the service.
- D: test them on the unchanged image with QEMU's debug stub (`-gdb`, a private Unix socket, small Python client). Stop just after the `svc` of a read, overwrite x1, x2 and x3 with another reply, continue, and compare the array at `queue_done` with a separate Python model of the brief. G: register meaning as in Q5.
- F5 (test script): the first unmodified run under the debug stub ended in `TimeoutError: timed out` while waiting for a breakpoint. Looking for the cause.
- **Slip, recorded as asked:** a throwaway trace script printed the 12 bytes of memory around each breakpoint. All programs are linked at 0x200000, so three or four stops fell inside the running service and a few raw bytes of its code were shown, with its registers x0-x3 and x7. I did not decode them or use them, and deleted the script. The kept test script compares those bytes with my own ELF to recognise A and B, and never shows them.
- Cause of F5: my loop resumed the machine once more after both instances had finished. The system was idle, so no breakpoint could follow. Resuming at the top of the loop fixes it.
- Final reply test: 35 boots, 70 arrays, 0 failures. Real replies seen on the wire: A got (0x4b6002, 2, 11), (0x4b6002, 1, 0), (0x4b6002, 0, 0); B got (0x4b6002, 2, 22). So a normal reply has zero capability fields, which confirms the guess in Q4. Every request had the slot, label, length and word the contract asks for, with no capability attached. A made exactly 3 calls and B exactly 1.
- The test also confirms, in the running system, that neither instance can read address 0x40000000.
- Checked that the test can fail, with three broken copies of the source (deleted afterwards): label not checked, room of 31 instead of 32, Missing key 2 read as 0. All three were reported.
- F6: the first version of the "label not checked" copy did not compile: `error: constant REPLY_LABEL is never used`, from `-D warnings`. Changed the edit so that the constant stays in use.
- A second full build gave byte-identical ELFs and image.

## 7. Remarks on the documents

Missing or unclear:

- DOC: the bare-metal Rust target (F1, A1) and any mention that `microkit_ppcall` cannot be linked from Rust (Q6). These two cost the most.
- DOC: read-service.md never names the message registers or says that `inline` C code is the only provided client (Q5, Q6).
- DOC: read-service.md does not define "a reply that breaks the contract" in one place (Q3, Q4), and APPLICATION.md leaves the value word open for that case (Q2).
- DOC: the capability slot of the caller, 75, appears only in contract.json. The page itself says only "your channel".
- DOC: the permission check needs the names `A`, `B`, `service` and `store`, but this is under "What the caller must do", after the numbered list, as limits of the check. Easy to miss, and it does not say whether other symbols or ELF names matter (Q10).
- DOC: the contract gives no way to exercise Value(0), large values or a broken reply. A developer has to invent one (section 6).
- DOC: README does not say how to find a physical address for the monitor (Q12).
- DOC: "restricted seL4 kernel" is not explained in the package. The page describing it, M4.0, is not included, so I could not tell from the text whether waiting on slot 1 is allowed (Q7).

Contradictory or odd:

- DOC: the contract says "The runtime already uses about 2,100 bytes of text and 140 bytes of data". My ELFs fit easily, so I did not check these figures.
- DOC: M5-acceptance-assessment.md says A2 was observed as Missing, and the contract's table agrees ("key 2 is empty"). For B the same table lists key 2 as empty, but B gets Denied, not Missing. This is consistent with the grants column, yet easy to misread.
- DOC: APPLICATION.md says B "may not read its key 2", which agrees with the contract.

Contract statements relied on:

- C: request label 0x4b5, one word, tenant in bits 0-7, key in bits 8-15, higher bits zero. Reply label 0x4b6, two words.
- C: status and value table; Zero is a legal value; any `u32` can arrive.
- C: caller A on service channel 3, B on 4; own channel id 1; `pp="true"` on the caller; `notify="false"` on both ends.
- C: grants (A: keys 0 and 2, B: key 0) and the uniform Denied for everything else.
- C: do not attach capabilities; use a call, not a send.
- C: a call has no timeout. Accepted: if the service never answers, the instance stays at word 0 = 1.
- C: a read is a snapshot, so the limits are read once.
- C: store region of 4 KiB at 0x40000000, read and write, in the service only.
- C: names, priorities, budgets, `fpu="false"` and client memory limits of the permission check.
- C: contract.json slots 1 (own notification, receive) and 75 (service endpoint).

## 8. Correction and last check

- Correction to section 5: the 200 samples do not by themselves show that the wait in Q7 works. An instance that faulted in `queue_done` would also stay out of user mode.
- `idle_test.py` settles it. A fault wakes the Microkit monitor. After both instances reached `queue_done`, the monitor did not wake for 5 seconds. As a control, forcing B to address 0 at `queue_done` woke it. So the wait on slot 1 blocks without a fault on this kernel.
- Correction to section 6: the check on address 0x40000000 reads through the debug stub at the moment each instance enters `queue_done`. It shows that this address was not mapped for them then. It is not an inspection of all installed permissions.
- Correction to section 7: the last two remarks under "Contradictory or odd" describe text that is consistent, and the first describes figures I did not check. I found no real contradiction in the contract.
- Not tested: service fault or silence with a caller blocked, other schedules, real hardware, the project's own permission check, and the installed capability slots in kernel memory.
