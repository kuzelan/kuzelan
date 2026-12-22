"""Finite abstract execution of the v2 and v3 initialiser's A64 instructions.

Assume little-endian EL0 entry at TEXT, arbitrary registers and flags, stable
disjoint mappings (immutable executable code, immutable readable plan, private
writable IPC), ordinary fault-free steps and transparent interruptions. An SVC
either never returns or resumes at PC+4 with arbitrary x0..x6, NZCV and IPC,
preserving SP and x7..x30. No scheduler progress or kernel effects proved here.

Only two predicates can depend on symbolic inputs. Each partitions all 64-bit
values into a continuation and an immediate, closed stop. No return value can
feed the next invocation. Reject any other dependence or unsupported step.
The image and invocation policy are checked separately by the caller.
"""

import struct

from probe import require

TEXT, PLAN, STACK, IPC, BOOT = 0x400000, 0x401000, 0x403000, 0x405000, 0x406000
MASK, W = (1 << 64) - 1, (1 << 32) - 1
CAPS_MRS = (122, 123, 124, 5, 6)
POINTER, REPLY = object(), object()


def displacement(field, bits):
    """A64 immediate branches use signed word offsets relative to this PC."""
    sign = 1 << (bits - 1)
    return ((field ^ sign) - sign) * 4


def prove(code: bytes, plan: bytes) -> dict:
    return _execute(code, plan, 31)


def prove_single(code: bytes, plan: bytes) -> dict:
    # Cover the old mapping even on a spurious final return. A successful
    # replacement instead resumes at the same PC in the checked landing page.
    return _execute(code, plan, 24)


def _execute(code, plan, count):
    require(type(code) is bytes and type(plan) is bytes and len(code) == len(plan) == 4096,
            "expected two immutable pages")
    ops = struct.unpack("<1024I", code)
    words = struct.unpack("<512Q", plan)
    require(words[0] == count, f"expected {count} setup records")
    require(not any(ops[63:]), "unexpected text padding")
    # ISB SY followed by B PC-4. Each pair is inductive for every register,
    # flag and memory valuation. Include the two malformed-plan stops too.
    for index in range(53, 63, 2):
        require(ops[index:index + 2] == (0xd5033fdf, 0x17ffffff), "open stop loop")

    x = [None] * 31
    x[0] = POINTER
    sp = flags = None
    pc = TEXT
    pending = POINTER
    calls = errors = boot_stops = reads = writes = 0
    loaded = set()
    ipc = {}

    def reg(i):
        require(i < 31 and type(x[i]) is int, f"unknown or unsupported register x{i} at {pc:#x}")
        return x[i]

    def load(address):
        nonlocal reads
        i = (address - PLAN) // 8
        require(address % 8 == 0 and 0 <= i < len(words) and i not in loaded,
                f"invalid plan read at {address:#x}")
        loaded.add(i)
        reads += 1
        return words[i]

    # The bound is a rejection threshold, never a successful truncation.
    for steps in range(2048):
        require(pc % 4 == 0 and TEXT <= pc <= TEXT + 0xd4, f"unexpected control flow {pc:#x}")
        if pc == TEXT + 0xd4:
            require(calls == count and errors == calls and boot_stops == 1 and pending is None
                    and not loaded and not ipc, "incomplete setup")
            return dict(calls=calls, error_stops=errors, wrong_boot_stops=boot_stops,
                        final_return_stops=1, plan_reads=reads, ipc_writes=writes,
                        instructions=steps, stop_pairs=5)

        op = ops[(pc - TEXT) // 4]
        nxt = pc + 4
        d, n, m = op & 31, op >> 5 & 31, op >> 16 & 31
        imm12 = op >> 10 & 0xfff
        imm16 = op >> 5 & 0xffff
        wide = op & 0xffe00000
        immediate = op & 0xff800000
        register = op & 0xffe0fc00
        memory = op & 0xffc00000

        if op >> 26 == 0b000101:  # B
            nxt = pc + displacement(op & 0x3ffffff, 26)
        elif op & 0xff000010 == 0x54000000:  # B.cond after CMP
            require(flags is not None, "unknown flags")
            a, b = flags
            flags = None  # forget after use
            target = pc + displacement(op >> 5 & 0x7ffff, 19)
            cond = op & 15
            if a is POINTER:
                require(pending is POINTER and b == BOOT and cond == 1, "BootInfo comparison")
                require(target == TEXT + 0xdc, "wrong BootInfo stop")
                # NE stops. Equality continues. Keep x0 opaque until overwritten.
                boot_stops += 1
                pending = None
            elif a is REPLY:
                require(pending is REPLY and b == 4096 and cond == 2, "reply tag comparison")
                require(target == TEXT + 0xf4, "wrong error stop")
                # HS stops iff the unsigned label (x1 >> 12) is nonzero.
                errors += 1
                pending = None
            else:
                conditions = {1: a != b, 2: a >= b, 3: a < b, 8: a > b}
                require(cond in conditions, "unsupported condition")
                if conditions[cond]:
                    nxt = target
        elif op == 0xd4000001:  # SVC #0
            require(pending is None and calls < count and sp == STACK, "unchecked invocation")
            require(pc == 0x4000bc, "wrong SVC return site")
            require(reg(6) == 0 and reg(7) == MASK, "wrong Call ABI")
            require(len(ipc) == 5, "incomplete IPC writes")
            start = 1 + 11 * calls
            expected = set(range(start, start + 11))
            if calls == 0:
                expected.add(0)
            require(loaded == expected, "wrong record reads")
            caps0, caps1, caps2, mr4, mr5 = (ipc[i] for i in CAPS_MRS)
            actual = (reg(0), reg(1), caps0, caps1, caps2, reg(2), reg(3), reg(4), reg(5), mr4, mr5)
            require(actual == words[start:start + 11] and reg(1) & 127 <= 6,
                    f"wrong invocation record {calls}")
            calls += 1
            # Nonreturn has no more user steps. Continue with all possible returns.
            x[:7] = [None, REPLY, None, None, None, None, None]
            pending = REPLY
            flags = None
            loaded.clear()
            ipc.clear()
        elif wide in (0xd2a00000, 0x52800000, 0x72a00000, 0x92800000):
            require(d != 31, "unsupported wide move")
            if wide == 0xd2a00000:      # MOVZ X, imm, LSL #16
                x[d] = imm16 << 16
            elif wide == 0x52800000:    # MOVZ W
                x[d] = imm16
            elif wide == 0x72a00000:    # MOVK W, imm, LSL #16
                x[d] = reg(d) & 0xffff | imm16 << 16
            else:                       # MOVN X
                x[d] = MASK ^ imm16
        elif immediate in (0x91000000, 0xd1000000, 0xf1000000):
            imm = imm12 << (12 if op & (1 << 22) else 0)
            if immediate == 0xf1000000:  # CMP Xn, immediate
                require(d == 31 and n != 31 and x[n] is not None, "unsupported comparison")
                flags = x[n], imm
            elif d == 31:  # ADD SP, Xn, immediate
                require(pc == TEXT + 4 and immediate == 0x91000000, "unexpected stack change")
                sp = (reg(n) + imm) & MASK
                require(sp == STACK, "wrong stack address")
            else:
                x[d] = (reg(n) + (imm if immediate == 0x91000000 else -imm)) & MASK
        elif op == 0xeb09001f:  # CMP x0, x9
            require(x[0] is POINTER and sp == STACK, "unexpected BootInfo guard")
            flags = x[0], reg(9)
        elif register == 0x8b000000 and d != 31:  # ADD Xd, Xn, Xm
            x[d] = (reg(n) + reg(m)) & MASK
        elif register == 0xaa000000 and n == 31 and d != 31:  # ORR Xd, XZR, Xm
            x[d] = 0 if m == 31 else reg(m)
        elif op == 0x9b0b7d29:  # MUL x9, x9, x11
            x[9] = (reg(9) * reg(11)) & MASK
        elif op == 0x1b0c7d2c:  # MUL w12, w9, w12
            x[12] = (reg(9) * reg(12)) & W
        elif op == 0x53137d8c:  # LSR w12, w12, #19
            x[12] = (reg(12) & W) >> 19
        elif op == 0x1b0ba58b:  # MSUB w11, w12, w11, w9
            x[11] = (reg(9) - reg(12) * reg(11)) & W
        elif op == 0xcb2b2129:  # SUB x9, x9, w11, UXTH
            x[9] = (reg(9) - (reg(11) & 0xffff)) & MASK
        elif op == 0x9240182a:  # AND x10, x1, #127
            x[10] = reg(1) & 127
        elif memory in (0xf9400000, 0xf9000000, 0xa9400000):
            require(pending is None and d != 31, "unguarded or unsupported memory access")
            if memory == 0xa9400000:  # LDP Xt, Xt2, [Xn, signed offset]
                second = op >> 10 & 31
                require(second != d and second != 31, "unsupported load pair")
                imm7 = op >> 15 & 127
                addr = (reg(n) + ((imm7 ^ 64) - 64) * 8) & MASK
                x[d], x[second] = load(addr), load(addr + 8)
            else:  # LDR / STR Xt, [Xn, unsigned offset]
                addr = (reg(n) + imm12 * 8) & MASK
                if memory == 0xf9400000:
                    x[d] = load(addr)
                else:
                    index = (addr - IPC) // 8
                    require(addr % 8 == 0 and index in CAPS_MRS and index not in ipc,
                            f"invalid IPC write at {addr:#x}")
                    ipc[index] = reg(d)
                    writes += 1
        else:
            raise ValueError(f"unsupported instruction {op:#010x} at {pc:#x}")
        pc = nxt
    raise ValueError("instruction bound exceeded")
