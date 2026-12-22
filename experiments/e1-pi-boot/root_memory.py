"""E1. Vary only the synthetic image and handover on the pinned 8 GiB Pi."""

from dataclasses import dataclass
import struct

from pi_boot import ARGS, FAULT_PA, KPA, RAM_8G, TASK, USER, digest, trial
from qemu_remote import require

PAGE = 4096
KERNEL_END = KPA + 0x23b000
ALLOCATE = "063c4c9ed1355ad4931005aa2da2a35d3253ce8515302a2c60cf753c46c8a2f5"


def header(count):
    # At 4 MiB the image, IPC and BootInfo need two upper tables plus
    # one leaf table for each started 2 MiB. No extra BootInfo or DTB.
    paging = 2 + (count + 2 + 511) // 512
    frames = 16 + paging
    first = frames + count
    empty = first + 50
    return (0, 0, 1, 0, USER + count*PAGE, empty, 4096, 0, 0, frames, first,
            16, frames, 0, 0, 0, 0, 12, 0, first, empty)


def normal(start, end):
    """Predict the 17 ordinary caps left after 33 device caps."""
    require(KERNEL_END <= start < end <= RAM_8G[1] and start % PAGE == end % PAGE == 0,
            "expected page-aligned image inside first bank")
    result = [(KPA, 16)]  # Reclaimed boot section
    for lo, hi in ((KERNEL_END, start), (end, RAM_8G[1]), RAM_8G[2:4], (RAM_8G[4], FAULT_PA)):
        while lo < hi:
            block = min(lo & -lo, 1 << ((hi - lo).bit_length() - 1))
            result.append((lo, block.bit_length() - 1))
            if len(result) == 17:
                return result
            lo += block
    raise ValueError("model exhausted before descriptor limit")


def frontier():
    """All improvements in normal bytes as the adjacent image grows."""
    best = 0
    for count in range(1, 4097):
        if header(count)[-1] > 4096:
            break
        size = sum(1 << bits for _, bits in normal(KERNEL_END, KERNEL_END + count*PAGE))
        if size > best:
            yield count, size
            best = size


def frame(pa, va=0):
    # Small, non-device read/write cap. ASID 1 when mapped.
    return (0x0800000000000080 | (va << 9), (int(bool(va)) << 48) | (0x8000000000 + pa))


def allocate(remote, sample, source, ipc):
    """Observe the separate allocating root. Enter and leave in physical mode."""
    slot, pa, bits = source["slot"], source["pa"], source["bits"]
    dest, va = slot + 1, ipc + 2*PAGE
    require(dest < 4096 and va % 0x200000, "allocation needs a slot and existing page table")
    require(not source["device"] and pa >= 0xc00000, "expected memory beyond original cutoff")
    # freeIndex advances in 16-byte units, starting at bit 16 of the second word.
    parent = (source["cap"][0], ((PAGE // 16) << 16) | bits)
    evidence = dict(source=slot, dest=dest, pa=pa, va=va)

    def call(label, offset, args, extra, reply, expected):
        remote.ok("Qqemu.PhyMemMode:0")
        pc = USER + offset
        regs = sample(label, pc, 0)
        require(regs[:len(args)] == args and regs[7] == 2**64 - 1
                and remote.read(pc, 4) == struct.pack("<I", 0xd4000001)
                and remote.read(ipc + 976, 8) == struct.pack("<Q", extra), f"wrong {label} invocation")
        if extra == 2:
            require(remote.read(ipc + 40, 16) == struct.pack("<QQ", dest, 1), "wrong destination")
        after = sample(label + "_reply", pc + 4, 0)
        require(after[1] == reply, f"wrong {label} reply {after[1]:#x}")
        remote.ok("Qqemu.PhyMemMode:1")
        caps = [struct.unpack("<QQ", remote.read(FAULT_PA + 32*i, 16)) for i in (slot, dest)]
        require(caps == [parent, expected], f"wrong {label} caps {caps}")
        evidence[label] = dict(reply=after[1], caps=caps, extra=extra)

    retype = (slot, 0x1086, 7, 0, 0, 0)
    call("retype", 0x48, retype, 2, 0, frame(pa))
    call("occupied", 0x48, retype, 2, 8 << 12, frame(pa))
    call("map", 0x88, (dest, 0x28083, va, 3, 5), 3, 0, frame(pa, va))
    require(remote.read(pa, 8) == bytes(8), "frame not initially clear")
    remote.ok("Qqemu.PhyMemMode:0")
    regs = sample("written", USER + 0xa4, 0)
    virtual = remote.read(va, 8)
    remote.ok("Qqemu.PhyMemMode:1")
    physical = remote.read(pa, 8)
    require((regs[12], regs[14]) == (0, 0x5a17) and physical == virtual == struct.pack("<Q", 0x5a17),
            "missing root page write")
    return dict(**evidence, before=regs[12], after=regs[14], physical=physical.hex(), virtual=virtual.hex())


@dataclass(frozen=True)
class Layout:
    count: int
    start: int = KERNEL_END
    program: bytes = TASK
    shim = "e485d22b3232cae1b369c6578e52223a86e046ddca4e4622e88cf250baed80b4"

    def __post_init__(self):
        require(self.start == KERNEL_END or (self.start == ARGS[0] and self.count == 1),
                "unsupported image placement")
        # Live trials must also inspect the first empty slot.
        require(self.count >= 1 and self.words[-1] < 4096, "need a nonempty image and spare slot")
        require(self.program == TASK or digest(self.program) == ALLOCATE, "unknown root program")
        if self.program != TASK:
            require(self.start == KERNEL_END and (self.count + 2) % 512,
                    "allocation probe needs adjacent layout and existing page table")

    @property
    def args(self):
        return (self.start, self.start + self.count*PAGE, self.start - USER, USER, 0, 0)

    @property
    def words(self):
        return header(self.count)

    def images(self):
        return {"arguments": (0x94000, struct.pack("<3Q", *self.args[:3])),
                "root": (self.start, self.program.ljust(self.count*PAGE, b"\0"))}

    def inspect(self, remote, memory, sample):
        entries = memory["entries"]
        require([e["device"] for e in entries] == [1]*33 + [0]*17
                and [(e["pa"], e["bits"]) for e in entries[33:]] == normal(*self.args[:2]),
                "untyped layout differs from prediction")
        first = self.words[9]
        for i in range(0, self.count, 16):
            n = min(16, self.count - i)
            slots = remote.read(FAULT_PA + (first+i)*32, n*32)
            for j in range(n):
                offset = (i+j)*PAGE
                require(struct.unpack_from("<QQ", slots, j*32) == frame(self.start+offset, USER+offset),
                        "wrong image frame cap")
        result = dict(pages=self.count, empty_slots=4096-self.words[-1])
        if self.program != TASK:
            result["allocation"] = allocate(remote, sample, entries[-1], self.words[4])
        return result


def measure(out, exe, elf, original, shim, program):
    """Isolate the shim change, then placement, then size and actual use."""
    require(digest(program) == ALLOCATE, "wrong allocation probe")
    baseline = original["stops"]["done"]["high"]
    devices = [e["cap"] for e in baseline["untyped"]["entries"] if e["device"]]

    def run(name, layout):
        result = trial(out / name, shim, elf, False, executable=exe, eight=True, layout=layout)
        memory = result["stops"]["done"]["high"]["untyped"]
        require([e["cap"] for e in memory["entries"] if e["device"]] == devices,
                "device regions changed")
        return result

    control = run("same", Layout(1, ARGS[0]))
    require(all(control["stops"][k] == v for k, v in original["stops"].items())
            and control["images"]["root"] == original["images"]["root"], "shim changed baseline")
    rows = []
    for count, predicted in frontier():
        plain = run(f"image-{count}", Layout(count))
        probe = run(f"allocate-{count}", Layout(count, program=program))
        high = plain["stops"]["done"]["high"]
        require(high["untyped"]["normal_bytes"] == predicted and high == probe["stops"]["done"]["high"],
                "allocation probe changed initial inventory")
        rows.append(dict(pages=count, normal_bytes=predicted, plain=plain, probe=probe))
    # A single extra page past physical address 16 MiB must make the outcome much worse.
    past = run("past", Layout(3014))
    require(past["stops"]["done"]["high"]["untyped"]["normal_bytes"] == 520155136,
            "alignment counterexample changed")
    return dict(control=control, layouts=rows, past=past)
