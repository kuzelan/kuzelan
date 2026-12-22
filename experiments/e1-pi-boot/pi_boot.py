"""E1. Observe a single core of a disposable raspi4b without writing guest state."""

from binascii import unhexlify
from hashlib import sha256
import socket
import struct
import subprocess
import xml.etree.ElementTree as ET

from qemu_remote import Remote, require
from qemu8 import MACHINE

# Fixed offsets and expected instructions are valid only on these two ELF files.
REFERENCE = "a3b6deea8b87a311b8bccff442248fe8fa96e597673c20fb727ddaf5575d8c65"
CONTROL = "ad8cd9d8ea93433a4def4cab67e42a16dabb532df97961fb6aed60edac73cf22"
C_2G = "c3a00f43a870a382514b7426309f0a06d6ce8ab45aff91d13921ffb0b9a37ccb"
SHIM = "c1677d7ffd942caad6ca0213c4870161690d6d0a3f44eed84102737595aadb56"
KVA, KPA = 0xffc0000000, 0x200000
USER = 0x400000
ARGS = (0x800000, 0x801000, 0x400000, USER, 0, 0)
TASK = struct.pack("<II", 0xd2800eef, 0x14000000).ljust(4096, b"\0")  # MOV X15,#0x77 then B .
RAM_8G = (0x200000, 0x3b400000, 0x40000000, 0xfc000000, 0x100000000, 0x200000000)
RAM_2G = (*RAM_8G[:3], 0x80000000)
STORE, VECTOR = KVA + 0xee8, KVA + 0x10200
FAULT_VA, FAULT_PA = 0x81fffc0000, 0x1fffc0000
BOARD = ["qemu-system-aarch64", "-machine", "raspi4b", "-smp", "4", "-accel", "tcg",
         "-nodefaults", "-display", "none", "-monitor", "none", "-nic", "none", "-no-reboot", "-S"]


def digest(data):
    return sha256(data).hexdigest()


def load_segment(elf, control):
    require(digest(elf) == (CONTROL if control else REFERENCE), "unreviewed Pi kernel ELF")
    # One PT_LOAD, followed by the non-loadable GNU_STACK record.
    entry, offset = struct.unpack_from("<QQ", elf, 24)
    kind, _, start, va, pa, size, memory = struct.unpack_from("<IIQQQQQ", elf, offset)
    require((entry, kind, start, va, pa, memory) == (KVA, 1, 0x2000, KVA, KPA, 0x23b000)
            and size == (0x201d0 if control else 0x20200), "unexpected Pi load layout")
    return elf[start:start + size].ljust(memory, b"\0")


def pages():
    """Temporary EL2 translation. Identity map the shim and map the kernel at KVA."""
    data = bytearray(4 * 4096)
    # PGD entries 0,1 target two PUDs. First PUD has a 1 GiB identity block.
    # Last slot of the second PUD points to a pair of 2 MiB blocks for the kernel.
    for offset, pte in ((0, 0x91003), (8, 0x92003), (0x1000, 0x411),
                        (0x2ff8, 0x93003), (0x3000, KPA | 0x411), (0x3008, 0x400411)):
        struct.pack_into("<Q", data, offset, pte)
    return bytes(data)


def register_map(remote):
    # Register numbers depend on the emulator build. Recognise only full 64-bit registers.
    body = bytearray()
    for _ in range(64):
        part = remote.packet(f"qXfer:features:read:system-registers.xml:{len(body):x},300")
        require(part[:1] in (b"m", b"l") and 1 < len(part) <= 769, "bad CPU description")
        body.extend(part[1:])
        if part[:1] == b"l":
            break
    else:
        raise ValueError("oversize CPU description")
    names = {"ESR_EL2", "FAR_EL2", "ELR_EL2", "TTBR0_EL2", "TCR_EL2", "CNTFRQ_EL0"}
    result = {}
    try:
        description = ET.fromstring(body)
    except ET.ParseError as exc:
        raise ValueError("invalid CPU description") from exc
    for item in description.findall("reg"):
        name = item.get("name")
        if name in names:
            number = int(item.attrib["regnum"])
            require(name not in result and number not in result.values() and 0 <= number < 4096
                    and item.get("bitsize") == "64", "ambiguous register")
            result[name] = number
    require(result.keys() == names, "incomplete CPU register list")
    return result


def get_register(remote, number):
    raw = remote.packet(f"p{number:x}")
    require(len(raw) == 16, "missing CPU register")
    return int.from_bytes(unhexlify(raw), "little")


def translate(read, ttbr, tcr, address):
    """Walk the running kernel's EL2 tables down to the normal-memory 2 MiB block."""
    require(ttbr == 0x439000 and tcr == 0x80843510, "unexpected EL2 translation regime")
    base, descriptors = ttbr, []
    for shift in (39, 30, 21):
        word, = struct.unpack("<Q", read(base + 8 * ((address >> shift) & 511), 8))
        descriptors.append(word)
        base = word & 0xfffffffff000
    require(descriptors == [0x438003, 0x23f003, 0x400001ffe00411], "unexpected EL2 descriptors")
    return base + (address & 0x1fffff), descriptors


def check_store(before, pa):
    require(before["ESR_EL2"] == 0 and before["x0"] == FAULT_VA and
            before["x1"] == FAULT_VA + 0x20000 and pa == FAULT_PA, "wrong CNode clear")


def check_fault(before, after, pa):
    check_store(before, pa)
    # Same-EL Data Abort, 32-bit instruction, write, synchronous external abort.
    require(after["ESR_EL2"] == 0x96000050 and after["FAR_EL2"] == FAULT_VA
            and after["ELR_EL2"] == STORE, "wrong Pi abort")


def check_user(entry, done, bootinfo=0x402000):
    require(entry["x0"] == bootinfo and entry["x15"] == 0 and done["x15"] == 0x77
            and done["x0"] == entry["x0"], "missing EL0 effect")


# Address and slots for this exact root allocation and initial image.
BOOTINFO = 0x1fffe3000
BOOT_WORDS = (0, 0, 1, 0, 0x401000, 70, 4096, 0, 0, 19, 20, 16, 19, 0, 0, 0, 0, 12, 0, 20, 70)
SELF = (0x56860040fffe0000, 0, 0, 0x81fffe7003)


def untyped_inventory(page, slots, first=20):
    # Pinned M2.6 ABI. BootInfo lists 16-byte descriptors, the CNode holds
    # 32-byte CTEs. Compare each descriptor with its installed 128-bit cap.
    end = first + 50
    require(len(slots) == (end - first + 1)*32 and slots[-32:] == bytes(32),
            "missing CNode sample or occupied first empty slot")
    entries = []
    for i in range(end - first):
        pa, bits, device = struct.unpack_from("<QBB", page, 21*8 + i*16)
        # create_untypeds_for_region aligns the kernel pointer. This matters
        # for device regions wider than the direct-map offset.
        ptr = 0x8000000000 + pa
        require(device in (0, 1) and 4 <= bits <= 47 and ptr % (1 << bits) == 0,
                "invalid BootInfo untyped descriptor")
        words = struct.unpack_from("<QQ", slots, i*32)
        # cap_untyped_cap_new(2 ** (size_bits - 4), device, size_bits, pptr)
        expected = ((2 << 59) | ptr, (1 << (bits + 12)) | (device << 6) | bits)
        require(words == expected, f"untyped mismatch at slot {first + i}")
        entries.append(dict(slot=first + i, pa=pa, bits=bits, device=device, cap=words))
    ranges = sorted((e["pa"], e["pa"] + (1 << e["bits"])) for e in entries)
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlapping untyped regions")
    normal = [e for e in entries if not e["device"]]
    size = sum(1 << e["bits"] for e in normal)
    return dict(entries=entries, normal_caps=len(normal), device_caps=len(entries)-len(normal),
                normal_bytes=size)


def high_state(remote, expected=BOOT_WORDS):
    # At EL0 the argument points into the task's virtual address space.
    def page(addr):
        return b"".join(remote.read(addr + i, 512) for i in range(0, 4096, 512))

    virtual = page(expected[4] + 4096)
    remote.ok("Qqemu.PhyMemMode:1")
    physical = page(BOOTINFO)
    alias = page(BOOTINFO & 0x7fffffff)
    slot = struct.unpack("<4Q", remote.read(FAULT_PA + 64, 32))
    require(virtual == physical and len(physical) == 4096 and alias == bytes(4096),
            "missing or aliased high BootInfo")
    words = struct.unpack_from("<21Q", physical)
    # Extra paging structures precede the initial TCB in the root allocation.
    self_slot = (*SELF[:3], SELF[3] + (expected[12] - BOOT_WORDS[12])*4096)
    require(words == expected and slot == self_slot, "wrong high BootInfo or CNode")
    first, end = words[-2:]
    slots = b"".join(remote.read(FAULT_PA + 32*i, min(16, end+1-i)*32)
                     for i in range(first, end+1, 16))
    return dict(untyped=untyped_inventory(physical, slots, first), bootinfo_pa=BOOTINFO,
                bootinfo_words=words, slot2=slot,
                physical=digest(physical), virtual=digest(virtual), low=digest(alias))


def observe(remote, images, control, eight, layout):
    args = layout.args if layout else ARGS
    expected = layout.words if layout else BOOT_WORDS
    remote.stop("?")
    registry = register_map(remote)
    stops = {}

    def sample(label, pc, mode=9):
        if label != "reset":
            bp = f"1,{pc:x},4"
            remote.ok("Z" + bp)
            remote.stop("c")
            remote.ok("z" + bp)
        core = unhexlify(remote.packet("g"))
        require(len(core) >= 268, "incomplete core registers")
        regs = struct.unpack_from("<33QI", core)
        require(remote.packet("qC") == b"QC01" and regs[32] == pc and regs[33] & 31 == mode,
                f"wrong CPU, PC or execution mode at {label}")
        values = {name: get_register(remote, n) for name, n in registry.items()}
        stops[label] = dict(pc=regs[32], mode=regs[33] & 31, x15=regs[15], **values,
                            **{f"x{i}": val for i, val in enumerate(regs[:6])})
        return regs

    sample("reset", 0x80000, 13)
    remote.ok("Qqemu.PhyMemMode:1")
    for address, data in images.values():
        for at in range(0, len(data), 896):
            part = data[at:at+896]
            require(remote.read(address + at, len(part)) == part, "loaded bytes differ")
    # Check both sides of the board's RAM boundary. Read errors alone never establish the fault.
    boundary = {}
    present = (0x7ffffff8, 0x80000000, 0xfbfffff8, 0x100000000, FAULT_PA, 0x1fffffff8)
    for address in present if eight else present[:1]:
        boundary[hex(address)] = remote.read(address, 8).hex()
        require(boundary[hex(address)] == bytes(8).hex(), "missing reset RAM")
    for address in (0x200000000,) if eight else (0x80000000, FAULT_PA):
        boundary[hex(address)] = remote.packet(f"m{address:x},8").decode("ascii")
        require(boundary[hex(address)] == "E14", "unexpected high memory response")
    stops["reset"]["physical_reads"] = boundary
    remote.ok("Qqemu.PhyMemMode:0")

    for label, pc in (("entry", KVA), ("init", KVA + (0x1cf4 if control else 0x1ce4))):
        require(sample(label, pc)[:6] == args and stops[label]["TCR_EL2"] == 0x80843510
                and stops[label]["TTBR0_EL2"] == 0x90000,
                "bad kernel handover")
    regs = sample("freemem", KVA + 0xb90)
    regions = RAM_2G if control else RAM_8G
    require(regs[:2] == (len(regions)//2, KVA + (0x24a0 if control else 0x2490)), "bad RAM table")
    actual = struct.unpack(f"<{len(regions)}Q", remote.read(regs[1], len(regions) * 8))
    require(actual == regions, "wrong installed RAM map")
    stops["freemem"]["ranges"] = actual
    if not control:
        sample("store", STORE)
        require(remote.read(STORE, 4) == struct.pack("<I", 0xf800841f), "wrong clearing instruction")
        remote.ok("Qqemu.PhyMemMode:1")
        before = stops["store"]
        pa, entries = translate(remote.read, before["TTBR0_EL2"], before["TCR_EL2"], before["x0"])
        before.update(physical=pa, descriptors=entries)
        remote.ok("Qqemu.PhyMemMode:0")
        check_store(before, pa)
        if eight:
            sample("cleared", STORE + 4)
            require(stops["cleared"]["x0"] == FAULT_VA + 8 and stops["cleared"]["ESR_EL2"] == 0,
                    "first CNode store did not complete")
        else:
            sample("abort", VECTOR)
            check_fault(before, stops["abort"], pa)
    if control or eight:
        sample("restore", KVA + 0x112f0)
        sample("user", USER, 0)
        require(remote.read(USER, 8) == images["root"][1][:8], "wrong root payload")
        sample("done", USER + 4, 0)
        check_user(stops["user"], stops["done"], expected[4] + 4096)
        if eight:
            stops["done"]["high"] = high_state(remote, expected)
            memory = stops["done"]["high"]["untyped"]
            if layout:
                stops["layout"] = layout.inspect(remote, memory, sample)
            else:
                require((memory["device_caps"], memory["normal_caps"], memory["normal_bytes"]) ==
                        (33, 17, 8208384), "changed root memory allocation")
    return stops


def trial(directory, shim, elf, control, *, executable=None, eight=False, layout=None):
    require(not eight or (executable and not control), "8 GiB requires the reference kernel")
    require(not layout or eight, "layout trials require 8 GiB")
    require(digest(shim) == (layout.shim if layout else SHIM), "unknown E1 boot code")
    images = {"boot": (0x80000, shim), "tables": (0x90000, pages()),
              "kernel": (KPA, load_segment(elf, control)), "root": (ARGS[0], TASK),
              "park": (0x10000, struct.pack("<II", 0xd503205f, 0x17ffffff))}  # WFE, B -4
    if layout:
        images.update(layout.images())
    board = BOARD.copy()
    if executable:
        board[0] = str(executable)
    if eight:
        board[2] = MACHINE
    command = board + ["-m", "8G" if eight else "2G", "-chardev", "stdio,id=dbg,signal=off", "-gdb", "chardev:dbg"]
    directory.mkdir()
    for name, (address, data) in images.items():
        (directory / f"{name}.bin").write_bytes(data)
        cpu = ",cpu-num=0" if name == "boot" else ""
        command += ["-device", f"loader,file={name}.bin,addr={address:#x},force-raw=on{cpu}"]
    for n in (1, 2, 3):
        command += ["-device", f"loader,addr=0x10000,cpu-num={n}"]
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(command, cwd=directory, stdin=guest, stdout=guest) as vm:
        guest.close()
        try:
            stops = observe(Remote(client), images, control, eight, layout)
        finally:
            vm.kill()
    return dict(command=command, kernel_elf=digest(elf), stops=stops,
                images={key: digest(data) for key, (_, data) in images.items()})
