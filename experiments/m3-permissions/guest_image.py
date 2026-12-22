"""Shared SDK setup and packaging. The caller supplies one linked task and its plan."""

from pathlib import Path
import shutil
import struct

from probe import PAGE, require

HERE = Path(__file__).resolve().parent
ROOT = 0x400000
HEADER = 0xb010


def pages(path, start, flags):
    elf = path.read_bytes()
    entry, offset = struct.unpack_from("<QQ", elf, 24)
    stride, count = struct.unpack_from("<HH", elf, 54)
    require(elf[:6] == b"\x7fELF\x02\x01" and entry == start and stride == 56, "ELF header")
    result = []
    for i in range(count):
        kind, access, pos, va, _, size, total, _ = struct.unpack_from("<II6Q", elf, offset + i * stride)
        if kind == 1:
            require(len(result) < len(flags) and va == start + PAGE * len(result)
                    and 0 < total <= PAGE and size <= total and pos + size <= len(elf)
                    and access == flags[len(result)], "ELF segment")
            result.append(elf[pos:pos + size].ljust(PAGE, b"\0"))
    require(len(result) == len(flags), "missing load segment")
    return result


def prepare(m2, work):
    sdk = work / m2["SDK"]
    board = sdk / "board" / m2["BOARD"] / "release"
    lib = board / "lib"
    for name in ("quiet.rs", "setup.rs", "setup.ld"):
        shutil.copyfile(HERE / name, work / name)
    shutil.copyfile(HERE.parent / "m2-microkit-boot/system.xml", work / "system.xml")
    run = m2["run"]
    rust = ["rustc", "--edition", "2024", "--target", m2["TARGET"], "-D", "warnings",
            "-C", "panic=abort", "-C", "opt-level=s"]
    run(*rust, "-C", "link-arg=-Tsetup.ld", "setup.rs", "-o", "setup.elf", cwd=work)
    return rust, lib


def assemble(m2, work, task_entry, plan):
    require(len(plan) == PAGE, "expected one invocation page")
    sdk = work / m2["SDK"]
    run = m2["run"]
    # Use the SDK for loader page tables and kernel placement. Replace the
    # initial task payload and region directory, retaining neither stock PD.
    run(sdk / "bin/microkit", "system.xml", "--board", m2["BOARD"], "--config", "release",
        "-o", "stock.img", "-r", "report.txt", cwd=work)
    stock = (work / "stock.img").read_bytes()
    magic, size, entry, pa, _, _, _, count = struct.unpack_from("<8Q", stock, HEADER)
    kpa, length, off, kind = struct.unpack_from("<4Q", stock, HEADER + 64)
    require(magic == 0x5e14dead14de5ead and size == len(stock) - HEADER and count == 7
            and (kpa, off, kind) == (0x60000000, 0, 1), "unexpected release loader")
    pos = HEADER + 64 + count * 32
    kernel = stock[pos:pos + length]
    require(len(kernel) == length, "short release kernel")
    root, = pages(work / "setup.elf", ROOT, [5])
    text, data = pages(work / "task.elf", task_entry, [5, 6])
    payload = root + plan + bytes(PAGE) + text + data
    header = struct.pack("<16Q", magic, 128 + length + len(payload), entry, pa,
                         pa + len(payload), pa - ROOT, ROOT, 2,
                         kpa, length, 0, 1, pa, len(payload), length, 1)
    (work / "loader.img").write_bytes(stock[:HEADER] + header + kernel + payload)
