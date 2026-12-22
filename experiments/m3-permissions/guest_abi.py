"""Pinned release profile, boot layout and common syscall decoding for both handovers."""

from hashlib import sha256
import struct

from probe import PAGE, require
import release_layout

layout = release_layout.current()

KERNEL = "91f1011a47eb5e37321b21853281052ce2cdec0e91ea9c83d739e2c0f0cfebc8"
HEADER = "af2438dbe27c14292d0222860b11b6c1d63091a8a2352e07e00a612f6789861f"
DISPATCH = layout.DISPATCH
ROOT = 0x400000
IPC = 0xfffffff000
BOOT = layout.BOOT
ACCESS = {"r": ["read"], "rx": ["read", "execute"], "rw": ["read", "write"]}
FRAMES = {"task": {"text": 22, "data": 23, "stack_low": 261, "stack_high": 262, "ipc_buffer": 263},
          "initialiser": {"text": 19, "plan": 20, "stack": 21, "ipc_buffer": 10, "boot_info": 9}}


def profile(header):
    config = {line.split()[1] for line in header.decode().splitlines()
              if line.startswith("#define CONFIG_")}
    for flag in ("DEBUG_BUILD", "HARDWARE_DEBUG_API", "PRINTING", "ENABLE_SMP_SUPPORT",
                 "DANGEROUS_CODE_INJECTION", "ENABLE_BENCHMARKS"):
        require("CONFIG_" + flag not in config, f"release configuration enables {flag}")
    require(sha256(header).hexdigest() == HEADER, "unsupported release configuration")


def decode_calls(page, *, expected):
    """Read the invocation records consumed by setup, including all spare fields."""
    count, = struct.unpack_from("<Q", page)
    end = 8 + 88 * count
    require(len(page) == PAGE and end <= PAGE and count == expected and not any(page[end:]),
            "release plan size")
    calls = []
    for service, tag, *fields in struct.iter_unpack("<11Q", page[8:end]):
        ncap, nword = tag >> 7 & 3, tag & 127
        require(not tag & 0xe00 and nword <= 6 and not any(fields[ncap:3])
                and not any(fields[3 + nword:]), "noncanonical release invocation")
        calls.append((service, tag >> 12, fields[:ncap], fields[3:3 + nword]))
    return calls


def policy_pages(policy, role):
    require(set(policy[role]["pages"]) == set(FRAMES[role]), f"{role} regions")
    return {FRAMES[role][key]: (int(va, 16), rights)
            for key, (va, rights) in policy[role]["pages"].items()}


def original(snapshot):
    return snapshot["cnodes"][snapshot["boot_root"]]["slots"]


def check_boot(boot, spec):
    slots = original(boot)
    kinds = {1: "tcb", 2: "cnode", 3: "vspace", 4: "irq_control", 5: "asid_control",
             6: "asid_pool", 9: "frame", 10: "frame", 11: "domain", 14: "sched_context",
             16: "page_table", 17: "page_table", 18: "sched_control"}
    if layout.SMC:
        kinds[15] = "smc"
    kinds.update(dict.fromkeys(range(19, 24), "frame"))
    kinds.update(dict.fromkeys(range(24, layout.END), "untyped"))
    require({i: cap["type"] for i, cap in slots.items()} == kinds, "boot slots")
    require(slots[51] == dict(type="untyped", pa=layout.BASE, size_bits=layout.BITS,
                              device=False, free_index=1 << (layout.BITS - 4)), "allocation source")
    pages = boot["spaces"]["initialiser"]["pages"]
    require(set(pages) == set(range(ROOT, ROOT + 7 * PAGE, PAGE)), "boot mappings")
    for slot, va in ((10, 0x405000), (9, 0x406000)):
        require(slots[slot] == dict(type="frame", pa=pages[va]["pa"], asid=1, va=va,
                                    rights=ACCESS["rw"]), "boot IPC or BootInfo capability")
    require(len(spec["hashes"]) == 5, "missing boot image hashes")
    for i, digest in enumerate(spec["hashes"]):
        va = ROOT + i * PAGE
        page = pages[va]
        require(page["sha256"] == digest and page["pa"] == BOOT + i * PAGE and
                slots[19 + i] == dict(type="frame", pa=page["pa"], asid=1, va=va,
                                     rights=ACCESS["rw"]), "loaded setup or task differs")
    require(boot["dispatcher"] == DISPATCH, "unexpected syscall dispatcher")
