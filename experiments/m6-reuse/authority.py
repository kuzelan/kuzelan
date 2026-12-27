"""Read the rights installed in a booted image and compare them with a contract.

The accepted M5 check already fixes the same values, so this walks the CNodes and
page tables itself and never uses that check's result. Both share one decoder.
"""

from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import time

EXPERIMENTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EXPERIMENTS / "m5.0-layout"))
from observe import (CURRENT, START_THREADS, Remote, Walker, breakpoint,  # noqa: E402
                     pointer, qemu_command)
from policy import require  # noqa: E402

M51 = runpy.run_path(str(EXPERIMENTS / "m5.1-read/run.py"))
# A wrong badge is one of the faults to find, so priority identifies the holder.
ROLES = {priority: role for role, priority in M51["PRIORITIES"].items()} | {255: "monitor"}
STORE = 0x40000000  # the service's store address in the M5.1 system description


def loaded(path):
    """Return an ELF's entry point and its loadable segments.

    Each segment is its address, flags, memory size and file bytes.
    """
    elf = Path(path).read_bytes()
    entry, table = struct.unpack_from("<QQ", elf, 24)
    stride, count = struct.unpack_from("<HH", elf, 54)
    require(elf[:6] == b"\x7fELF\x02\x01" and stride == 56, "unexpected ELF header")
    segments = []
    for i in range(count):
        kind, flags, offset, va, _, size, memory, _ = struct.unpack_from(
            "<II6Q", elf, table + i * stride)
        if kind == 1:
            require(size <= memory and offset + size <= len(elf), "unexpected ELF segment")
            segments.append((va, flags, memory, elf[offset:offset + size]))
    return entry, segments


def named(cap, names):
    """Replace a physical address with the object's name, or report it as unknown."""
    unknown = f"unknown {cap['pa']:#x}" if "pa" in cap else "unknown"
    entry = dict(type=cap["type"], object=names.get((cap["type"], cap.get("pa")), unknown))
    if "badge" in cap:
        entry["badge"] = hex(cap["badge"])
    if "rights" in cap:
        entry["rights"] = cap["rights"]
    return entry


def decode(remote):
    remote.ok("Qqemu.PhyMemMode:1")
    walker = Walker(remote.read)
    walker.tcb_offset = 1024
    initialiser = pointer(walker.words(CURRENT)[0], 1024)
    setup = walker.slots(initialiser - 1024, 5)[0]
    leaves, pages, names = {}, {}, {}
    for cap in walker.slots(setup["pa"], 1 << setup["radix"]).values():
        if cap["type"] != "tcb" or cap["pa"] == initialiser:
            continue
        fields = walker.words(cap["pa"] + 0x338, 18)
        role = ROLES.get(fields[12])
        require(role and role not in leaves, f"unexpected thread with priority {fields[12]}")
        require(fields[1] == 0, f"{role}: started before inspection")
        roots = walker.slots(cap["pa"] - 1024, 5)
        leaf = walker.slots(roots[0]["pa"], 1 << roots[0]["radix"])
        if role != "monitor":  # The monitor's root is its leaf.
            require(set(leaf) == {0} and leaf[0]["type"] == "cnode",
                    f"{role}: unexpected root CNode")
            shape = [(node["guard"], node["guard_bits"], node["radix"])
                     for node in (roots[0], leaf[0])]
            require(shape == [(0, 0, 6), (0, 49, 9)], f"{role}: slot numbers resolve differently")
            leaf = walker.slots(leaf[0]["pa"], 1 << leaf[0]["radix"])
            names["notification", pointer(fields[5], 64)] = role
            names["vspace", roots[1]["pa"]] = role
            names["reply", leaf.get(4, {}).get("pa")] = role
        if role == "service":
            names["endpoint", leaf.get(1, {}).get("pa")] = role
        leaves[role] = leaf
        pages[role] = walker.space(roots[1]["pa"])["pages"]
    require(set(leaves) == set(ROLES.values()), "missing child thread")
    # Name these last, so a component that holds one is not taken for its owner.
    monitor = leaves["monitor"]
    names["endpoint", monitor[1]["pa"]] = names["reply", monitor[2]["pa"]] = "monitor"
    store = pages["service"].get(STORE, {}).get("pa")
    return dict(
        slots={role: {str(slot): named(cap, names) for slot, cap in leaves[role].items()}
               for role in ("A", "B", "service")},
        store=[dict(holder=role, address=hex(va), rights=page["rights"])
               for role, space in pages.items() for va, page in space.items()
               if page["pa"] == store])


def read(directory, qemu_sha):
    """Boot an image and stop before any child first runs."""
    client, guest = socket.socketpair()
    with client, guest, subprocess.Popen(qemu_command(qemu_sha), cwd=directory, stdin=guest,
                                         stdout=guest, stderr=subprocess.PIPE) as vm:
        guest.close()
        try:
            remote = Remote(client)
            remote.deadline = time.monotonic() + 30
            remote.stop("?")
            breakpoint(remote, START_THREADS)
            return decode(remote)
        finally:
            vm.kill()


def describe(cap):
    text = f"{cap['type']} to {cap['object']}"
    if "badge" in cap:
        text += f", badge {cap['badge']}"
    if "rights" in cap:
        text += f", rights {', '.join(cap['rights']) or 'none'}"
    return text


def differences(contract, actual):
    """Name every departure from the contract. An empty list means they match."""
    found = []
    for holder in sorted(contract["slots"].keys() | actual["slots"].keys()):
        listed, held = contract["slots"].get(holder, {}), actual["slots"].get(holder, {})
        for slot in sorted(listed.keys() | held.keys(), key=int):
            where = f"{holder} slot {slot}"
            if slot not in listed:
                found.append(f"{where}: unlisted {describe(held[slot])}")
            elif slot not in held:
                found.append(f"{where}: missing {describe(listed[slot])}")
            elif listed[slot] != held[slot]:
                found.append(f"{where}: expected {describe(listed[slot])}; "
                             f"found {describe(held[slot])}")
    store = contract["store"]
    listed = [dict(holder=holder, address=store["address"], rights=store["rights"])
              for holder in store["holders"]]
    for kind, mappings, other in (("unlisted", actual["store"], listed),
                                  ("missing", listed, actual["store"])):
        found += [f"{item['holder']}: {kind} store mapping at {item['address']}, "
                  f"rights {', '.join(item['rights']) or 'none'}"
                  for item in mappings if item not in other]
    return found
