"""Verify the v2 release guest independently of the builder and its reports."""

from functools import partial
from hashlib import sha256
import json
import struct

from guest_abi import (ACCESS, BOOT, DISPATCH, HEADER, IPC, KERNEL, ROOT, check_boot,
                       decode_calls as decode_page, original, policy_pages, profile)
from probe import PAGE, require
from reconcile import aliases

CONTRACT = "a0a23922dd2d7e3498f953d24249828d646cc092eb94791ad9e875693bee2c51"
IMAGE = "e56993e67cbb4221e3bb28b9af4aee64e13735c774a105c2ab70baaa6f67ce19"
TEXT = 0x200000
decode_calls = partial(decode_page, expected=31)


def contract(raw):
    require(sha256(raw).hexdigest() == CONTRACT, "unreviewed v2 contract")
    return json.loads(raw)


def decode_image(image):
    header = struct.unpack_from("<16Q", image, 0xb010)
    require(header == (0x5e14dead14de5ead, 0x243080, 0xffc0000000, BOOT, BOOT + 5 * PAGE,
                       BOOT - ROOT, ROOT, 2, 0x60000000, 0x23e000, 0, 1, BOOT, 5 * PAGE,
                       0x23e000, 1) and len(image) == 0xb010 + header[1], "release regions")
    require(sha256(image).hexdigest() == IMAGE, "unreviewed release image")
    payload = image[0xb090 + header[9]:]
    pages = [payload[i:i + PAGE] for i in range(0, len(payload), PAGE)]
    require(pages[2] == bytes(PAGE) and pages[4][8:16] == b"KUZEBOOT"[::-1],
            "initial page contents")
    done = pages[4][:8] + b"KUZEDONE"[::-1] + pages[4][16:]
    return dict(calls=decode_calls(pages[1]), hashes=[sha256(p).hexdigest() for p in pages],
                done=sha256(done).hexdigest())


def check_calls(policy, calls):
    """Check all construction operations against policy and the pinned seL4 ABI."""
    require(len(calls) == 31, "incomplete construction")
    mappings = {**policy_pages(policy, "initialiser"), **policy_pages(policy, "task")}
    for index, frame in zip((0, 1, 2, 17, 18, 19, 20, 21), (19, 20, 21, 22, 23, 261, 262, 263)):
        va, access = mappings[frame]
        attrs = {"rx": [2, 3], "r": [2, 7], "rw": [3, 7]}[access]
        require(calls[index] == (frame, 46, [3 if frame < 22 else 256], [va, *attrs]),
                f"page invocation for {frame}")
    require(calls[3:5] == [(22, 47, [], []), (23, 47, [], [])], "frame handoff")
    allocations = [(8, 0, 256, 1), (11, 0, 257, 4), (9, 0, 261, 3), (1, 0, 264, 1),
                   (4, 6, 265, 2), (5, 8, 267, 1), (3, 0, 268, 1)]
    require(calls[5:12] == [(51, 1, [2], [kind, bits, 0, 0, dest, n])
                            for kind, bits, dest, n in allocations], "object allocation")
    require(calls[12] == (6, 54, [256], []) and
            calls[13:17] == [(i, 44, [256], [va, 3])
                             for i, va in enumerate((TEXT, TEXT, IPC, IPC), 257)], "address space")
    task = policy["task"]
    require(calls[22:24] == [(265, 21, [2], [1, 6, 268, 64, 2]),
                              (266, 21, [2], [1, 6, 1, 64, 15])], "slot grants")
    require(calls[24:28] == [
        (18, 33, [267], [task["budget_us"], task["period_us"], 0, 0, 0]),
        (264, 5, [265, 256, 263], [58, 0, IPC]),
        (264, 8, [1, 267, 0], [task["maximum_priority"], task["priority"]]),
        (264, 3, [], [0, 2, TEXT, IPC - PAGE])], "task configuration")
    require(calls[28:] == [(264, 13, [], []), (1, 11, [0, 266, 3], [58, 0]),
                            (1, 12, [], [])], "retirement sequence")


def expected_caps(boot):
    """Reconcile the retired boot table including the sole untyped watermark change."""
    slots = original(boot).copy()
    slots[22] = dict(slots[22], asid=2, va=TEXT)
    slots[23] = dict(slots[23], asid=2, va=TEXT + PAGE)
    base = slots[51]["pa"]
    # 8 KiB root, four tables, three pages, 2 KiB each for TCB and both
    # CNodes, one 256-byte SC and a 64-byte notification. No alignment holes.
    slots[51] = dict(slots[51], free_index=0xa940 // 16)
    slots[256] = dict(type="vspace", pa=base, asid=2)
    for i, va in enumerate((0, TEXT, IPC & ~((1 << 30)-1), IPC & ~((1 << 21)-1))):
        slots[257+i] = dict(type="page_table", pa=base+0x2000+i*PAGE, asid=2, va=va)
    for i, va in enumerate((IPC-3*PAGE, IPC-2*PAGE, IPC)):
        slots[261+i] = dict(type="frame", pa=base+0x6000+i*PAGE, asid=2, va=va, rights=ACCESS["rw"])
    slots[264] = dict(type="tcb", pa=base+0x9400)
    for i in (265, 266):
        slots[i] = dict(type="cnode", pa=base+0x9800+(i-265)*2048, radix=6, guard=0, guard_bits=0)
    slots[267] = dict(type="sched_context", pa=base+0xa800, size_bits=8)
    slots[268] = dict(type="notification", pa=base+0xa900, badge=0, rights=["receive", "send"])
    return slots


def check_stop(policy, spec, snapshot, caps, waiting):
    require(snapshot["dispatcher"] == DISPATCH, "unexpected syscall dispatcher")
    require(original(snapshot) == caps, "retired boot table or allocation drift")
    require(not aliases(snapshot), "shared physical frame")
    task = policy["task"]
    threads = snapshot["threads"]
    root, child = threads["initialiser"], threads["task"]
    require(root["state"] == 0 and root["pa"] == caps[1]["pa"], "setup active or substituted")
    require(child["pa"] == caps[264]["pa"] and child["state"] == (6 if waiting else 1)
            and not child["notification"], "task state or binding")
    require(child["priority"] == task["priority"] and child["max_priority"] == task["maximum_priority"]
            and child["budget_ticks"] == task["budget_us"] * 62500 // 1000
            and child["sc_badge"] == child["domain"] == child["affinity"] == 0, "task scheduling")
    if not waiting:
        require(child["pc"] == TEXT and child["sp"] == snapshot["stop"]["sp"] == IPC - PAGE,
                "task entry")
    else:
        require(child["pc"] == 0x200174 and child["blocked_on"] == caps[268]["pa"],
                "unexpected wait site or notification")
    nodes = snapshot["cnodes"]
    require(set(nodes) == {caps[i]["pa"] for i in (2, 265, 266)}, "unexpected CNode")
    require(nodes[caps[266]["pa"]]["slots"] == {1: caps[1]}, "setup still has authority")
    recv = task["slots"]["1"]
    require(nodes[caps[265]["pa"]]["slots"] ==
            {1: dict(caps[268], rights=recv["rights"], badge=recv["badge"])}, "task authority")
    for role, node, vs, ipc, sc, tables in (
            ("initialiser", 266, 3, 10, 14, (16, 17)),
            ("task", 265, 256, 263, 267, (257, 258, 259, 260))):
        thread = threads[role]
        require(thread["slots"] == {0: dict(caps[node], guard_bits=58), 1: caps[vs],
                                    2: dict(caps[ipc], asid=0)}
                and thread["sc"] == caps[sc]["pa"] and thread["ipc_buffer"] == caps[ipc]["va"],
                f"{role} internal authority")
        space = snapshot["spaces"][role]
        tree = {caps[vs]["pa"]: dict(shift=30, va=0)}
        for i, slot in enumerate(tables):
            tree[caps[slot]["pa"]] = dict(shift=12 if i % 2 else 21, va=caps[slot]["va"])
        require(space["tables"] == tree, f"{role} page tables")
        expected = policy_pages(policy, role)
        require(set(space["pages"]) == {va for va, _ in expected.values()}, f"{role} page set")
        for slot, (va, access) in expected.items():
            page = space["pages"][va]
            require(page["pa"] == caps[slot]["pa"] and caps[slot]["va"] == va
                    and page["rights"] == ACCESS[access] and page["cached"], f"{role} page {va:#x}")
            if 19 <= slot <= 23:
                digest = spec["done"] if waiting and slot == 23 else spec["hashes"][slot-19]
                require(page["sha256"] == digest, f"{role} page contents {va:#x}")
            elif role == "task" and not waiting:
                require(page["sha256"] == sha256(bytes(PAGE)).hexdigest(), "nonzero task memory")


def verify(policy, spec, live):
    check_calls(policy, spec["calls"])
    trace = live["trace"]
    require(len(trace) == 31, "missing setup calls")
    actual = struct.pack("<Q", len(trace)) + b"".join(struct.pack("<11Q", *row) for row in trace)
    require(decode_calls(actual.ljust(PAGE, b"\0")) == spec["calls"], "setup call drift")
    check_boot(live["boot"], spec)
    caps = expected_caps(live["boot"])
    check_stop(policy, spec, live["entry"], caps, False)
    check_stop(policy, spec, live["wait"], caps, True)
    return dict(policy_to_plan="MATCH", setup_calls=len(trace), plan_to_installed="MATCH", policy_to_installed="MATCH",
                setup="inactive with self TCB only", shared_frames=0, writable_executable=0,
                task="receive only, unbound", init="marker changed, blocked on notification")
