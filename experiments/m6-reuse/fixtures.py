"""The four M6.4 tables: how each service is edited and what both applications must then see."""

import struct

from jobs import DENIED, MISSING, REQUESTS as QUEUE_REQUESTS, UNSET, VALUE, expected
from authority import require

# init writes the table. Each edit is an address, the instruction there and its replacement.
EDITS = {
    "original": None,
    "a0_zero": (0x200020, 0x5280016b, 0x5280000b),  # A0's value: mov w11, #11 becomes #0
    "b0_absent": (0x20002c, 0xd2800028, 0xd2800008),  # B0's tag: mov x8, #1 becomes #0
    "repeated": None,
}
REQUEST_TAG, REPLY_TAG = 0x4b5 << 12 | 1, 0x4b6 << 12 | 2
# Each caller's requests in order, as claimed tenant and key.
REQUESTS = {
    "read": {"A": [(0, 0), (0, 2)], "B": [(1, 0)]},
    "claim": {"A": [(1, 0)], "B": [(1, 0)]},
    "queue": QUEUE_REQUESTS,
}
# Written by hand from the contract: caller, claimed tenant and key, then the answer.
ORIGINAL = {("A", 0, 0): (VALUE, 11), ("A", 0, 2): (MISSING, 0), ("A", 1, 0): (DENIED, 0),
            ("B", 1, 0): (VALUE, 22)}
ANSWERS = {
    "original": ORIGINAL,
    "a0_zero": ORIGINAL | {("A", 0, 0): (VALUE, 0)},
    "b0_absent": ORIGINAL | {("B", 1, 0): (MISSING, 0)},
    "repeated": ORIGINAL,
}
# The queue's mode and admitted jobs for A and B, from its brief.
ADMITTED = {"original": [(1, 11), (1, 22)], "a0_zero": [(2, 0), (1, 22)],
            "b0_absent": [(1, 11), (3, 4)], "repeated": [(1, 11), (1, 22)]}
# Store is [[Option<u32>; 3]; 2], tenant then key. Each cell is a tag word, 1 if present,
# then the value word. The absent B0 keeps its old value behind an empty tag.
CELLS = [(1, 11), (1, 111), (0, 0), (1, 22), (1, 222), (0, 0)]
TABLES = {"original": CELLS, "a0_zero": [(1, 0), *CELLS[1:]],
          "b0_absent": [*CELLS[:3], (0, 22), *CELLS[4:]], "repeated": CELLS}


def edit(elf, change):
    """Return the accepted service ELF with at most one instruction word replaced."""
    if change is None:
        return elf
    address, old, new = change
    at = address - 0x200000 + 0x10000  # the text segment's address and file offset
    found, = struct.unpack_from("<I", elf, at)
    require(found == old, f"service holds {found:#x} at {address:#x}, expected {old:#x}")
    return elf[:at] + struct.pack("<I", new) + elf[at + 4:]


def recorded(workload, answers):
    """Return each client's whole result array, laid out as in client.rs, probe.rs or the brief."""
    if workload == "queue":
        return {role: expected(replies) for role, replies in answers.items()}
    b = (2, 1, REPLY_TAG, *answers["B"][0], *[UNSET] * 11)
    if workload == "claim":
        return dict(A=(2, REQUEST_TAG, 1, REPLY_TAG, *answers["A"][0], UNSET, UNSET), B=b)
    a0, a2 = answers["A"]
    return dict(A=(2, 0, REPLY_TAG, *a0, *[UNSET] * 3, 2, 2 << 8, REPLY_TAG, *a2, *[UNSET] * 3),
                B=b)


def check_run(fixture, workload, seen):
    """Compare one run with the answers, client results and store page written above."""
    answers = {role: [ANSWERS[fixture][role, *request] for request in asked]
               for role, asked in REQUESTS[workload].items()}
    for role, asked in REQUESTS[workload].items():
        calls = [call for call in seen["calls"] if call["caller"] == role]
        require([call["request"] for call in calls]
                == [(REQUEST_TAG, tenant | key << 8) for tenant, key in asked],
                f"{role}: other requests")
        replies = [call["reply"] for call in calls]
        require(replies == [(REPLY_TAG, *answer) for answer in answers[role]],
                f"{role}: other replies {replies}")
    require(seen["trace_count"] == len(seen["calls"]), "service counted other calls")
    for role, words in recorded(workload, answers).items():
        require(seen["results"][role] == words,
                f"{role}: recorded {seen['results'][role]}, expected {words}")
    if workload == "queue":
        found = [seen["results"][role][3:5] for role in "AB"]
        require(found == ADMITTED[fixture], f"other modes or admitted jobs {found}")
    store = b"".join(struct.pack("<II", *cell) for cell in TABLES[fixture]).hex()
    require(seen["store"] == store, f"store is {seen['store']}, expected {store}")
