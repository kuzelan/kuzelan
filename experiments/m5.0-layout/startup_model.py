"""M5.1 handover state space and checks on the compiled call history."""

from collections import Counter
from hashlib import sha256
import json

from policy import require

ROLES = ("A", "B", "monitor", "service")
SLOTS = (212, 213, 214, 215)
CHILDREN = 0b1111
# One object pool, four VSpaces, four configured threads, four leaf CNodes,
# three second-level roots. The monitor has only one CNode.
COMPLETE = (1 << 16) - 1
SETUP = 183
TOTAL = SETUP + len(ROLES) + 1
# Rows are [svc PC, CPtr, MessageInfo, all used message words, extra CPtrs].
TRACE = "ff9dddcebadace1349871dcf7e535d4459acc4e609c717e46532d4b86367b5b8"


def invariant(ready, released, ran):
    require(not released or ready == COMPLETE, "release before complete setup")
    require(ran & ~released == 0, "dispatch before successful release")


def explore(guard=COMPLETE):
    """Exhaust all completion orders, resumes, first dispatches and stops.

    Stage completions are monotone. Every unfinished stage includes its
    partial prefixes. Repeated dispatch and arbitrary pauses are stutters
    under the authority-preservation premise checked separately below.
    """
    todo = [(0, 0, 0, False)]
    seen = set()
    stops = 0
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        ready, released, ran, stopped = state
        invariant(ready, released, ran)
        # An error at the next step stops the initialiser only. Already
        # released children may run after it stops or before another resume.
        if stopped:
            stops += 1
        else:
            todo.append((ready, released, ran, True))
            remaining = COMPLETE ^ ready
            while remaining:
                bit = remaining & -remaining
                todo.append((ready | bit, released, ran, False))
                remaining ^= bit
            if ready & guard == guard:
                for i in range(4):
                    if not released & (1 << i):
                        todo.append((ready, released | (1 << i), ran, False))
        for i in range(4):
            if released & ~ran & (1 << i):
                todo.append((ready, released, ran | (1 << i), stopped))
    # With full setup each child has three possibilities, unreleased,
    # released but never dispatched, or dispatched. Each cut can stop.
    require(stops == (1 << 16) - 1 + 3**4 and len(seen) == 2 * stops,
            "incomplete startup exploration")
    return dict(states=len(seen), stopped=stops)


def check_history(calls):
    """Recover completion cuts independently of the start_threads stop."""
    require(len(calls) == TOTAL, "incomplete call trace")
    ready = released = 0
    counts = Counter()
    cuts = []
    for index, (_, slot, tag, words, caps) in enumerate(calls):
        label = tag >> 12
        counts[label] += 1
        if label == 1 and counts[1] == 58:  # Untyped_Retype
            ready |= 1
        elif label == 46:  # ARM_Page_Map, counted for the target VSpace
            domain = caps[0] - 175
            require(domain in range(4), "unexpected VSpace")
            counts["page", domain] += 1
            if counts["page", domain] == (5, 5, 8, 6)[domain]:
                ready |= 1 << (1 + domain)
        elif label == 3:  # final TCB_WriteRegisters, resumeTarget must be off
            require(words[:4] == [0, 36, 0x200000, 0xffffffe000],
                    "register write may activate or misconfigure child")
            ready |= 1 << (5 + SLOTS.index(slot))
        elif label in (21, 22):  # CNode_Copy / Mint
            if 171 <= slot <= 174:
                domain = slot - 171
                counts["leaf", domain] += 1
                if counts["leaf", domain] == (4, 4, 5, 3)[domain]:
                    ready |= 1 << (9 + domain)
            elif slot in (209, 210, 211):
                ready |= 1 << (13 + slot - 209)
        elif label == 13:  # TCB_Resume
            released |= 1 << SLOTS.index(slot)
        elif label == 12:
            require(slot == 1 and released == CHILDREN, "unexpected suspension")
        invariant(ready, released, 0)
        cuts.append([ready, released])
        require((ready == COMPLETE) == (index >= SETUP - 1),
                "wrong setup completion point")
    require(released == CHILDREN and counts[13] == 4 and counts[12] == 1,
            "missing release or retirement")
    # Covers argument values and ordering, including scheduling contexts,
    # fault badges, all registers and every partial prefix within a stage.
    require(sha256(json.dumps(calls, separators=(",", ":")).encode()).hexdigest() == TRACE,
            "different compiled initialiser calls")
    return cuts


def check_authority(snapshot, init_pages):
    """No child has a setup cap or a cap-carrying route. Monitor TCBs are trusted."""
    children = snapshot["children"]
    require(set(children) == set(ROLES), "wrong startup participants")
    frames = set()
    payload = []
    for i, role in enumerate(ROLES):
        child = children[role]
        require(child["original_slot"] == SLOTS[i] and child["state"] == 0,
                "wrong child slot or runnable at release barrier")
        for cap in child["leaf"].values():
            if role == "monitor" and cap["type"] == "tcb":
                require(cap["pa"] in {children[x]["tcb"] for x in ("A", "B", "service")},
                        "monitor controls initialiser")
                continue
            require(cap["type"] in ("vspace", "notification", "endpoint", "reply")
                    and "grant" not in cap.get("rights", []), "setup or transfer right")
        size = 6 if role == "monitor" else 2
        payload.extend(child["space"][0x200000 + n * 4096]["pa"] for n in range(size))
        for page in child["space"].values():
            require(page["pa"] not in frames, "child frame alias")
            frames.add(page["pa"])
    aliases = [va for va, page in init_pages.items() if page["pa"] in frames]
    require(sorted(aliases) == list(range(0x253000, 0x25f000, 4096)),
            "initialiser aliases outside image payload or missing image page")
    require([init_pages[va]["pa"] for va in sorted(aliases)] == payload,
            "initialiser alias does not point to a child image page")
    return sorted(aliases)
