"""Independent policy and sealed-image checks for the one-thread handover."""

from hashlib import sha256
import json
from pathlib import Path

from probe import PAGE, require
import guest_abi
from cpu_profile import IMAGE

CONTRACT = "d4a5167ff26464c11d2931fa6ae70c4b0257bf7a1ca2d40d774b561d0a3f6d64"
PREFIX = "772dd8ddcc7b76af203e97f2915c283ecba1af950efb161d664a3d01822c0bf7"


def contract():
    raw = Path(__file__).with_name("contract-v3.json").read_bytes()
    require(sha256(raw).hexdigest() == CONTRACT, "unreviewed single-thread contract")
    return json.loads(raw)


def decode_image(image):
    require(sha256(image).hexdigest() == IMAGE and sha256(image[:-4*PAGE]).hexdigest() == PREFIX,
            "unsupported single-thread image or setup")
    pages = [image[i:i+PAGE] for i in range(len(image)-5*PAGE, len(image), PAGE)]
    require(pages[2] == bytes(PAGE) and pages[4][8:16] == b"KUZEBOOT"[::-1],
            "single-thread stack or marker")
    done = pages[4][:8] + b"KUZEDONE"[::-1] + pages[4][16:]
    return dict(calls=guest_abi.decode_calls(pages[1], expected=24),
                hashes=[sha256(p).hexdigest() for p in pages], done=sha256(done).hexdigest())


def check_calls(policy, calls):
    require(len(calls) == 24, "short handover")
    setup = [(19, 46, [3], [0x400000, 2, 3]), (20, 46, [3], [0x401000, 2, 7]),
             (21, 46, [3], [0x402000, 3, 7]), (22, 47, [], []), (23, 47, [], [])]
    require(calls[:5] == setup, "setup protections or unmap")
    layout = [(8, 0, 256, 1), (11, 0, 257, 4), (9, 0, 261, 3), (4, 6, 264, 1), (3, 0, 265, 1)]
    require(calls[5:10] == [(51, 1, [2], [kind, bits, 0, 0, dest, n])
                             for kind, bits, dest, n in layout], "extra or substituted object")
    target = guest_abi.policy_pages(policy, "task")
    require(calls[10] == (6, 54, [256], []) and calls[11:15] == [
        (slot, 44, [256], [target[frame][0], 3])
        for slot, frame in enumerate((22, 22, 263, 263), 257)], "handover address space")
    for i, frame in enumerate((22, 23, 261, 262, 263), 15):
        va, access = target[frame]
        require(calls[i] == (frame, 46, [256], [va, *{"rx": [2, 3], "rw": [3, 7]}[access]]),
                "handover mapping")
    t = policy["task"]
    require(calls[20:] == [
        (264, 21, [2], [1, 6, 265, 64, 2]),
        (18, 33, [14], [t["budget_us"], t["period_us"], 0, 0, 0]),
        (1, 8, [1, 14, 0], [t["maximum_priority"], t["priority"]]),
        (1, 5, [264, 256, 263], [58, 0, target[263][0]])], "grant, scheduling or self-Configure")
