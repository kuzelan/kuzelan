"""M3.6. Narrow the pinned v3 boot settings and check the effective EL0 policy."""

from binascii import unhexlify
from hashlib import sha256
import json
from pathlib import Path
import struct
import xml.etree.ElementTree as ET

from probe import PAGE, require

CONTRACT = "00f81183b6df53e8e8dfc638c199fab3188a826719bd5e8dcdb3713abe0e2310"
STOCK = "ca6ad84b201d1186a5ac5ffb0dba6b4f123ab9871322acc757b97ea4a1e5edc8"
IMAGE = "e1b86704609baa72e0449207b259c3fb26d99319e8fb9f897962f1fe2bb3b168"
KERNEL = "5414aa729abd27ddcfca60c97f1f14830d164fbd5801bb2e09450f34233e91b0"
START = 0xb090  # First payload in the two-region loader. Kernel starts at PA 0x60000000.

# Offsets within .boot only. MOVZ/MOVK immediates occupy bits 5..20.
# Clear SCTLR_EL1.UCT and UCI, then both timer exports in each init path.
CLEAR = ((0x368, 1 << 15), (0x36c, 1 << 10),
         (0x3e8, 0x201), (0x3f0, 3), (0x1fc8, 0x201), (0x1fd0, 3))


def restrict(stock):
    """Derive one local research image. Keep the SDK and old image unchanged."""
    require(sha256(stock).hexdigest() == STOCK, "unreviewed stock v3")
    data = bytearray(stock)
    for offset, flags in CLEAR:
        pos = START + offset
        word, = struct.unpack_from("<I", stock, pos)
        mask = flags << 5
        require(word & mask == mask, "missing export bits")
        struct.pack_into("<I", data, pos, word & ~mask)
    require(sha256(data[START:-5*PAGE]).hexdigest() == KERNEL
            and sha256(data).hexdigest() == IMAGE, "unexpected restricted v3")
    return bytes(data)


def contract():
    raw = Path(__file__).with_name("platform-v3.json").read_bytes()
    require(sha256(raw).hexdigest() == CONTRACT, "unreviewed platform contract")
    return json.loads(raw)


def register_map(remote):
    # QEMU register numbers depend on its build. Resolve them by name once
    # per VM, within Remote's existing wall clock and packet size limits.
    data = bytearray()
    for _ in range(64):
        part = remote.packet(f"qXfer:features:read:system-registers.xml:{len(data):x},300")
        require(part[:1] in (b"m", b"l") and 1 < len(part) <= 769, "incomplete CPU description")
        data.extend(part[1:])
        if part[:1] == b"l":
            break
    else:
        raise ValueError("oversize CPU description")
    try:
        regs = ET.fromstring(data).findall("reg")
    except ET.ParseError as exc:
        raise ValueError("malformed CPU description") from exc
    # QEMU 8.2.2 uses the short Arm names. Check uniqueness after translation.
    aliases = {"SCTLR": "SCTLR_EL1", "CNTKCTL": "CNTKCTL_EL1"}
    wanted = contract()["registers"]
    result = {}
    for item in regs:
        name = item.get("name")
        name = aliases.get(name, name)
        if name in wanted:
            number = int(item.attrib["regnum"])
            require(item.get("bitsize") == "64" and name not in result
                    and 0 <= number < 4096 and number not in result.values(), "ambiguous CPU register")
            result[name] = number
    require(result.keys() == wanted.keys(), "missing CPU register")
    return result


def read(remote):
    if not hasattr(remote, "cpu_registers"):
        remote.cpu_registers = register_map(remote)
    values = {}
    for name, number in remote.cpu_registers.items():
        data = remote.packet(f"p{number:x}")
        require(len(data) == 16, "short CPU register")
        values[name] = int.from_bytes(unhexlify(data), "little")
    return values


def check(live, *, through_wait, stock=False):
    policy = contract()
    expected = {name: int(value, 16) for name, value in policy["registers"].items()}
    if stock:
        expected.update(SCTLR_EL1=0x34d59824, CNTKCTL_EL1=0x201, CNTHCTL_EL2=3)
    for stop in policy["at"] if through_wait else policy["at"][:-1]:
        require(live[stop]["cpu"] == expected, f"unexpected platform authority at {stop}")
