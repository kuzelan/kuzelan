"""Read the quiet M2 loader's embedded capDL, independently of the builder report.

Only the pinned Microkit 2.4.0 debug image is supported. See docs/verification/M3.md
for the loader, Rust types and archive layout used to interpret these bytes.
"""

import hashlib
import struct

from probe import require


IMAGE_SHA256 = "0485fc107f7a1bf22bf8ea5fdf8a9872ef2c3d766984ec138c5c4a5f1883dfcd"
TYPES = {1: "endpoint", 2: "notification", 3: "cnode", 4: "tcb", 7: "frame",
         8: "page_table", 17: "sched_context", 18: "reply"}
PAGE = 4096


def _payloads(image):
    # The sole loader PT_LOAD has p_memsz 0xd010. LoaderHeader64 follows.
    header = 0xD010
    magic, size, _, start, end, delta, _, count = struct.unpack_from("<8Q", image, header)
    require(magic == 0x5E14DEAD14DE5EAD and size == len(image) - header and count == 7,
            "unsupported Microkit loader header")
    regions = {}
    base = header + 64 + 32 * count
    cursor = previous_end = 0
    for i in range(count):
        pa, length, offset, kind = struct.unpack_from("<4Q", image, header + 64 + i * 32)
        require(kind == 1 and pa >= previous_end and offset == cursor and length > 0,
                "invalid loader region")
        cursor += length
        previous_end = pa + length
        if i:  # The first region holds the kernel.
            require(start <= pa and previous_end <= end, "outside initialiser")
            regions[pa - delta] = image[base + offset:base + cursor]
    require(base + cursor == len(image) and start - delta in regions, "missing image payload")
    # Initialiser ELF symbols sel4_phdrs_patched__vaddr and __phnum.
    require(len(regions[start - delta]) >= 0x5B0A, "missing patched symbols")
    phaddr, n = struct.unpack_from("<QH", regions[start - delta], 0x5B00)
    table = regions.get(phaddr, b"")
    require(n == 9 and len(table) == n * 56, "bad initialiser program headers")
    headers = list(struct.iter_unpack("<II6Q", table))
    require([h[0] for h in headers] == [1, 1, 1, 1, 0x64C34003, 1, 0x64C34004, 6, 1],
            "unsupported initialiser segments")
    for kind, _, _, va, _, filesz, memsz, _ in headers:
        require(va in regions and filesz == memsz == len(regions[va]), "inconsistent load size")
    require(all(headers[i][1:] == headers[i + 1][1:] for i in (3, 5, 7)),
            "capDL metadata differs from load segment")
    spec_va, frame_va = headers[4][3], headers[6][3]
    spec, frames = regions[spec_va], regions[frame_va]
    require(len(spec) == 5104 and len(frames) == 8 * PAGE, "unsupported capDL payloads")
    return spec, frames, frame_va, start - delta, delta


def _vector(data, field, stride, limit):
    # rkyv 0.8, little-endian, signed 32-bit self-relative pointer + u32 count.
    delta, count = struct.unpack_from("<iI", data, field)
    start = field + delta
    end = start + stride * count
    require(0 <= start <= end <= limit and start % 8 == 0, "invalid archived vector")
    return range(start, end, stride)


def _flags(data, pos, names):
    values = data[pos:pos + len(names)]
    require(len(values) == len(names) and all(v in (0, 1) for v in values), "invalid cap flag")
    return [name for name, enabled in zip(names, values) if enabled]


def _slot(data, pos, names, objects):
    # ArchivedCapTableEntry contains a u32 slot and an 8-byte-aligned variant.
    slot, tag = struct.unpack_from("<I4xB", data, pos)
    wide = tag in (1, 2, 3)
    target, = struct.unpack_from("<I", data, pos + (16 if wide else 12))
    require(tag in TYPES and target < len(names), "unknown cap or target")
    name = names[target]
    require(objects[name]["type"] == TYPES[tag], "cap type disagrees with object")
    cap = {"target": name}
    if wide:
        value, = struct.unpack_from("<Q", data, pos + 24)
        if tag == 3:
            cap.update(guard=value, guard_bits=data[pos + 32])
        else:
            rights = _flags(data, pos + 32, ("receive", "send", "grant", "grant_reply"))
            cap.update(badge=value, rights=rights)
    elif tag in (7, 18):
        rights = _flags(data, pos + 16, ("read", "write", "grant", "grant_reply"))
        if tag == 7:
            attrs = _flags(data, pos + 20, ("cached", "execute"))
            cap["cached"] = "cached" in attrs
            if "execute" in attrs:
                rights.append("execute")
        cap["rights"] = rights
    return str(slot), cap


def _objects(spec, frames, frame_pa):
    # The final 112 bytes hold ArchivedSpec. No IRQs, domain overrides, ASID
    # slots or untyped covers are present in this profile.
    root = len(spec) - 112
    records = _vector(spec, root, 64, root)
    origins = _vector(spec, root + 96, 8, root)
    require(len(records) == len(origins) == 34 and records.stop == origins.start and
            origins.stop == root and spec[root + 88] == 1 and
            struct.unpack_from("<II", spec, root + 72) == (0, len(records)),
            "unexpected root objects")
    require(not any(spec[root + 12:root + 64]) and
            all(not any(spec[root + i:root + i + 4]) for i in (68, 84)),
            "unsupported global authority")
    objects = {}
    vectors = {}
    occupied = 0
    for i, (p, origin) in enumerate(zip(records, origins)):
        # All names in this archive are out-of-line strings shorter than 64 bytes.
        present, length, offset = struct.unpack_from("<B3xIi", spec, p)
        length -= 128
        begin = p + 4 + offset
        require(present == 1 and 8 < length < 64 and 0 <= begin <= records.start - length,
                "invalid object name")
        name = spec[begin:begin + length].decode("ascii")
        tag = spec[p + 16]
        require(tag in TYPES and name not in objects, "unknown or duplicate object")
        obj = dict(id=i, type=TYPES[tag], slots={})
        objects[name] = obj
        if tag == 3:
            obj["radix"] = spec[p + 20]
            vectors[name] = p + 24
        elif tag == 8:
            ept, is_root, defined, level = spec[p + 20:p + 24]
            require(not ept and defined == 1 and level in (1, 2, 3) and is_root == int(level == 1),
                    "unsupported page table")
            obj.update(level=level, is_root=bool(is_root))
            vectors[name] = p + 24
        elif tag == 4:
            vectors[name] = p + 20
            extra = p + 28 + struct.unpack_from("<i", spec, p + 28)[0]
            require(0 <= extra <= records.start - 64 and extra % 8 == 0, "invalid TCB info")
            ipc, affinity, priority, maximum, fpu, resume, domain, number, pc, sp = (
                struct.unpack_from("<QQ6B2xQQ", spec, extra))
            require(max(fpu, resume, domain) <= 1 and not any(spec[extra + 44:extra + 64]),
                    "unexpected TCB attributes, registers or fault endpoint")
            obj.update(ipc_buffer=ipc, affinity=affinity, priority=priority, max_priority=maximum,
                       fpu_disabled=bool(fpu), resume=bool(resume), domain=number if domain else None,
                       pc=pc, sp=sp)
        elif tag == 7:
            require(spec[p + 24] == 12 and spec[p + 32] == 0, "unsupported frame")
            if spec[p + 48] == 1:
                index, = struct.unpack_from("<Q", spec, p + 56)
                start = index * PAGE
                require(start + PAGE <= len(frames), "missing embedded frame")
                digest = hashlib.sha256(frames[start:start + PAGE]).hexdigest()
                obj.update(index=index, pa=frame_pa + start, sha256=digest)
            else:
                require(spec[p + 48] == 0 and not any(spec[p + 56:p + 60]), "unsupported frame fill")
        elif tag == 17:
            bits, period, budget, badge = struct.unpack_from("<B7xQQQ", spec, p + 24)
            obj.update(size_bits=bits, period=period, budget=budget, badge=badge)
        has_slot, slot = struct.unpack_from("<II", spec, origin)
        require(has_slot == int("index" not in obj) and (not has_slot or slot == occupied),
                "inconsistent original capability allocation")
        obj["orig_slot"] = slot if has_slot else None
        occupied += has_slot
    require(occupied == struct.unpack_from("<I", spec, root + 92)[0], "bad slot count")
    names = list(objects)
    for name, field in vectors.items():
        obj = objects[name]
        slots = obj["slots"]
        for entry in _vector(spec, field, 40, records.start):
            key, cap = _slot(spec, entry, names, objects)
            require(key not in slots, "duplicate slot")
            if obj["type"] == "cnode":
                require(int(key) < 1 << obj["radix"], "slot outside CNode")
            slots[key] = cap
    require(sum(len(obj["slots"]) for obj in objects.values()) == 38, "unexpected slot count")
    return objects


def _mappings(objects, tcb):
    mappings = {}

    def walk(name, level, base):
        obj = objects[name]
        require(obj.get("level") == level, "wrong table level")
        for slot, cap in obj["slots"].items():
            require(0 <= int(slot) < (1024 if level == 1 else 512), "invalid page index")
            addr = base | int(slot) << (39 - 9 * level)
            if level == 3:
                require(objects[cap["target"]]["type"] == "frame", "expected 4 KiB page")
                mappings[str(addr)] = cap.copy()
            else:
                walk(cap["target"], level + 1, addr)

    walk(objects[tcb]["slots"]["1"]["target"], 1, 0)
    return mappings


def decode(image: bytes) -> dict:
    """Decode the exact pinned loader. Another build needs a layout review."""
    require(len(image) == 2742712, "unexpected M2 image length")
    spec, frames, frame_va, start, delta = _payloads(image)
    require(hashlib.sha256(image).hexdigest() == IMAGE_SHA256, "unexpected M2 image digest")
    objects = _objects(spec, frames, frame_va + delta)
    return dict(objects=objects, frame_va=frame_va, initialiser_start=start,
                mappings={"task": _mappings(objects, "tcb_kuzelan_boot"),
                          "monitor": _mappings(objects, "tcb_monitor")})
