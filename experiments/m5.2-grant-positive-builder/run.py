"""Build and observe the disposable Grant-positive Microkit control."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MICROKIT_REV = "b2558a900c036bded0b7c54437fcebbdff96f937"
SEL4_REV = "c819c27b076130cba9821c4555f23773e4b0bffd"
ORIGINAL = {
    "Cargo.toml": "a22748ae3dab08b04af0087e5bd573fb945011427cf389d583e6cacd9a52ae9f",
    "Cargo.lock": "d1fa422026feb5ec8d23b1f76731856fdb5aa7bbc2eececc26b1f26b5304b3c6",
    "tool/microkit/src/sdf/channels.rs": "a3333530034140f5f7b2933dbfedec65d07a41b60a6b082576caf2f7e9a5ee9e",
    "tool/microkit/src/sdf/cspace.rs": "d8dbb9798cf2cd519347b223c5da05b1c0bc1650610a9ab2ed60a56fbb34df01",
    "tool/microkit/src/capdl/builder.rs": "71e61f1f6da72c68a877e583b7f4d3c6b0da1bcaf1a39a3a79cb4bb9e5adc20e",
}
SOURCE_TREES = {
    "microkit": "e5e44e80e84614a54ce15b8f7d54e6dae1a5fe3c6744363113377158f5337f27",
    "rust-sel4": "31b0632301ee550ce060cfcbc3f6f9e58fbdeda420ba2b34256115054792dd50",
}
SOURCE_ARCHIVES = {
    "microkit": "b38fd3c46c27502c65a54983448926bb09733dbc50dd45d543e7ef5cd02c9ffe",
    "rust-sel4": "e6d6a29a1b3c7fc48bc170db9379ae43b8ed6db0759bb9c79ca9448aadc272a7",
}
PATCH_SHA256 = "6f60414bad86e87ae578d0f0280319a51eae9bb2419671842775bf5aa822c8e2"
SERVICE_SOURCE_SHA256 = "15bc1b7a0087f71041324e298621b3a5ea7615ffe75e7f0f232be67b00a58a2f"
sys.path.insert(0, str(ROOT / "experiments/m5.0-layout"))
from policy import Mismatch, inspect, require  # noqa: E402

LOCAL_SOURCES = ("experiments/m5.2-grant-positive-builder/run.py",
                 "experiments/m5.2-grant-positive-builder/service.rs",
                 "experiments/m5.2-grant-positive-builder/builder.patch",
                 "experiments/m5.2-transfer/probe.rs",
                 "experiments/m4.0-platform/run.py")


def sha(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def source_manifest(m51_record):
    source_paths = set(m51_record["sources"]) | set(LOCAL_SOURCES)
    actual = {name: sha(ROOT / name) for name in sorted(source_paths)}
    require(all(actual[name] == expected
                for name, expected in m51_record["sources"].items()),
            "M5.1 imported source differs from pinned baseline record")
    return actual


def clean_artifacts(m51, m51_record):
    expected = m51_record["artifacts"]["clean"]
    actual = {name: sha(m51 / "clean" / name) for name in expected}
    require(actual == expected and
            all(sha(m51 / "clean" / name) == m51_record[key]
                for name, key in (("initialiser.elf", "initialiser"),
                                  ("monitor.elf", "monitor"))),
            "M5.1 clean role, graph, loader or setup ELF differs from record")
    return {**actual, "initialiser.elf": sha(m51 / "clean/initialiser.elf"),
            "monitor.elf": sha(m51 / "clean/monitor.elf")}


def inputs_unchanged(inputs, sources, artifacts, source, rust_sel4, m51, m51_record):
    require(source_manifest(m51_record) == sources,
            "local or imported source changed during trial")
    require(clean_artifacts(m51, m51_record) == artifacts,
            "M5.1 clean input changed during trial")
    require(all(sha(path) == digest for path, digest in inputs.items()),
            "pinned source archive, SDK or record changed during trial")
    require(tree_sha(source) == SOURCE_TREES["microkit"]
            and tree_sha(rust_sel4) == SOURCE_TREES["rust-sel4"],
            "complete source tree changed during trial")


def tree_sha(root):
    digest = sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(root).as_posix().encode() + b"\0")
            digest.update(sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def archive_tree_sha(archive, root_name):
    digest = sha256()
    with tarfile.open(archive, "r:gz") as source:
        members = [item for item in source.getmembers() if item.isfile()]
        paths = [item.name.split("/", 1) for item in members]
        require(all(len(parts) == 2 and parts[0] == root_name and parts[1]
                    and ".." not in Path(parts[1]).parts for parts in paths),
                "source archive contains an unexpected path")
        require(len(set(parts[1] for parts in paths)) == len(paths),
                "source archive contains duplicate file paths")
        for item in sorted(members, key=lambda part: Path(part.name.split("/", 1)[1])):
            relative = item.name.split("/", 1)[1]
            digest.update(relative.encode() + b"\0")
            digest.update(sha256(source.extractfile(item).read()).digest())
    return digest.hexdigest()


def command(*args, cwd=None, env=None, timeout=90):
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env,
                            capture_output=True, text=True, timeout=timeout)
    require(result.returncode == 0,
            f"{args[0]} exited {result.returncode}: {result.stderr[-1500:]}")
    return result.stdout


def replacement(source, old, new):
    require(source.count(old) == 1, "pinned source anchor changed")
    return source.replace(old, new)


def prepare_builder(source, rust_sel4, microkit_archive, rust_sel4_archive,
                    work, cargo_home, rustup_home):
    require(source.name == f"microkit-{MICROKIT_REV}"
            and rust_sel4.name == f"rust-sel4-{SEL4_REV}",
            "pinned source directory names differ")
    for name, path, archive in (("microkit", source, microkit_archive),
                                ("rust-sel4", rust_sel4, rust_sel4_archive)):
        require(sha(archive) == SOURCE_ARCHIVES[name],
                f"{name} canonical archive checksum differs")
        require(archive_tree_sha(archive, path.name) == SOURCE_TREES[name]
                and tree_sha(path) == SOURCE_TREES[name],
                f"{name} extracted tree differs from canonical pinned archive")
    require(sha(HERE / "builder.patch") == PATCH_SHA256,
            "reviewed upstream patch bytes differ")
    for name, expected in ORIGINAL.items():
        require(sha(source / name) == expected, f"original {name} changed")
    shutil.copytree(source, work / "microkit", ignore=shutil.ignore_patterns(".git", "target"))
    shutil.copytree(rust_sel4, work / "rust-sel4",
                    ignore=shutil.ignore_patterns(".git", "target"))
    microkit = work / "microkit"
    manifest = (microkit / "Cargo.toml").read_text()
    for name, subpath in (("sel4-capdl-initializer", "crates/sel4-capdl-initializer"),
                          ("sel4-capdl-initializer-types", "crates/sel4-capdl-initializer/types")):
        old = (f"[workspace.dependencies.{name}]\n"
               'git = "https://github.com/seL4/rust-sel4"\n'
               f'rev = "{SEL4_REV}"')
        new = f'[workspace.dependencies.{name}]\npath = "../rust-sel4/{subpath}"'
        manifest = replacement(manifest, old, new)
    (microkit / "Cargo.toml").write_text(manifest)
    lock = (microkit / "Cargo.lock").read_text()
    git_source = f'source = "git+https://github.com/seL4/rust-sel4?rev={SEL4_REV}#{SEL4_REV}"\n'
    require(lock.count(git_source) == 30, "pinned lock source count differs")
    (microkit / "Cargo.lock").write_text(lock.replace(git_source, ""))
    env = {**os.environ, "RUSTUP_HOME": str(rustup_home), "RUSTUP_TOOLCHAIN": "1.100.1",
           "CARGO_HOME": str(cargo_home)}
    for suffix in ("stock", "patched"):
        env["CARGO_TARGET_DIR"] = str(work / f"target-{suffix}")
        if suffix == "patched":
            command("patch", "-p1", "--batch", "-i", HERE / "builder.patch",
                    cwd=microkit)
        command("cargo", "build", "-p", "microkit-tool", "--release", "--offline",
                "--locked", cwd=microkit, env=env, timeout=180)
    return (work / "target-stock/release/microkit",
            work / "target-patched/release/microkit", env)


def sdk_and_roles(archive, m40, m51, work, env):
    require(sha(HERE / "service.rs") == SERVICE_SOURCE_SHA256,
            "receiver source bytes differ")
    require(sha(archive) == "37b710257ac1f6e2a511d8acb7adb4d0953e3b8ac2f4c5ab3b021f81b1ecc094",
            "SDK archive differs")
    command("tar", "-xzf", archive, "-C", work,
            "microkit-sdk-2.4.0/bin/microkit",
            "microkit-sdk-2.4.0/board/qemu_virt_aarch64/release",
            "microkit-sdk-2.4.0/VERSION")
    sdk = work / "microkit-sdk-2.4.0"
    board = sdk / "board/qemu_virt_aarch64/release"
    m40_module = runpy.run_path(str(ROOT / "experiments/m4.0-platform/run.py"))
    for name, target in (("kernel.elf", "elf/sel4.elf"),
                         ("gen_config.h", "include/kernel/gen_config.h"),
                         ("gen_config.json", "include/kernel/gen_config.json"),
                         ("invocations_all.json", "invocations_all.json"),
                         ("platform_gen.json", "platform_gen.json")):
        require(sha(m40 / "restricted" / name) == m40_module["DISABLED"][name],
                f"changed restricted {name}")
        shutil.copyfile(m40 / "restricted" / name, board / target)
    lib = board / "lib"
    common = ("--edition", "2024", "--target", "aarch64-unknown-none-softfloat",
              "-D", "warnings", "-C", "panic=abort", "-C", "opt-level=s",
              "-C", f"link-arg=-T{lib}/microkit.ld", "-L", f"native={lib}",
              "-l", "static=microkit")
    command("rustc", *common, ROOT / "experiments/m5.2-transfer/probe.rs",
            "-o", work / "A.elf", cwd=work, env=env)
    command("rustc", *common, HERE / "service.rs", "-o", work / "service.elf",
            cwd=work, env=env)
    shutil.copyfile(m51 / "clean/B.elf", work / "B.elf")
    require(sha(work / "A.elf") ==
            "38b077f5f6eed7c7dff82ba81527813782e645872416f5f764fa93e93ae8a0c7",
            "raw A probe ELF changed")
    require(sha(work / "service.elf") ==
            "cd8f1741f8c5677ad2534c24facc7ceff64abc2e26008767b118f92402abaf33",
            "receiver service ELF changed")
    return sdk, board


def image(sdk, board, work, name, xml, roles):
    case = work / name
    case.mkdir()
    (case / "system.xml").write_text(xml)
    for role, path in roles.items():
        shutil.copyfile(path, case / role)
    for name_ in ("initialiser.elf", "monitor.elf"):
        shutil.copyfile(board / "elf" / name_, case / name_)
    command(sdk / "bin/microkit", "system.xml", "--board", "qemu_virt_aarch64",
            "--config", "release", "-o", "loader.img", "-r", "report.txt",
            "--capdl-json", "capdl.json", cwd=case)
    return case


def graph_expected(clean, actual, grant):
    expected = deepcopy(clean)
    objects = expected["objects"]
    names = {item["name"]: i for i, item in enumerate(objects)}
    require(len(names) == len(objects), "duplicate generated object name")
    slots = objects[names["cnode_service"]]["object"]["CNode"]["slots"]
    require({item["slot"] for item in slots} == {1, 3, 4}, "changed clean service leaf")
    slots.append({"slot": 5, "cap": {"CNode": {
        "object": names["cnode_service"], "guard": 0, "guard_size": 0}}})
    a_slots = objects[names["cnode_A"]]["object"]["CNode"]["slots"]
    call = next(item["cap"]["Endpoint"] for item in a_slots if item["slot"] == 75)
    require(call["rights"]["grant"] is False, "clean call already grants")
    call["rights"]["grant"] = grant
    # These three frame fills reflect the test-only A and service ELF bytes.
    # The ELF hashes and role-specific source are checked separately.
    for name in ("frame_elf_A_000000000", "frame_elf_A_000000001",
                 "frame_elf_service_000000000"):
        index = names[name]
        require(actual["objects"][index]["name"] == name,
                "unexpected test-role frame identity")
        expected["objects"][index]["object"]["Frame"]["init"] = \
            actual["objects"][index]["object"]["Frame"]["init"]
    require(actual == expected, "generated authority has unexpected excess by name")


def must_reject(fn, phrase):
    try:
        fn()
    except Mismatch as exc:
        require(phrase in str(exc), f"wrong excess-right rejection: {exc}")
        return str(exc)
    raise Mismatch(f"excess authority accepted: {phrase}")


def stock_graph_rejections(grant_graph, no_grant_graph, priorities):
    """Preserve the stock policy's actual first failure for each image."""
    actual = must_reject(lambda: inspect(grant_graph, priorities),
                         "A: wrong call badge or transfer right")
    no_grant = must_reject(lambda: inspect(no_grant_graph, priorities),
                           "service: unintended CSpace right [5]")
    without_slot5 = deepcopy(grant_graph)
    names = {item["name"]: i for i, item in enumerate(without_slot5["objects"])}
    service_slots = without_slot5["objects"][names["cnode_service"]]["object"]["CNode"]["slots"]
    require(sum(item["slot"] == 5 for item in service_slots) == 1,
            "missing generated service slot 5 in Grant image")
    service_slots[:] = [item for item in service_slots if item["slot"] != 5]
    a_grant_without_slot = must_reject(lambda: inspect(without_slot5, priorities),
                                       "A: wrong call badge or transfer right")
    without_grant = deepcopy(grant_graph)
    a_slots = without_grant["objects"][names["cnode_A"]]["object"]["CNode"]["slots"]
    next(item for item in a_slots if item["slot"] == 75)["cap"]["Endpoint"]["rights"]["grant"] = False
    service_slot_without_grant = must_reject(lambda: inspect(without_grant, priorities),
                                             "service: unintended CSpace right [5]")
    return dict(actual_grant=actual, actual_no_grant=no_grant,
                grant_without_slot5=a_grant_without_slot,
                slot5_without_grant=service_slot_without_grant)


def observer_overlay(work, grant):
    source = (ROOT / "experiments/m5.0-layout/observe.py").read_text()
    source = replacement(source,
        'ROOT = Path(__file__).resolve().parents[2]',
        f'ROOT = Path({str(ROOT)!r})')
    source = replacement(source,
        'require(set(service["leaf"]) == {1, 3, 4}\n',
        'require(set(service["leaf"]) == {1, 3, 4, 5}\n'
        '                and service["leaf"][5] == dict(type="cnode",\n'
        '                    pa=service["leaf_root"]["pa"], guard=0,\n'
        '                    guard_bits=0, radix=9)\n')
    source = replacement(source,
        'rights=["send", "grant_reply"]),\n                    f"{role}: wrong installed call cap")',
        'rights=(["send", "grant", "grant_reply"] if role == "A" and '
        f'{grant!r} else ["send", "grant_reply"])),\n'
        '                    f"{role}: wrong installed call cap")')
    target = work / ("observer-grant.py" if grant else "observer-no-grant.py")
    target.write_text(source)
    return runpy.run_path(str(target))


def installed_expected(clean, candidate, grant):
    expected = deepcopy(clean)
    leaf = expected["children"]["service"]["leaf"]
    require(set(leaf) == {1, 3, 4}, "clean installed service leaf changed")
    leaf[5] = {"type": "cnode", "pa": expected["children"]["service"]["leaf_root"]["pa"],
                 "guard": 0, "guard_bits": 0, "radix": 9}
    if grant:
        expected["children"]["A"]["leaf"][75]["rights"] = ["send", "grant", "grant_reply"]
    require(candidate == expected, "installed authority has unexpected excess by name")


def symbols(elf, names):
    output = command("xcrun", "llvm-nm", "--defined-only", elf, timeout=15)
    result = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in names:
            result[parts[2]] = int(parts[0], 16)
    require(set(result) == set(names), f"missing pinned ELF symbols {set(names) - set(result)}")
    return result


def trace_frame(children, role, address):
    page = children[role]["space"].get(address & ~0xfff)
    require(page is not None and page["rights"] == ["read", "write"],
            f"{role}: result frame missing or not writable")
    return page["pa"] + (address & 0xfff)


def trial(case, capture, observer, qemu_sha, grant):
    """Stop at release, A's call, service ingress, and A's return."""
    a_symbols = symbols(case / "A.elf", ("M5_TRANSFER_DONE", "M5_TRANSFER_RESULTS"))
    b_symbols = symbols(case / "B.elf", ("M5_RESULTS",))
    s_symbols = symbols(case / "service.elf",
                        ("protected", "M5_SERVICE_TRACE", "M5_TRACE_COUNT"))
    require(a_symbols["M5_TRANSFER_DONE"] == 0x200004
            and s_symbols["protected"] == 0x200074,
            "call or return PC differs from pinned test ELF")
    remote_type, walker_type = observer["Remote"], observer["Walker"]
    client, guest = socket.socketpair()
    vm = subprocess.Popen(observer["qemu_command"](qemu_sha), cwd=case,
                          stdin=guest, stdout=guest, stderr=subprocess.PIPE)
    guest.close()
    try:
        remote = remote_type(client)
        remote.deadline = time.monotonic() + 40
        remote.stop("?")
        observer["breakpoint"](remote, observer["START_THREADS"])
        snapshot = observer["installed"](remote, priorities={"A": 2, "B": 1, "service": 3})
        require(snapshot == capture["installed"], "release authority changed on repeat boot")
        a = snapshot["children"]["A"]
        b = snapshot["children"]["B"]
        service = snapshot["children"]["service"]
        leaf_pa = service["leaf_root"]["pa"]
        require(6 not in service["leaf"], "receiver slot occupied before release")
        active = {0x200070, s_symbols["protected"],
                  a_symbols["M5_TRANSFER_DONE"], 0x20006c}
        for pc in active:
            remote.ok(f"Z1,{pc:x},4")
        events = []
        a_post = None
        b_post = None
        seen_ingress = set()
        a_pa = trace_frame(snapshot["children"], "A", a_symbols["M5_TRANSFER_RESULTS"])
        b_pa = trace_frame(snapshot["children"], "B", b_symbols["M5_RESULTS"])
        trace_pa = trace_frame(snapshot["children"], "service", s_symbols["M5_SERVICE_TRACE"])
        count_pa = trace_frame(snapshot["children"], "service", s_symbols["M5_TRACE_COUNT"])
        require(len({a_pa >> 12, b_pa >> 12, trace_pa >> 12,
                     snapshot["store_frame"] >> 12}) == 4,
                "client results, service trace or store frames alias")
        for _ in range(60):
            remote.stop("c")
            regs = observer["core_registers"](remote)
            pc, tcb = regs[32], observer["current"](remote)
            role = ("A" if tcb == a["tcb"] else "B" if tcb == b["tcb"]
                    else "service" if tcb == service["tcb"] else "other")
            remote.ok("Qqemu.PhyMemMode:1")
            try:
                walker = walker_type(remote.read)
                slot = walker.slots(leaf_pa, 512).get(6)
                offered = struct.unpack("<Q", remote.read(a["ipc_frame"] + 122 * 8, 8))[0]
                receive_path = list(struct.unpack("<3Q", remote.read(
                    service["ipc_frame"] + 125 * 8, 24)))
            finally:
                remote.ok("Qqemu.PhyMemMode:0")
            if (pc, role) in ((0x200070, "A"), (0x200074, "service"),
                              (0x200004, "A"), (0x20006c, "B")):
                events.append(dict(pc=pc, role=role, slot6=slot, offered=offered,
                                   receive_path=receive_path,
                                   registers=list(regs[:4])))
                if (pc, role) == (0x200070, "A"):
                    active.remove(pc)
                elif (pc, role) == (0x200074, "service"):
                    seen_ingress.add(regs[0])
                    require(seen_ingress <= {3, 4}, "unexpected service caller")
                    if seen_ingress == {3, 4}:
                        active.remove(pc)
                elif (pc, role) == (0x200004, "A"):
                    require(a_post is None, "duplicate A result marker")
                    remote.ok("Qqemu.PhyMemMode:1")
                    try:
                        a_post = dict(client_result=list(struct.unpack(
                            "<8Q", remote.read(a_pa, 64))),
                            service_trace_count=struct.unpack(
                                "<Q", remote.read(count_pa, 8))[0],
                            service_trace_words_at_return=list(struct.unpack(
                                "<16Q", remote.read(trace_pa, 128))))
                    finally:
                        remote.ok("Qqemu.PhyMemMode:0")
                    active.remove(pc)
                elif (pc, role) == (0x20006c, "B"):
                    require(b_post is None, "duplicate B completion")
                    remote.ok("Qqemu.PhyMemMode:1")
                    try:
                        b_post = list(struct.unpack("<16Q", remote.read(b_pa, 128)))
                    finally:
                        remote.ok("Qqemu.PhyMemMode:0")
                    active.remove(pc)
                if a_post is not None and b_post is not None:
                    break
            remote.ok(f"z1,{pc:x},4")
            remote.stop("s")
            if pc in active:
                remote.ok(f"Z1,{pc:x},4")
        else:
            raise Mismatch("missing A or B completion within 60 debugger stops")
        require(events and a_post is not None and b_post is not None,
                "missing call or completion")
        issues = [event for event in events if event["pc"] == 0x200070
                  and event["role"] == "A"]
        ingress = [event for event in events if event["role"] == "service"
                   and event["registers"][0] == 3]
        require(len(issues) == 1 and len(ingress) == 1
                and events.index(issues[0]) < events.index(ingress[0]),
                "missing or reordered A call and service ingress")
        at_call, at_service = issues[0], ingress[0]
        returns = [event for event in events if event["pc"] == 0x200004
                   and event["role"] == "A"]
        require(len(returns) == 1, "missing A post-return stop")
        at_return = returns[0]
        b_returns = [event for event in events if event["pc"] == 0x20006c
                     and event["role"] == "B"]
        require(len(b_returns) == 1
                and b_returns[0]["registers"] == [0, (0x4b6 << 12) | 2, 2, 22],
                "B post-return registers differ from Value(22)")
        require(at_call["slot6"] is None and at_call["offered"] == 1
                and at_call["receive_path"] == [5, 6, 9]
                and at_call["registers"][:3] == [75, (0x4b5 << 12) | 129, 0],
                "A did not offer its notification CPtr at the pinned call")
        expected = dict(type="notification", pa=a["leaf"][1]["pa"],
                        badge=0, rights=["receive"])
        require(a["leaf"][1] == expected and expected["pa"] != a["leaf"][75]["pa"],
                "offered notification is not distinct from call endpoint")
        require(at_service["slot6"] == (expected if grant else None),
                "kernel-installed receiver slot differs at service ingress")
        require(at_service["receive_path"] == [5, 6, 9],
                "service receive path changed before delivery")
        require(at_service["registers"][:3] == [3, (0x4b5 << 12) | (129 if grant else 1), 0],
                "service received wrong delivered tag or request")
        require(at_return["slot6"] == (expected if grant else None)
                and at_return["registers"] == [0, (0x4b6 << 12) | 2,
                                                0 if grant else 2,
                                                0 if grant else 11],
                "A returned wrong denial or normalized no-Grant value")
        remote.ok("Qqemu.PhyMemMode:1")
        try:
            count = struct.unpack("<Q", remote.read(count_pa, 8))[0]
            trace_words = struct.unpack("<16Q", remote.read(trace_pa, 128))
        finally:
            remote.ok("Qqemu.PhyMemMode:0")
        none = 2**64 - 1
        reply_tag = (0x4b6 << 12) | 2
        require(a_post["client_result"] == [2, 75, (0x4b5 << 12) | 129, 1,
                                             reply_tag, 0 if grant else 2,
                                             0 if grant else 11, none],
                "A result buffer differs from denial or normalized value")
        require(b_post == [2, 1, reply_tag, 2, 22] + [none] * 11,
                "B result buffer differs from Value(22)")
        a_row = [3, (0x4b5 << 12) | (129 if grant else 1),
                 none if grant else 0, 0, none if grant else 0,
                 none if grant else 1, 0 if grant else 2, 0 if grant else 11]
        require(a_post["service_trace_count"] in (1, 2),
                "A parser trace count missing at A post-return stop")
        at_return_rows = [a_post["service_trace_words_at_return"][i:i + 8]
                          for i in range(0, a_post["service_trace_count"] * 8, 8)]
        a_post["service_rows_at_return"] = at_return_rows
        del a_post["service_trace_words_at_return"]
        at_return_by_channel = {row[0]: row for row in at_return_rows}
        b_row = [4, (0x4b5 << 12) | 1, 1, 1, 1, 1, 2, 22]
        require(len(at_return_by_channel) == len(at_return_rows)
                and at_return_by_channel.get(3) == a_row
                and set(at_return_by_channel) <= {3, 4}
                and (4 not in at_return_by_channel or at_return_by_channel[4] == b_row),
                "A parser trace incomplete at A post-return stop")
        require(count == 2, f"service trace count differs after both returns: {count}")
        rows = [list(trace_words[i:i + 8]) for i in (0, 8)]
        by_channel = {row[0]: row for row in rows}
        require(len(by_channel) == 2 and by_channel == {3: a_row, 4: b_row},
                "service parser trace or B response differs after both returns")
        return dict(events=events, at_a_return=a_post,
                    at_b_return=dict(registers=b_returns[0]["registers"],
                                     client_result=b_post),
                    service_trace_count_after_both=count, service_trace_after_both=rows)
    finally:
        vm.kill()
        vm.wait()
        client.close()


def bounded_grant_callback(case, capture, observer, qemu_sha):
    """Count debugger-stepped instructions on this one compiled denial branch."""
    client, guest = socket.socketpair()
    vm = subprocess.Popen(observer["qemu_command"](qemu_sha), cwd=case,
                          stdin=guest, stdout=guest, stderr=subprocess.PIPE)
    guest.close()
    try:
        remote = observer["Remote"](client)
        remote.deadline = time.monotonic() + 40
        remote.stop("?")
        observer["breakpoint"](remote, observer["START_THREADS"])
        snapshot = observer["installed"](remote, priorities={"A": 2, "B": 1, "service": 3})
        require(snapshot == capture["installed"], "callback-step release authority differs")
        remote.ok("Z1,200074,4")
        for _ in range(12):
            remote.stop("c")
            regs = observer["core_registers"](remote)
            tcb = observer["current"](remote)
            require(regs[32] == 0x200074, "unexpected callback-step breakpoint")
            remote.ok("z1,200074,4")
            if tcb == snapshot["children"]["service"]["tcb"] and regs[0] == 3:
                require(regs[1] == (0x4b5 << 12) | 129
                        and regs[30] == 0x200404,
                        "wrong Grant callback tag or pinned runtime return PC")
                return_pc = regs[30]
                for steps in range(1, 129):
                    remote.stop("s")
                    after = observer["core_registers"](remote)
                    if after[32] == return_pc:
                        require(observer["current"](remote) == tcb and steps == 36
                                and after[0] == (0x4b6 << 12) | 2,
                                "compiled Grant denial branch changed")
                        return dict(entry_pc=0x200074, return_pc=return_pc,
                                    instruction_steps=steps,
                                    scope="one compiled Grant metadata denial; not elapsed time")
                raise Mismatch("Grant callback did not return within 128 instruction steps")
            remote.stop("s")
            remote.ok("Z1,200074,4")
        raise Mismatch("A Grant callback entry missing within 12 stops")
    finally:
        vm.kill()
        vm.wait()
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "all"))
    parser.add_argument("--microkit-source", type=Path, required=True)
    parser.add_argument("--rust-sel4-source", type=Path, required=True)
    parser.add_argument("--microkit-archive", type=Path, required=True)
    parser.add_argument("--rust-sel4-archive", type=Path, required=True)
    parser.add_argument("--sdk-archive", type=Path, required=True)
    parser.add_argument("--rustup-home", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path, required=True)
    parser.add_argument("--m40", type=Path, required=True)
    parser.add_argument("--m51", type=Path, required=True)
    args = parser.parse_args()
    evidence = ROOT / ".evidence/m52-grant-builder"
    evidence.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=evidence))
    source, rust_sel4, archive, m40, m51 = (path.resolve() for path in
        (args.microkit_source, args.rust_sel4_source, args.sdk_archive, args.m40, args.m51))
    require(sha(m40 / "manifest.json") ==
            "eca6ae7560e7ca3f39dfafd8b82816b2d6f15f239eb54adec8418d22b1bc023f",
            "M4.0 manifest differs from pinned source-kernel record")
    require(sha(m51 / "record.json") ==
            "05a92025d68e2f98d1bcb709d01666b4ffad5ae278569cac880c098574727662",
            "M5.1 record differs from pinned clean result")
    m51_record = json.loads((m51 / "record.json").read_text())
    sources = source_manifest(m51_record)
    clean_inputs = clean_artifacts(m51, m51_record)
    input_files = {path: sha(path) for path in
                   (args.microkit_archive.resolve(), args.rust_sel4_archive.resolve(),
                    archive, m40 / "manifest.json", m51 / "record.json",
                    *(m40 / "restricted" / name for name in
                      ("kernel.elf", "gen_config.h", "gen_config.json",
                       "invocations_all.json", "platform_gen.json")))}
    stock, patched, env = prepare_builder(source, rust_sel4,
                                          args.microkit_archive.resolve(),
                                          args.rust_sel4_archive.resolve(), work,
                                          args.cargo_home.resolve(), args.rustup_home.resolve())
    sdk, board = sdk_and_roles(archive, m40, m51, work, env)
    original_builder = sdk / "bin/microkit"
    require(sha(original_builder) == "c61b78dff4ce25d277e11c524d203e314c0dc1263bda91feef0a8d115a2b4725",
            "stock SDK builder changed")
    roles_clean = {name: m51 / "clean" / name for name in
                   ("A.elf", "B.elf", "service.elf")}
    clean_xml = (m51 / "clean/system.xml").read_text()
    shutil.copyfile(stock, original_builder)
    clean = image(sdk, board, work, "clean-stock-rebuilt", clean_xml, roles_clean)
    for name in ("loader.img", "capdl.json"):
        require((clean / name).read_bytes() == (m51 / "clean" / name).read_bytes(),
                f"unmodified rebuilt builder changed clean {name}")
    shutil.copyfile(patched, original_builder)
    roles_variant = {name: work / name for name in ("A.elf", "B.elf", "service.elf")}
    variant_xml = replacement(clean_xml,
        '    <map mr="store" vaddr="0x40000000" perms="rw" />',
        '    <map mr="store" vaddr="0x40000000" perms="rw" />\n'
        '    <cspace><cap_cnode pd="service" slot="5" /></cspace>')
    cases = {}
    generated_controls = {}
    for name, grant in (("grant", True), ("no-grant", False)):
        xml = replacement(variant_xml,
            'pd="A" id="1" pp="true" notify="false"',
            f'pd="A" id="1" pp="true" notify="false" grant="{str(grant).lower()}"')
        cases[name] = image(sdk, board, work, name, xml, roles_variant)
        clean_graph = json.loads((clean / "capdl.json").read_text())
        graph = json.loads((cases[name] / "capdl.json").read_text())
        graph_expected(clean_graph, graph, grant)
        excess = deepcopy(graph)
        names = {item["name"]: i for i, item in enumerate(excess["objects"])}
        b_slots = excess["objects"][names["cnode_B"]]["object"]["CNode"]["slots"]
        next(item for item in b_slots if item["slot"] == 75)["cap"]["Endpoint"]["rights"]["grant"] = True
        generated_controls[f"{name}-B-grant"] = must_reject(
            lambda: graph_expected(clean_graph, excess, grant), "generated authority")
        excess = deepcopy(graph)
        service_slots = excess["objects"][names["cnode_service"]]["object"]["CNode"]["slots"]
        service_slots.append(deepcopy(service_slots[-1]))
        service_slots[-1]["slot"] = 6
        generated_controls[f"{name}-service-slot6"] = must_reject(
            lambda: graph_expected(clean_graph, excess, grant), "generated authority")
    stock_generated = stock_graph_rejections(
        json.loads((cases["grant"] / "capdl.json").read_text()),
        json.loads((cases["no-grant"] / "capdl.json").read_text()),
        {"A": 2, "B": 1, "service": 3})
    restored = image(sdk, board, work, "restored", clean_xml, roles_clean)
    for name in ("loader.img", "capdl.json"):
        require((restored / name).read_bytes() == (m51 / "clean" / name).read_bytes(),
                f"patched builder changed restored clean {name}")
    record = {"source_revisions": [MICROKIT_REV, SEL4_REV],
              "sources": sources, "m51_clean_artifacts": clean_inputs,
              "source_trees": SOURCE_TREES,
              "source_archives": SOURCE_ARCHIVES,
              "builder_patch_sha256": sha(HERE / "builder.patch"),
              "service_source_sha256": sha(HERE / "service.rs"),
              "stock_rebuilt_builder": sha(stock), "patched_builder": sha(patched),
              "sdk_archive": sha(archive), "m40_manifest": sha(m40 / "manifest.json"),
              "m51_record": sha(m51 / "record.json"),
              "generated_excess_controls": generated_controls,
              "stock_generated_rejections": stock_generated,
              "images": {name: {file: sha(path / file) for file in
                         ("loader.img", "capdl.json", "system.xml", "A.elf", "B.elf", "service.elf")}
                         for name, path in {"clean": clean, **cases, "restored": restored}.items()}}
    if args.action == "all":
        m50 = runpy.run_path(str(ROOT / "experiments/m5.0-layout/observe.py"))
        sys.path.insert(0, str(ROOT / "experiments/m5.1-read"))
        m51_observe = runpy.run_path(str(ROOT / "experiments/m5.1-read/read_observe.py"))
        qemu_sha = json.loads((m40 / "manifest.json").read_text())["qemu_sha256"]
        base_capture = m50["capture"](m51 / "clean", qemu_sha,
                                      {"A": 2, "B": 1, "service": 3},
                                      {"A": "A.elf", "B": "B.elf", "service": "service.elf",
                                       "monitor": "monitor.elf"})
        observations = {}
        stock_installed = must_reject(
            lambda: m50["capture"](cases["grant"], qemu_sha,
                {"A": 2, "B": 1, "service": 3},
                {"A": "A.elf", "B": "B.elf", "service": "service.elf",
                 "monitor": "monitor.elf"}),
            "wrong service receive authority")
        no_grant_overlay = observer_overlay(work, False)
        a_grant_installed = must_reject(
            lambda: no_grant_overlay["capture"](cases["grant"], qemu_sha,
                {"A": 2, "B": 1, "service": 3},
                {"A": "A.elf", "B": "B.elf", "service": "service.elf",
                 "monitor": "monitor.elf"}),
            "A: wrong installed call cap")
        observations["stock_installed_rejections"] = {
            "grant_slot5_first": stock_installed,
            "grant_with_slot5_allowed": a_grant_installed}
        for name, grant in (("grant", True), ("no-grant", False)):
            observer = observer_overlay(work, grant)
            captured = observer["capture"](cases[name], qemu_sha,
                {"A": 2, "B": 1, "service": 3},
                {"A": "A.elf", "B": "B.elf", "service": "service.elf",
                 "monitor": "monitor.elf"})
            installed_expected(base_capture["installed"], captured["installed"], grant)
            excess = deepcopy(captured["installed"])
            excess["children"]["B"]["leaf"][75]["rights"].append("grant")
            must_reject(lambda: installed_expected(base_capture["installed"], excess, grant),
                        "installed authority")
            excess = deepcopy(captured["installed"])
            excess["children"]["service"]["leaf"][6] = \
                deepcopy(excess["children"]["service"]["leaf"][5])
            must_reject(lambda: installed_expected(base_capture["installed"], excess, grant),
                        "installed authority")
            observations[name] = {"capture": captured,
                                  "trial": trial(cases[name], captured, observer, qemu_sha, grant)}
            if grant:
                observations[name]["compiled_denial_steps"] = bounded_grant_callback(
                    cases[name], captured, observer, qemu_sha)
        restored_capture = m50["capture"](restored, qemu_sha,
            {"A": 2, "B": 1, "service": 3},
            {"A": "A.elf", "B": "B.elf", "service": "service.elf",
             "monitor": "monitor.elf"})
        require(restored_capture["installed"] == base_capture["installed"],
                "restored installed authority differs")
        clean_history = m51_observe["history"](clean, qemu_sha,
            base_capture["installed"], {"A": 2, "B": 1, "service": 3})
        restored_history = m51_observe["history"](restored, qemu_sha,
            restored_capture["installed"], {"A": 2, "B": 1, "service": 3})
        require(clean_history == restored_history,
                "fresh clean/restored A0/B0/A2 history changed")
        observations["clean_history"] = clean_history
        observations["restored_history"] = restored_history
    inputs_unchanged(input_files, sources, clean_inputs, source, rust_sel4,
                     m51, m51_record)
    require(all(sha(path / name) == digest for name_, path in
                (("clean", clean), ("grant", cases["grant"]),
                 ("no-grant", cases["no-grant"]), ("restored", restored))
                for name, digest in record["images"][name_].items()),
            "generated image artifact changed during trial")
    (work / "build.json").write_text(json.dumps(record, indent=2) + "\n")
    if args.action == "all":
        (work / "observe.json").write_text(json.dumps(observations, indent=2) + "\n")
    print(work)
    print("build SHA-256", sha(work / "build.json"))
    if args.action == "all":
        print("observation SHA-256", sha(work / "observe.json"))


if __name__ == "__main__":
    try:
        main()
    except (Mismatch, OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL M5.2 Grant-positive: {exc}")
