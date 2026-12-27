"""Build the M6 images on the pinned SDK and restricted kernel with a given service ELF."""

from pathlib import Path
import platform
import runpy
import shutil
import struct
import subprocess
import tempfile

from authority import EXPERIMENTS, M51
from fixtures import EDITS, edit
from policy import require

QUEUE = EXPERIMENTS / "m6-reuse/queue"
M50 = runpy.run_path(str(EXPERIMENTS / "m5.0-layout/run.py"))
M52 = runpy.run_path(str(EXPERIMENTS / "m5.2-adversarial/run.py"))
rust = M52["rust"]
sha = M51["sha"]
# M6.5 gives A a second channel to the service, on an id that the service does not use.
CHANNEL = """\
    <channel>
        <end pd="A" id="2" pp="true" notify="false" />
        <end pd="service" id="5" notify="false" />
    </channel>
"""
UNUSED_BADGE, B_BADGE = (struct.pack("<Q", 1 << 63 | channel) for channel in (5, 4))


def prepare(work, m40_path, m40):
    """Unpack the SDK and put the restricted kernel in it, as the M5.1 build does."""
    m2 = runpy.run_path(str(M51["M2"] / "run.py"))
    host = platform.system(), platform.machine()
    require(host == ("Darwin", "arm64"), "image pins cover the Apple Silicon host only")
    archive, sdk = m2["ARCHIVE"], work / m2["SDK"]
    require(archive.is_file() and sha(archive) == m2["HOSTS"][host][2],
            "missing or changed SDK, run ./kuzelan m2 setup")
    require(m2["run"]("rustc", "-V").startswith(f"rustc {m2['RUST']} "), "unexpected Rust version")
    board = sdk / "board" / m2["BOARD"] / "release"
    subprocess.run(["tar", "-xzf", archive, "-C", work, *(
        path.relative_to(work) for path in (sdk / "bin/microkit", board, sdk / "VERSION"))],
                   check=True, timeout=60)
    for name, path in (("microkit", sdk / "bin/microkit"), ("kernel", board / "elf/sel4.elf"),
                       ("initialiser", board / "elf/initialiser.elf"),
                       ("monitor", board / "elf/monitor.elf")):
        require(sha(path) == M50["PINS"][name], f"changed SDK {name}")
    for name, target in (("kernel.elf", "elf/sel4.elf"),
                         ("gen_config.h", "include/kernel/gen_config.h"),
                         ("gen_config.json", "include/kernel/gen_config.json"),
                         ("invocations_all.json", "invocations_all.json"),
                         ("platform_gen.json", "platform_gen.json")):
        shutil.copyfile(m40_path / "restricted" / name, board / target)
        require(sha(board / target) == m40["DISABLED"][name], f"wrong packaged {target}")
    return m2, sdk, board


def image(m2, sdk, directory, programs, description):
    """Build one image from a system description and the programs it names."""
    directory.mkdir()
    monitor = sdk / "board" / m2["BOARD"] / "release/elf/monitor.elf"
    for name, source in (programs | {"monitor.elf": monitor}).items():
        shutil.copyfile(source, directory / name)
    shutil.copyfile(description, directory / description.name)
    subprocess.run(
        [sdk / "bin/microkit", description.name, "--board", m2["BOARD"], "--config", "release",
         "-o", "loader.img", "-r", "report.txt", "--capdl-json", "capdl.json"],
        cwd=directory, env=m2["ENV"], check=True, capture_output=True, text=True, timeout=60)


def queue_programs(m2, board, work):
    programs = {"a.elf": work / "a.elf", "b.elf": work / "b.elf"}
    for tenant in "ab":
        rust(m2, board, QUEUE / "queue.rs", programs[f"{tenant}.elf"], cfg=f'tenant="{tenant}"')
    return programs


def tools(m2, sdk, board, evidence):
    """Keep the kernel ELF. Return the digest of each tool used and the compiler version."""
    shutil.copyfile(board / "elf/sel4.elf", evidence / "kernel.elf")
    return dict(sdk_archive=sha(m2["ARCHIVE"]), builder=sha(sdk / "bin/microkit"),
                kernel=sha(board / "elf/sel4.elf"),
                initialiser=sha(board / "elf/initialiser.elf"),
                monitor=sha(board / "elf/monitor.elf")), m2["run"]("rustc", "-vV")


def build(evidence, m40_path, m40, service):
    """Build the queue twice, as clean and repeat."""
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        m2, sdk, board = prepare(Path(tmp), m40_path, m40)
        programs = queue_programs(m2, board, Path(tmp)) | {"service.elf": service}
        for name in ("clean", "repeat"):
            image(m2, sdk, evidence / name, programs, QUEUE / "queue.system")
        return tools(m2, sdk, board, evidence)


def build_fixtures(evidence, m40_path, m40, accepted):
    """Build three workloads on each fixture's service. `accepted` holds the M5.1 programs."""
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        m2, sdk, board = prepare(work, m40_path, m40)
        rust(m2, board, EXPERIMENTS / "m5.2-adversarial/probe.rs", work / "probe.elf",
             {"M5_CASE": "forged_b0"})
        clients = {name: accepted / name for name in ("A.elf", "B.elf")}
        system = M51["HERE"] / "system.xml"
        workloads = {"read": (clients, system),
                     "claim": (clients | {"A.elf": work / "probe.elf"}, system),
                     "queue": (queue_programs(m2, board, work), QUEUE / "queue.system")}
        for fixture, change in EDITS.items():
            service = work / f"{fixture}.elf"
            service.write_bytes(edit((accepted / "service.elf").read_bytes(), change))
            for workload, (programs, description) in workloads.items():
                image(m2, sdk, evidence / f"{fixture}-{workload}",
                      programs | {"service.elf": service}, description)
        return tools(m2, sdk, board, evidence)


def rebadge(loader):
    """Give A's second capability B's badge, as a faulty builder or a tampered image could."""
    count = loader.count(UNUSED_BADGE)
    require(count == 1, f"the unused badge is in the loader {count} times, expected once")
    return loader.replace(UNUSED_BADGE, B_BADGE)


def build_binding(evidence, m40_path, m40, service):
    """Build the queue, the queue with the unauthorised capability, then the queue again."""
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        m2, sdk, board = prepare(work, m40_path, m40)
        programs = queue_programs(m2, board, work) | {"service.elf": service}
        delivered, changed = QUEUE / "queue.system", work / "queue.system"
        text = delivered.read_text()
        require(text.count("</system>") == 1, "no single place for the extra channel")
        changed.write_text(text.replace("</system>", CHANNEL + "</system>"))
        image(m2, sdk, evidence / "clean", programs, delivered)
        image(m2, sdk, evidence / "extra", programs, changed)
        loader = (evidence / "extra/loader.img").rename(evidence / "extra/built.img")
        (evidence / "extra/loader.img").write_bytes(rebadge(loader.read_bytes()))
        image(m2, sdk, evidence / "restored", programs, delivered)
        return tools(m2, sdk, board, evidence)
