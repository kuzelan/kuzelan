"""Build the job queue on the pinned SDK and restricted kernel with a given service ELF."""

from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import tempfile

from authority import EXPERIMENTS, M51
from policy import require

QUEUE = EXPERIMENTS / "m6-reuse/queue"
M50 = runpy.run_path(str(EXPERIMENTS / "m5.0-layout/run.py"))
rust = runpy.run_path(str(EXPERIMENTS / "m5.2-adversarial/run.py"))["rust"]
sha = M51["sha"]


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


def image(m2, sdk, directory, a, b, service, xml):
    """Build one image from three ELFs and a system description."""
    directory.mkdir()
    monitor = sdk / "board" / m2["BOARD"] / "release/elf/monitor.elf"
    for source, name in ((a, "a.elf"), (b, "b.elf"), (service, "service.elf"),
                         (monitor, "monitor.elf")):
        shutil.copyfile(source, directory / name)
    (directory / "queue.system").write_text(xml)
    subprocess.run(
        [sdk / "bin/microkit", "queue.system", "--board", m2["BOARD"], "--config", "release",
         "-o", "loader.img", "-r", "report.txt", "--capdl-json", "capdl.json"],
        cwd=directory, env=m2["ENV"], check=True, capture_output=True, text=True, timeout=60)


def build(evidence, m40_path, m40, service):
    """Build the queue twice, as clean and repeat. Return the digest of each tool used."""
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        work = Path(tmp)
        m2, sdk, board = prepare(work, m40_path, m40)
        a, b = work / "a.elf", work / "b.elf"
        rust(m2, board, QUEUE / "queue.rs", a, cfg='tenant="a"')
        rust(m2, board, QUEUE / "queue.rs", b, cfg='tenant="b"')
        for name in ("clean", "repeat"):
            image(m2, sdk, evidence / name, a, b, service, (QUEUE / "queue.system").read_text())
        shutil.copyfile(board / "elf/sel4.elf", evidence / "kernel.elf")
        return dict(sdk_archive=sha(m2["ARCHIVE"]), builder=sha(sdk / "bin/microkit"),
                    kernel=sha(board / "elf/sel4.elf"),
                    initialiser=sha(board / "elf/initialiser.elf"),
                    monitor=sha(board / "elf/monitor.elf")), m2["run"]("rustc", "-vV")
