"""Build an experiment-only Pi 4B machine in a private copy of QEMU 11.1.3."""

import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[1] / ".tools/e1"
VERSION = "qemu-11.1.3"
MACHINE = "raspi4b-8g"
BINARY = "qemu-system-aarch64"
SETUPTOOLS = "setuptools-84.2.1-py3-none-any.whl"
ARCHIVES = {
    VERSION + ".tar.xz": ("https://download.qemu.org/qemu-11.1.3.tar.xz",
                          "5a8289c7940dc77d3873c81a6c29ba3afe1446fc9d36e77fa1658cdbecb84b22"),
    "ninja.whl": ("https://files.pythonhosted.org/packages/3c/74/"
                  "d02409ed2aa865e051b7edda22ad416a39d81a84980f544f8de717cab133/"
                  "ninja-1.13.0-py3-none-macosx_10_9_universal2.whl",
                  "fa2a8bfc62e31b08f83127d1613d10821775a0eb334197154c4d6067b7068ff1"),
    SETUPTOOLS: ("https://files.pythonhosted.org/packages/ef/55/"
                 "6dc6d6bb953bdfc52519a0059592c52b6e3b8ad51cf8256dffceb55b0610/" + SETUPTOOLS,
                 "ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"),
}
ORIGINAL = {
    "raspi.c": "35eb8dea9fdd5fa36d9e75c4a13f3a47906939d5759ed448dc1c09a2a03af6bc",
    "raspi4b.c": "552586972b59e20ac4c3064c51dd1eab401bba8aaa3842758780bf6ab365a741",
}

# The parent configures the same SoC, peripherals and CPU count. Revision
# bits 22:20 encode 256 MiB << 5. No effect on the stock machine class.
CLASS = """
static void e1_pi_class_init(ObjectClass *oc, const void *data)
{
    RaspiBaseMachineClass *r = RASPI_BASE_MACHINE_CLASS(oc);
    MachineClass *m = MACHINE_CLASS(oc);

    r->board_rev = 0xd03115;
    m->default_ram_size = board_ram_size(r->board_rev);
    m->desc = "Experimental Pi 4B (8 GiB, direct loader)";
}

static const TypeInfo e1_pi_type = {
    .name = MACHINE_TYPE_NAME("raspi4b-8g"),
    .parent = TYPE_RASPI4B_MACHINE,
    .class_init = e1_pi_class_init,
};

"""
# Use distinct parts of the same backing RAM, keeping the BCM2711 peripheral
# window out of the CPU's RAM map. The GPU and boot shim are unchanged.
MAP = """    if (board_rev == 0xd03115) {
        MemoryRegion *low = g_new(MemoryRegion, 1);
        MemoryRegion *high = g_new(MemoryRegion, 1);

        memory_region_init_alias(low, OBJECT(machine), "e1-low", machine->ram,
                                 0, BCM2838_PERI_LOW_BASE);
        memory_region_init_alias(high, OBJECT(machine), "e1-high", machine->ram,
                                 4 * GiB, 4 * GiB);
        memory_region_add_subregion(get_system_memory(), 0, low);
        memory_region_add_subregion(get_system_memory(), 4 * GiB, high);
    } else {
"""


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(ok, message):
    if not ok:
        raise ValueError(message)


def adapt(src):
    arm = src / "hw/arm"
    check(all(sha(arm / name) == pin for name, pin in ORIGINAL.items()), "unexpected QEMU sources")
    pi, pi4 = arm / "raspi.c", arm / "raspi4b.c"
    lines = pi.read_text().splitlines(keepends=True)
    # Wrap only upstream's original two-line RAM insertion.
    lines[266:268] = [MAP, *("    " + line for line in lines[266:268]), "    }\n"]
    pi.write_text("".join(lines))
    before, after = pi4.read_text().split("static void raspi4b_machine_register_type")
    after = after.replace("\n}", "\n    type_register_static(&e1_pi_type);\n}", 1)
    pi4.write_text(before + CLASS + "static void raspi4b_machine_register_type" + after)
    return {name: sha(arm / name) for name in ORIGINAL}


def prepare():
    """Only setup may fetch public release archives. Compile out of tree."""
    check((platform.system(), platform.machine()) == ("Darwin", "arm64"), "expected Apple Silicon")
    TOOLS.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="build-", dir=TOOLS))
    print("Private QEMU build", work, flush=True)
    recipe = sha(Path(__file__))
    for name, (url, pin) in ARCHIVES.items():
        path = TOOLS / name
        if not path.exists():
            fetched = work / name
            subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--max-time", "300", "-o", fetched, url], check=True, timeout=310)
            check(sha(fetched) == pin, "wrong download " + name)
            fetched.replace(path)
        check(sha(path) == pin, "bad cached archive " + name)
    with zipfile.ZipFile(TOOLS / "ninja.whl") as wheel:
        ninja = work / "ninja"
        ninja.write_bytes(wheel.read("ninja-1.13.0.data/scripts/ninja"))
        ninja.chmod(0o755)
    src = work / VERSION
    build = work / "build"
    build.mkdir()
    python = work / "venv/bin/python"
    env = dict(os.environ, PATH=f"{work}:{os.environ['PATH']}", PIP_NO_CACHE_DIR="1",
               PIP_NO_INDEX="1", LIBTOOL="/opt/homebrew/bin/glibtool")

    def run(*args, cwd=work):
        print("+", *args, flush=True)
        with (work / "build.log").open("a") as log:
            subprocess.run(args, check=True, cwd=cwd, env=env, stdout=log,
                           stderr=subprocess.STDOUT, timeout=1800)

    run("tar", "-xf", TOOLS / (VERSION + ".tar.xz"))
    changes = adapt(src)
    run("/opt/homebrew/bin/python3.13", "-m", "venv", "--system-site-packages", work / "venv")
    run(python, "-m", "pip", "install", "--no-index", "--no-deps", TOOLS / SETUPTOOLS)
    flags = ["--target-list=aarch64-softmmu", f"--python={python}", "--without-default-features",
             "--enable-tcg", "--enable-system", "--enable-fdt=system", "--enable-pixman",
             "--disable-download", "--disable-docs", "--disable-werror", "--with-pkgversion=kuzelan-e1-8g",
             "--extra-cflags=-I/opt/homebrew/include", "--extra-ldflags=-L/opt/homebrew/lib"]
    run(src / "configure", *flags, cwd=build)
    run(ninja, "-j", "8", BINARY, cwd=build)
    binary = build / BINARY
    check(recipe == sha(Path(__file__)), "build recipe changed")
    record = dict(directory=work.name, archives={k: v[1] for k, v in ARCHIVES.items()},
                  sources=changes, recipe=recipe, configure=flags, executable=sha(binary))
    staged = work / "manifest.json"
    staged.write_text(json.dumps(record, indent=2) + "\n")
    staged.replace(TOOLS / "active.json")
    print("Built", binary, record["executable"])


def selected():
    """Require the private binary and exact source recipe selected by setup."""
    record = json.loads((TOOLS / "active.json").read_text())
    work = TOOLS / record["directory"]
    binary = work / "build" / BINARY
    check(work.parent == TOOLS and work.name.startswith("build-") and binary.resolve() == binary,
          "unexpected QEMU build directory")
    check(record["recipe"] == sha(Path(__file__)) and record["executable"] == sha(binary)
          and record["archives"] == {k: v[1] for k, v in ARCHIVES.items()}
          and record["sources"] == {k: sha(work / VERSION / "hw/arm" / k) for k in ORIGINAL},
          "QEMU build drift, rerun ./kuzelan e1 setup-8g")
    return binary, record
