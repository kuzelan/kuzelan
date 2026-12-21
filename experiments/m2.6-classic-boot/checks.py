"""Checks on generated build artifacts. These checks say nothing about installed caps."""

import hashlib
import re
from observe import BootError, CONTROL, READY


def require(ok, message):
    if not ok:
        raise BootError(message)


def profile(out, pi):
    cache = dict(re.findall(r"^(\w+):\w+=(.*)$", (out / "CMakeCache.txt").read_text(), re.M))
    expected = dict(KernelPlatform="bcm2711" if pi else "qemu-arm-virt",
                    KernelVerificationBuild="ON" if pi else "OFF",
                    KernelIsMCS="OFF", KernelArmHypervisorSupport="ON", KernelMaxNumNodes="1",
                    KernelFastpath="ON", KernelHaveFPU="ON", KernelNumDomains="16" if pi else "1",
                    KernelDebugBuild="OFF" if pi else "ON", KernelPrinting="OFF" if pi else "ON")
    for name, value in expected.items():
        require(cache.get(name) == value, f"expected {name}={value}")
    header = (out / "gen_config.h").read_text()
    flags = dict(re.findall(r"^#define CONFIG_(\w+) +(\S+)$", header, re.M))
    enabled = ["ARCH_AARCH64", "ARM_HYPERVISOR_SUPPORT", "MAX_NUM_NODES", "HAVE_FPU", "FASTPATH"]
    enabled += (["PLAT_BCM2711", "ARM_CORTEX_A72", "ARM_PA_SIZE_BITS_44", "VERIFICATION_BUILD"]
                if pi else ["PLAT_QEMU_ARM_VIRT", "ARM_CORTEX_A53", "ARM_PA_SIZE_BITS_40",
                            "DEBUG_BUILD", "PRINTING"])
    disabled = ["KERNEL_MCS"] + (["DEBUG_BUILD", "PRINTING"] if pi else ["VERIFICATION_BUILD"])
    for name in enabled:
        require(flags.get(name) == "1", f"missing CONFIG_{name}")
    for name in disabled:
        require(name not in flags and f"/* disabled: CONFIG_{name} */" in header, f"check CONFIG_{name}")
    require(flags.get("NUM_DOMAINS") == expected["KernelNumDomains"], "domain count")
    if not pi:
        abi = (out / "syscall.h").read_text()
        require("SysRecv = -5," in abi and "SysDebugPutChar = -9," in abi, "unexpected syscall ABI")
        for name in ("CapDLLoaderWriteablePages", "CapDLLoaderStaticAlloc"):
            require(cache.get(name) == "OFF", f"unexpected {name}")
    return expected


def packaging(out, control):
    page = (out / "task.bin").read_bytes()
    marker, other = (CONTROL, READY) if control else (READY, CONTROL)
    require(len(page) == 4096 and page.count(marker) == 1, "invalid task page")
    for name in ("root.elf", "image.elf"):
        data = (out / name).read_bytes()
        require(data.count(page) == 1 and data.count(marker) == 1 and other not in data,
                f"unexpected child contents in {name}")
        # newc fixed header, task.bin with terminator, then alignment to four bytes.
        pos = data.index(page)
        entry = data[pos-120:pos]
        require(entry.startswith(b"070701") and entry[54:62] == b"00001000"
                and entry[94:102] == b"00000009" and entry[110:] == b"task.bin\0\0",
                f"bad task.bin archive entry in {name}")


def check_pi_inputs(hashes, expected):
    for name, digest in expected.items():
        require(name in hashes, f"missing Pi input {name}")
        require(hashes[name] == digest, f"Pi input {name} differs from M2.7")


def check_pi_rejections(reference, hashes, expected):
    """Change each proof input separately while preserving the real build."""
    for name in expected:
        changed = hashlib.sha256((reference / name).read_bytes() + b" ").hexdigest()
        missing = hashes.copy()
        del missing[name]
        for candidate, reason in ((missing, f"missing Pi input {name}"),
                                  (hashes | {name: changed}, f"Pi input {name} differs from M2.7")):
            try:
                check_pi_inputs(candidate, expected)
            except BootError as exc:
                require(str(exc) == reason, f"wrong rejection for {name}: {exc}")
            else:
                raise BootError(f"expected rejection: {reason}")
        print(f"  rejected missing and one-byte changes to {name}")


def check_rejections(positive, reference, scratch):
    """Mutate copies of real artifacts. A rejection must name the changed input."""
    for directory, validator, filename, original, replacement, reason in (
        (positive, profile, "CMakeCache.txt", b"KernelIsMCS:BOOL=OFF", b"KernelIsMCS:BOOL=ON", "KernelIsMCS"),
        (reference, profile, "gen_config.h", b"CONFIG_ARM_PA_SIZE_BITS_44", b"CONFIG_ARM_PA_SIZE_BITS_40",
         "CONFIG_ARM_PA_SIZE_BITS_44"),
        (positive, profile, "syscall.h", b"SysRecv = -5,", b"SysRecv = -7,", "syscall ABI"),
        (positive, packaging, "image.elf", b"task.bin\0\0" + (positive / "task.bin").read_bytes(),
         b"fake.bin\0\0" + (positive / "task.bin").read_bytes(), "archive entry"),
        (positive, packaging, "task.bin", READY, CONTROL, "task page"),
    ):
        for name in ("CMakeCache.txt", "gen_config.h", "syscall.h", "task.bin", "image.elf", "root.elf"):
            if (directory / name).exists():
                (scratch / name).write_bytes((directory / name).read_bytes())
        path = scratch / filename
        data = path.read_bytes()
        require(data.count(original) == 1, f"bad fixture for {reason}")
        path.write_bytes(data.replace(original, replacement))
        try:
            validator(scratch, directory == reference)
        except BootError as exc:
            require(reason in str(exc), f"wrong rejection for {reason}: {exc}")
        else:
            raise BootError(f"accepted mutation of {reason}")
        print(f"  rejected mutation of {reason}")
