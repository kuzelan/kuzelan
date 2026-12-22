"""One fresh replay in the dedicated Ubuntu systemd unit. No AWS API calls."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import traceback

ROOT = Path("/opt/kuzelan")
UNIT = Path("/sys/fs/cgroup/system.slice/kuzelan-proof.service")
WORKER = Path(".evidence/worker")
PROOF = Path(".evidence/m27")


def write_json(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data) + "\n")
    tmp.replace(path)


def counter(name, key):
    return int(dict(line.split() for line in (UNIT / name).read_text().splitlines())[key])


def host_cpu():
    ticks = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(ticks), ticks[3] + ticks[4]


def proof_status():
    # Publish only bounded identifiers, never arbitrary subprocess output.
    status = dict(session="", theory="", finished=[])
    for out in PROOF.glob("all-*"):
        for name in ("umm", "replay"):
            path = out / f"{name}.log"
            if not path.is_file():
                continue
            with path.open(errors="replace") as log:
                for line in log:
                    event = re.match(r"^(Building|Running|Finished) ([\w-]{1,80}) (?:\.\.\.|\()", line)
                    theory = re.match(r"^[\w-]+: theory ([\w.-]{1,160})\b", line)
                    if event and event[1] == "Finished":
                        status["finished"].append(event[2])
                    elif event:
                        status.update(session=event[2], theory="")
                    elif theory:
                        status.update(theory=theory[1])
    return status


class Monitor:
    def __init__(self):
        self.start = time.monotonic()
        self.cpu_start = counter("cpu.stat", "usage_usec")
        self.cores = len(os.sched_getaffinity(0))
        self.peak_anon = 0
        self.ticks, self.idle = host_cpu()
        self.host_peak = 0
        self.stages = []

    def sample(self, stage):
        elapsed = time.monotonic() - self.start
        seconds = (counter("cpu.stat", "usage_usec") - self.cpu_start) / 1e6
        anon = counter("memory.stat", "anon")
        self.peak_anon = max(self.peak_anon, anon)
        ticks, idle = host_cpu()
        mem = {s.split(":")[0]: int(s.split()[1])*1024
               for s in Path("/proc/meminfo").read_text().splitlines()}
        self.host_peak = max(self.host_peak, mem["MemTotal"] - mem["MemAvailable"])
        row = dict(stage=stage, epoch_s=int(time.time()), elapsed_s=round(elapsed, 3),
                   vcpus=self.cores, cpu_s=round(seconds, 3),
                   cpu_percent=round(100 * seconds / (elapsed * self.cores), 2),
                   anon_bytes=anon, peak_anon_bytes=self.peak_anon,
                   peak_bytes=int((UNIT / "memory.peak").read_text()),
                   host_peak_used_bytes=self.host_peak,
                   host_cpu_percent=round(100*(1-(idle-self.idle)/max(1, ticks-self.ticks)), 2),
                   free_disk_bytes=shutil.disk_usage(".").free, **proof_status())
        with (WORKER / "samples.jsonl").open("a") as samples:
            print(json.dumps(row), file=samples)
        write_json(Path("progress.json"), row)
        print(json.dumps(row), flush=True)
        return row

    def run(self, label, args, stdin=None):
        stage = dict(name=label, command=args, exit=None)
        self.stages.append(stage)
        start = time.monotonic()
        self.sample(label)
        with (WORKER / (label + ".log")).open("xb") as log:
            proc = subprocess.Popen(args, stdin=stdin or subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            try:
                while True:
                    try:
                        stage["exit"] = proc.wait(timeout=30)
                        break
                    except subprocess.TimeoutExpired:
                        self.sample(label)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait()
                stage.update(exit=proc.returncode, elapsed_s=round(time.monotonic() - start, 3))
        if proc.returncode:
            raise subprocess.CalledProcessError(proc.returncode, args)


def setup_kernel(monitor):
    # Same classic builder and lock as M2.6. No QEMU or userspace dependencies.
    cache = Path(".tools/m26")
    cache.mkdir(parents=True)
    kernel = json.loads(Path("experiments/m2.6-classic-boot/sources.json").read_text())["seL4"]
    archive = cache / "seL4.tar.gz"
    url = "https://codeload.github.com/seL4/seL4/tar.gz/" + kernel["revision"]
    monitor.run("kernel", ["curl", "-fsSL", "--proto", "=https", "--max-time", "300",
                           "--retry", "2", url, "-o", str(archive)])
    if hashlib.sha256(archive.read_bytes()).hexdigest() != kernel["sha256"]:
        raise ValueError("seL4 archive mismatch")
    recipe = Path("experiments/m2.6-classic-boot/Dockerfile")
    iid = cache / "iid"
    with recipe.open("rb") as source:
        monitor.run("builder", ["docker", "build", "--iidfile", str(iid),
                                "-t", "kuzelan-m26:local", "-"], source)
    write_json(cache / "builder.json", dict(image=iid.read_text().strip(),
                                           recipe=hashlib.sha256(recipe.read_bytes()).hexdigest()))


def package():
    # Explicit selection avoids duplicating the distribution, archives or heaps.
    # New tar headers ensure regular files only and no host owner information.
    selected = list(WORKER.glob("*"))
    for out in PROOF.glob("all-*"):
        for pattern in ("*.json", "*.log", "probe/*", "l4v/**/*", "work/*.txt", "work/*.h",
                        "work/*.c_pp", "home/.isabelle/*/etc/*", "home/.isabelle/*/heaps/*/log/*"):
            selected.extend(out.glob(pattern))
    temp = Path("evidence.tar.gz.part")
    with tarfile.open(temp, "x:gz", compresslevel=3) as tar:
        for path in sorted(selected):
            if path.is_symlink() or not path.is_file():
                continue
            if path.resolve() != path.absolute():
                raise ValueError("unexpected symlink in evidence path")
            info = tarfile.TarInfo(path.as_posix())
            info.size = path.stat().st_size
            info.mode = 0o600
            with path.open("rb") as source:
                tar.addfile(info, source)
    if temp.stat().st_size >= 4 << 30:
        raise ValueError("evidence exceeds transfer limit")
    temp.rename("evidence.tar.gz")


def interrupt(signum, frame):
    raise InterruptedError(f"signal {signum}")


def main():
    os.chdir(ROOT)
    os.umask(0o077)
    if any(os.path.lexists(p) for p in (".tools", ".evidence", "evidence.tar.gz",
                                        "evidence.tar.gz.part", "progress.json")):
        raise ValueError("worker requires a clean directory")
    WORKER.mkdir(parents=True)
    result = dict(exit=1)
    monitor = None
    try:
        signal.signal(signal.SIGTERM, interrupt)
        signal.signal(signal.SIGINT, interrupt)
        os.environ.clear()
        os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8", HOME=str(ROOT / ".home"),
                          DOCKER_HOST="unix:///var/run/docker.sock")
        Path(".home").mkdir()
        if "0::/system.slice/kuzelan-proof.service" not in Path("/proc/self/cgroup").read_text().splitlines():
            raise ValueError("expected a dedicated kuzelan-proof.service cgroup")
        monitor = Monitor()
        write_json(WORKER / "host.json", dict(kernel=os.uname().release, arch=os.uname().machine,
                   python=sys.version, os_release=Path("/etc/os-release").read_text(),
                   cpp=subprocess.check_output(["/usr/bin/cpp", "--version"], text=True).splitlines()[0],
                   docker=subprocess.check_output(["docker", "--version"], text=True).strip()))
        setup_kernel(monitor)
        monitor.run("setup", ["./kuzelan", "m2.7", "setup"])
        monitor.run("all", ["./kuzelan", "m2.7", "all", "--aws-worker"])
        outputs = list(PROOF.glob("all-*"))
        if len(outputs) != 1 or not (outputs[0] / "verified.json").is_file():
            raise ValueError("missing unique completion record")
        result["exit"] = 0
    except (Exception, KeyboardInterrupt):
        with (WORKER / "error.log").open("w") as log:
            traceback.print_exc(file=log)
    finally:
        if monitor is not None:
            result["stages"] = monitor.stages
            try:
                result.update(monitor.sample("packaging"))
            except Exception:
                result["exit"] = 1
                with (WORKER / "error.log").open("a") as log:
                    traceback.print_exc(file=log)
        write_json(WORKER / "result.json", result)
        package()
    return result["exit"]


if __name__ == "__main__":
    sys.exit(main())
