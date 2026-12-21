"""Private per-attempt S3 transport. Local proof checking is a separate gate."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time

from kuzelan_access import REGION, require


BLOCK = dict(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True,
             RestrictPublicBuckets=True)
EXPIRY = dict(ID="expire-attempt", Filter={"Prefix": ""}, Status="Enabled",
              Expiration={"Days": 1})
LIMIT = 4 << 30


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def progress(data, run):
    """Only return bounded, safe-to-display fields. Never trust a worker verdict."""
    require(isinstance(data, dict) and data.get("run") == run, "wrong status source")
    stage = data.get("stage")
    require(stage in ("waiting", "kernel", "builder", "setup", "all", "packaging",
                      "uploading", "done", "failed"), "invalid worker stage")
    result = dict(run=run, stage=stage)
    for key in ("epoch_s", "elapsed_s", "vcpus", "cpu_s", "cpu_percent", "anon_bytes",
                "peak_anon_bytes", "peak_bytes", "free_disk_bytes", "host_peak_used_bytes",
                "host_cpu_percent"):
        if key in data:
            value = data[key]
            require(type(value) in (float, int) and 0 <= value < 2**53, "invalid worker metric")
            result[key] = value
    for key in ("session", "theory", "reason"):
        if key in data:
            require(isinstance(data[key], str) and re.fullmatch(r"[A-Za-z0-9_.-]{0,160}", data[key]),
                    "invalid worker label")
            result[key] = data[key]
    if "finished" in data:
        names = data["finished"]
        require(isinstance(names, list) and len(names) <= 128 and all(
            isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", n) for n in names),
            "invalid session list")
        result["finished"] = names
    if stage == "done":
        require(type(data.get("exit")) is int and -255 <= data["exit"] <= 255, "invalid exit")
        result["exit"] = data["exit"]
        for key in ("sha256", "input_sha256"):
            require(isinstance(data.get(key), str) and re.fullmatch("[0-9a-f]{64}", data[key]),
                    "invalid transport digest")
            result[key] = data[key]
    return result


class Transfer:
    def __init__(self, aws, run: str, out: Path):
        require(re.fullmatch("kuzelan-[0-9a-f]{20}", run) and re.fullmatch("[0-9]{12}", aws.account or ""),
                "invalid transfer target")
        self.aws, self.run, self.out = aws, run, out
        self.tag = {"Key": "KuzelanRun", "Value": run}

    def _call(self, op, *args, timeout=90):
        return self.aws.call("s3api", op, "--bucket", self.run, "--expected-bucket-owner",
                             self.aws.account, *args, timeout=timeout)

    def _check_target(self):
        require(self._call("get-bucket-location")["LocationConstraint"] == REGION, "wrong bucket region")
        require(self.tag in self._call("get-bucket-tagging")["TagSet"], "unrelated bucket")

    def create(self):
        config = dict(LocationConstraint=REGION, Tags=[self.tag])
        self.aws.call("s3api", "create-bucket", "--bucket", self.run, "--object-ownership",
                      "BucketOwnerEnforced", "--create-bucket-configuration", json.dumps(config))
        self._check_target()
        self._call("put-public-access-block", "--public-access-block-configuration", json.dumps(BLOCK))
        self._call("put-bucket-lifecycle-configuration", "--lifecycle-configuration",
                   json.dumps({"Rules": [EXPIRY]}))
        encryption = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
        self._call("put-bucket-encryption", "--server-side-encryption-configuration", json.dumps(encryption))
        # A fresh lifecycle rule may not yet be visible. Never retry a denial
        # or a conflicting policy, and never upload before successful readback.
        for attempt in range(5):
            try:
                expiry = self._call("get-bucket-lifecycle-configuration")["Rules"]
                break
            except RuntimeError as e:
                if attempt == 4 or not str(e).endswith("(NoSuchLifecycleConfiguration)"):
                    raise
                time.sleep(2)
        require(expiry == [EXPIRY], "missing expiry")
        require(self._call("get-public-access-block")["PublicAccessBlockConfiguration"] == BLOCK,
                "missing public access block")
        rules = self._call("get-bucket-encryption")["ServerSideEncryptionConfiguration"]["Rules"]
        require(len(rules) == 1 and rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256",
                "wrong bucket encryption")

    def send(self, data: bytes):
        require(0 < len(data) <= 3 << 20, "unexpected input size")
        checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
        with tempfile.NamedTemporaryFile(dir=self.out) as tmp:
            tmp.write(data)
            tmp.flush()
            info = self._call("put-object", "--key", "input", "--body", tmp.name, "--if-none-match", "*",
                              "--server-side-encryption", "AES256", "--checksum-sha256", checksum)
        require(info["ServerSideEncryption"] == "AES256" and info["ChecksumSHA256"] == checksum,
                "input receipt mismatch")

    def status(self):
        with tempfile.TemporaryDirectory(dir=self.out) as tmp:
            path = Path(tmp) / "status"
            try:
                info = self._call("get-object", "--key", "status", "--range", "bytes=0-65536", path)
            except RuntimeError as e:
                if str(e).endswith("(NoSuchKey)"):
                    return None
                raise
            require(info["ServerSideEncryption"] == "AES256" and path.stat().st_size <= 65536,
                    "invalid status object")
            return progress(json.loads(path.read_bytes()), self.run)

    def retrieve(self, status):
        receipt = progress(status, self.run)
        require(receipt["stage"] == "done", "result unavailable")
        archive = self.out / "evidence.tar.gz"
        if os.path.lexists(archive):
            require(not archive.is_symlink() and archive.is_file() and 0 < archive.stat().st_size < LIMIT
                    and digest(archive) == receipt["sha256"], "existing local evidence mismatch")
            return archive
        head = self._call("head-object", "--key", "result")
        require(head["ServerSideEncryption"] == "AES256" and 0 < head["ContentLength"] < LIMIT,
                "invalid result object")
        # Charge the entire expected transfer even for a lost connection.
        # Atomic exclusive creation bounds total GET attempts across recovery.
        for index in range(2):
            try:
                with tempfile.NamedTemporaryFile(mode="w", dir=self.out) as record:
                    record.write(str(head["ContentLength"]))
                    record.flush()
                    os.fsync(record.fileno())
                    os.link(record.name, self.out / f"download-{index}.bytes")
                break
            except FileExistsError:
                continue
        else:
            raise ValueError("download budget exhausted")
        with tempfile.TemporaryDirectory(dir=self.out) as tmp:
            path = Path(tmp) / "result"
            self._call("get-object", "--key", "result", "--if-match", head["ETag"], path, timeout=1200)
            require(path.stat().st_size == head["ContentLength"] and digest(path) == receipt["sha256"],
                    "evidence digest or length mismatch")
            os.link(path, archive)  # Publish atomically without overwriting earlier evidence.
        return archive

    def result_absent(self):
        """Allow teardown after confirmed expiry, never on a transport error."""
        try:
            self._call("head-object", "--key", "result")
        except RuntimeError as e:
            if str(e).endswith(("(404)", "(NoSuchKey)", "(NoSuchBucket)")):
                return True
            raise
        return False

    def _absent(self):
        try:
            self._call("head-bucket")
        except RuntimeError as e:
            if str(e).endswith(("(404)", "(NoSuchBucket)")):
                return True
            raise
        return False

    def cleanup(self):
        # The controller must stop the writer before deleting transfer objects.
        if self._absent():
            return
        self._check_target()
        for key in ("input", "status", "result"):
            self._call("delete-object", "--key", key)
        self._call("delete-bucket")
        for _ in range(10):
            if self._absent():
                return
            time.sleep(2)
        raise RuntimeError("bucket deletion not confirmed")
