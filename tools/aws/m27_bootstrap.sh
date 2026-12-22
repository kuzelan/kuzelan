#!/bin/bash
set -euo pipefail
umask 022
# A second, local cutoff. CloudFormation owns the independent deadline.
shutdown -P +510
trap 'shutdown -P now' EXIT
systemctl disable --now ssh.socket ssh.service || true
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends docker.io python3-boto3 ca-certificates curl gawk perl libgmp10 libstdc++6 zlib1g libzstd1 fontconfig cpp libc6-dev
# l4v tools/c-parser/isar_install.ML invokes the native preprocessor.
/usr/bin/cpp -CC /dev/null >/dev/null
if ! command -v docker; then apt-get install -y docker-cli; fi
if ! docker buildx version && apt-cache show docker-buildx >/dev/null 2>&1; then
    apt-get install -y docker-buildx
fi
systemctl start docker
docker version
umask 077
mkdir -m 700 /opt/kuzelan
cd /opt/kuzelan
/usr/bin/python3 -B - <<'PY'
import boto3, hashlib, io, json, pathlib, subprocess, tarfile, time

run = "@RUN@"
bucket = "@BUCKET@"
digest = "@SHA@"
s3 = boto3.client("s3", region_name="eu-west-2")

def put(key, data):
    s3.put_object(Bucket=bucket, Key=key, Body=data, ServerSideEncryption="AES256")

def status(**data):
    put("status", json.dumps(dict(run=run, **data)).encode())

try:
    status(stage="waiting")
    for _ in range(60):
        try:
            body = s3.get_object(Bucket=bucket, Key="input")["Body"].read()
            break
        except s3.exceptions.ClientError as e:
            if e.response["ResponseMetadata"]["HTTPStatusCode"] not in (403, 404):
                raise
            time.sleep(10)
    else:
        raise RuntimeError("launch not authorised")
    if hashlib.sha256(body).hexdigest() != digest:
        raise ValueError("wrong input bundle")
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        tar.extractall(filter="data")
    pathlib.Path("run-id").write_text(run)
    subprocess.run(["chown", "-R", "ubuntu:ubuntu", "/opt/kuzelan"], check=True)
    proc = subprocess.Popen([
        "systemd-run", "--quiet", "--unit=kuzelan-proof", "--collect", "--wait", "--pipe",
        "--working-directory=/opt/kuzelan", "-p", "User=ubuntu", "-p", "Group=ubuntu",
        "-p", "SupplementaryGroups=docker", "-p", "RuntimeMaxSec=7h45min",
        "-p", "MemoryAccounting=yes", "-p", "CPUAccounting=yes",
        "-p", "TimeoutStopSec=8min", "/usr/bin/python3", "-B", "experiments/m2.7-kernel-proofs/replay/remote_worker.py"])
    while proc.poll() is None:
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            progress = pathlib.Path("progress.json")
            if progress.is_file():
                try:
                    status(**json.loads(progress.read_text()))
                except Exception:
                    print("progress delivery failed", flush=True)
    status(stage="uploading")
    with open("evidence.tar.gz", "rb") as f:
        checksum = hashlib.file_digest(f, "sha256").hexdigest()
        f.seek(0)
        put("result", f)
    status(stage="done", exit=proc.returncode, sha256=checksum, input_sha256=digest)
except Exception as exc:
    status(stage="failed", reason=type(exc).__name__)
    raise
PY
