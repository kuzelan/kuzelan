"""Single-use London proof worker. Only main() makes AWS calls."""
import argparse
from decimal import Decimal, InvalidOperation
import base64
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "verification"))
from review_m27 import review, require, runner, sha
import kuzelan_access as access
from kuzelan_access import AWS, REGION, identity, environment
from verification_budget import CANARY, FULL, available

ROOT = Path(__file__).resolve().parents[2]
STORE = ROOT / ".evidence/m27-aws"
BOOTSTRAP = ROOT / "tools/aws/m27_bootstrap.sh"
CLASSIC = "experiments/m2.6-classic-boot"
REPLAY = "experiments/m2.7-kernel-proofs/replay"
FILES = (
    "kuzelan", "experiments/m2.7-kernel-proofs/run.py",
    f"{CLASSIC}/Dockerfile", f"{CLASSIC}/sources.json",
    f"{REPLAY}/Dockerfile", f"{REPLAY}/gate.py", f"{REPLAY}/test_gate.py",
    f"{REPLAY}/generate.sh", f"{REPLAY}/audit/ROOT", f"{REPLAY}/audit/KuzelanAudit.thy",
    f"{REPLAY}/remote_worker.py", "tools/verification/review_m27.py",
    "tools/verification/test_review_m27.py",
)
STACK_MINUTES = 600
MAX_ARCHIVE = 4 << 30


def reserve(spent, canary):
    # 10 hours, teardown margin, transfer, storage, IPv4 and tax allowance.
    cap = float(CANARY if canary else FULL)
    require(math.isfinite(spent) and 0 <= spent <= float(access.LIMIT) - cap, "insufficient authorised budget")
    return cap


def bundle():
    output = io.BytesIO()
    # Preserve the submitted bytes across Python's gzip default-level change.
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0, compresslevel=6) as gz, \
            tarfile.open(fileobj=gz, mode="w") as tar:
        for name in FILES:
            path = ROOT / name
            require(path.is_file() and path.resolve() == path, "invalid source " + name)
            data = path.read_bytes()
            require(0 < len(data) < 256 * 1024, "unexpected input size")
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o755 if name == "kuzelan" else 0o644
            tar.addfile(entry, io.BytesIO(data))
    # Match the reader's entire source inventory without widening the upload.
    expected = {name.removeprefix(REPLAY + "/") for name in FILES if name.startswith(REPLAY + "/")}
    require(set(runner["files"](ROOT / REPLAY)) == expected,
            "replay inventory differs from the worker input list")
    return output.getvalue()


def unpack(path, dest):
    require(path.stat().st_size <= MAX_ARCHIVE and not os.path.lexists(dest), "invalid destination or size")
    dest.mkdir(mode=0o700)
    seen = set()
    total = 0
    with tarfile.open(path, "r|gz") as tar:
        for item in tar:
            name = item.name
            total += item.size
            require(len(seen) < 60000 and total <= 8 << 30 and 0 <= item.size <= 2 << 30 and
                    item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and item.sparse is None and
                    re.fullmatch(r"\.evidence/(?:worker|m27/all-[a-z0-9_]{8})/[^\\\x00-\x1f]{1,900}", name)
                    and not set(name.split("/")) & {"", ".", ".."} and name not in seen,
                    "invalid evidence member")
            seen.add(name)
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(item) as src, target.open("xb") as sink:
                shutil.copyfileobj(src, sink, 1024 * 1024)
    require(seen, "empty record")


def user_data(run, bucket, digest):
    require(BOOTSTRAP.resolve() == BOOTSTRAP and BOOTSTRAP.is_file() and
            0 < BOOTSTRAP.stat().st_size <= 16384, "invalid bootstrap source")
    script = BOOTSTRAP.read_text()
    for marker, value in (("@RUN@", run), ("@BUCKET@", bucket), ("@SHA@", digest)):
        require(script.count(marker) == 1, "wrong bootstrap template")
        script = script.replace(marker, value)
    require(len(script.encode()) <= 16384, "oversized bootstrap")
    return base64.b64encode(script.encode()).decode()


def template(run, ami, bucket, canary, digest=None):
    ref = lambda name: {"Ref": name}
    def obj(kind, **properties):
        return {"Type": "AWS::" + kind, "Properties": properties}
    tags = [{"Key": "KuzelanRun", "Value": run}]
    vpc = ref("Network")
    resources = {
        "Network": obj("EC2::VPC", CidrBlock="10.91.0.0/24", EnableDnsSupport=True, Tags=tags),
        "Gateway": obj("EC2::InternetGateway", Tags=tags),
        "Attachment": obj("EC2::VPCGatewayAttachment", VpcId=vpc, InternetGatewayId=ref("Gateway")),
        "Subnet": obj("EC2::Subnet", VpcId=vpc, CidrBlock="10.91.0.0/25", Tags=tags),
        "Table": obj("EC2::RouteTable", VpcId=vpc, Tags=tags),
        "Association": obj("EC2::SubnetRouteTableAssociation", SubnetId=ref("Subnet"), RouteTableId=ref("Table")),
        "DefaultRoute": obj("EC2::Route", RouteTableId=ref("Table"), GatewayId=ref("Gateway"),
                            DestinationCidrBlock="0.0.0.0/0"),
        "Firewall": obj("EC2::SecurityGroup", VpcId=vpc, GroupDescription="Kuzelan outbound only",
                        Tags=tags, SecurityGroupEgress=[
                            dict(IpProtocol="tcp", FromPort=p, ToPort=p, CidrIp="0.0.0.0/0") for p in (80, 443)]),
    }
    resources["DefaultRoute"]["DependsOn"] = "Attachment"
    worker = obj("EC2::Instance", ImageId=ami, InstanceType="t3.micro" if canary else "m7i.4xlarge",
                 InstanceInitiatedShutdownBehavior="terminate", Tags=tags, PropagateTagsToVolumeOnCreation=True,
                 MetadataOptions=dict(HttpTokens="required", HttpPutResponseHopLimit=1),
                 NetworkInterfaces=[dict(DeviceIndex="0", SubnetId=ref("Subnet"), AssociatePublicIpAddress=True,
                                         DeleteOnTermination=True, GroupSet=[ref("Firewall")])],
                 BlockDeviceMappings=[dict(DeviceName="/dev/sda1", Ebs=dict(Encrypted=True, VolumeType="gp3",
                                           VolumeSize=12 if canary else 80, DeleteOnTermination=True))])
    worker["DependsOn"] = ["DefaultRoute", "Association"]
    worker["CreationPolicy"] = {"ResourceSignal": {"Count": 1, "Timeout": "PT2M" if canary else "PT9H"}}
    resources["Worker"] = worker
    if not canary:
        arn = "arn:aws:s3:::" + bucket + "/"
        policy = dict(Version="2012-10-17", Statement=[
            dict(Effect="Allow", Action="s3:GetObject", Resource=arn + "input"),
            dict(Effect="Allow", Action="s3:PutObject", Resource=[arn + "status", arn + "result"])])
        trust = dict(Version="2012-10-17", Statement=[
            dict(Effect="Allow", Action="sts:AssumeRole", Principal=dict(Service="ec2.amazonaws.com"))])
        resources["Role"] = obj("IAM::Role", AssumeRolePolicyDocument=trust,
                                Policies=[dict(PolicyName="Transfer", PolicyDocument=policy)])
        resources["Profile"] = obj("IAM::InstanceProfile", Roles=[ref("Role")])
        # Only bootstrap configures/deletes the stack. The controller's normal
        # session can exchange these three objects in this one run only.
        operator = {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/OrganizationAccountAccessRole"}
        controller = dict(Version="2012-10-17", Statement=[
            dict(Effect="Allow", Action="s3:ListBucket", Resource=arn.rstrip("/")),
            dict(Effect="Allow", Action="s3:PutObject", Resource=arn + "input"),
            dict(Effect="Allow", Action="s3:GetObject", Resource=[arn + "status", arn + "result"])])
        resources["Controller"] = obj("IAM::Role", AssumeRolePolicyDocument=dict(Version="2012-10-17",
            Statement=[dict(Effect="Allow", Action="sts:AssumeRole", Principal=dict(AWS=operator))]),
            Policies=[dict(PolicyName="RunController", PolicyDocument=controller)])
        worker["DependsOn"].append("Controller")
        worker["Properties"].update(IamInstanceProfile=ref("Profile"),
                                    UserData=user_data(run, bucket, digest or "0"*64))
    return {"Resources": resources}


class Operator:
    """Temporary STS role credentials, passed only to the local AWS CLI."""
    def __init__(self, run):
        self.run = run
        self.account = run.aws.account
        self.renew_at = 0
        self.role = run.cfn("describe-stack-resource", "--logical-resource-id",
                            "Controller")["StackResourceDetail"]["PhysicalResourceId"]
        require(self.role.lower().startswith(run.name + "-controller-"), "unexpected controller role")

    def call(self, service, operation, *args, timeout=90):
        require(service == "s3api" and operation in ("put-object", "head-object", "get-object"),
                "unsupported controller operation")
        if time.monotonic() >= self.renew_at:
            role = f"arn:aws:iam::{self.account}:role/{self.role}"
            session = self.run.aws.call("sts", "assume-role", "--role-arn", role,
                                        "--role-session-name", self.run.name, "--duration-seconds", "3600")
            creds = session["Credentials"]
            self.env = environment()
            self.env.update(AWS_ACCESS_KEY_ID=creds["AccessKeyId"], AWS_SECRET_ACCESS_KEY=creds["SecretAccessKey"],
                            AWS_SESSION_TOKEN=creds["SessionToken"])
            caller = self._request("sts", "get-caller-identity")
            require(caller["Account"] == self.account and caller["Arn"] ==
                    f"arn:aws:sts::{self.account}:assumed-role/{self.role}/{self.run.name}", "wrong operator")
            self.renew_at = time.monotonic() + 3300
        return self._request(service, operation, *args, timeout=timeout)

    def _request(self, service, operation, *args, timeout=90):
        cmd = ["aws", "--region", REGION, "--output", "json", "--no-cli-pager", service, operation,
               *map(str, args)]
        env = dict(self.env, AWS_MAX_ATTEMPTS="1") if operation == "get-object" else self.env
        res = subprocess.run(cmd, env=env, timeout=timeout, capture_output=True)
        if res.returncode:
            reason = re.search(rb"An error occurred \(([A-Za-z0-9.]+)\)", res.stderr)
            raise RuntimeError(operation + " failed (" + (reason[1].decode() if reason else "CLI error") + ")")
        return json.loads(res.stdout or b"{}")


def check_worker(instance, volume, group, run, canary):
    tag = dict(Key="KuzelanRun", Value=run)
    require(all(tag in x.get("Tags", []) for x in (instance, volume, group)), "wrong resource owner")
    require(instance["InstanceType"] == ("t3.micro" if canary else "m7i.4xlarge") and
            instance["State"]["Name"] == "running" and not instance.get("InstanceLifecycle") and
            not instance.get("KeyName") and instance["MetadataOptions"]["HttpTokens"] == "required" and
            instance["MetadataOptions"]["HttpPutResponseHopLimit"] == 1, "wrong worker")
    block, = instance["BlockDeviceMappings"]
    attachment, = volume["Attachments"]
    require(instance["RootDeviceType"] == "ebs" and block["DeviceName"] == instance["RootDeviceName"]
            == attachment["Device"] == "/dev/sda1" and volume["VolumeType"] == "gp3" and
            volume["Encrypted"] is True and volume["Size"] == (12 if canary else 80) and
            volume["VolumeId"] == block["Ebs"]["VolumeId"] and block["Ebs"]["DeleteOnTermination"] is True
            and attachment["DeleteOnTermination"] is True and attachment["InstanceId"] == instance["InstanceId"]
            and attachment["State"] == "attached", "wrong root disk")
    nic, = instance["NetworkInterfaces"]
    require(nic["Attachment"]["DeleteOnTermination"] is True and nic["Attachment"]["DeviceIndex"] == 0
            and group["VpcId"] == instance["VpcId"] == nic["VpcId"] and group["IpPermissions"] == [] and
            all([g["GroupId"] for g in x] == [group["GroupId"]] for x in
                (nic["Groups"], instance["SecurityGroups"])), "wrong network boundary")


def check_expiry(events):
    worker = [e for e in events if e["ResourceType"] == "AWS::EC2::Instance"
              and e["LogicalResourceId"] == "Worker"]
    failed, = [e for e in worker if e["ResourceStatus"] == "CREATE_FAILED"]
    deleted, = [e for e in worker if e["ResourceStatus"] == "DELETE_COMPLETE"]
    stack, = [e for e in events if e["ResourceType"] == "AWS::CloudFormation::Stack"
              and e["ResourceStatus"] == "DELETE_COMPLETE"]
    require(failed["StackId"] == deleted["StackId"] == stack["StackId"] and
            failed["PhysicalResourceId"] == deleted["PhysicalResourceId"] and
            events.index(stack) < events.index(deleted) < events.index(failed) and
            re.fullmatch(r"Failed to receive 1 resource signal\(s\) within the specified duration\.?|"
                         r"Received 0 SUCCESS signal\(s\) out of 1\.?\s*"
                         r"(?:Unable to satisfy 100% MinSuccessfulInstancesPercent requirement\.?)?",
                         failed.get("ResourceStatusReason", ""), re.I),
            "missing independent signal timeout")


def save(path, data):
    temp = path.with_suffix(".writing")
    temp.write_text(json.dumps(data, indent=2) + "\n")
    temp.replace(path)


def read(path):
    return json.loads(path.read_text())


def rate_card():
    import csv
    path = STORE / "london.csv"
    if not path.is_file() or not 0 <= time.time() - path.stat().st_mtime < 86400:
        url = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonEC2/current/eu-west-2/index.csv"
        temp = path.with_suffix(".part")
        subprocess.run(["curl", "-q", "--proto", "=https", "--max-time", "240", "-fsS", url, "-o", temp],
                       check=True)
        temp.replace(path)
    prices = {}
    with path.open() as f:
        for _ in range(5):
            next(f)
        for item in csv.DictReader(f):
            if item["TermType"] != "OnDemand" or item["Currency"] != "USD" or item["Location"] != "EU (London)":
                continue
            if item["usageType"].endswith("EBS:VolumeUsage.gp3"):
                prices["disk"] = float(item["PricePerUnit"])
            elif (item["Instance Type"] in ("m7i.4xlarge", "t3.micro") and item["Tenancy"] == "Shared"
                  and item["CapacityStatus"] == "Used" and item["Operating System"] == "Linux"
                  and item["operation"] == "RunInstances"):
                prices[item["Instance Type"]] = float(item["PricePerUnit"])
    require(0 < prices["m7i.4xlarge"] <= 1 and 0 < prices["t3.micro"] <= .02 and
            0 < prices["disk"] <= .12, "review updated prices before provisioning")
    return dict(prices, source_sha256=sha(path))


def estimate(state, seconds, size=0):
    canary = state["canary"]
    rates = state["rates"]
    hourly = rates["t3.micro" if canary else "m7i.4xlarge"] + .005 + rates["disk"] * (12 if canary else 80) / 672
    transfer = 0 if canary else .01 + .10 * size / 1e9
    return round((hourly * max(60, seconds) / 3600 + transfer) * 1.25, 6)


def cloud_login():
    from kuzelan_access import settings
    info = settings()
    return identity(access.bootstrap(), info["account"]), info


def platform_image(aws):
    parameter = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
    ami = aws.call("ssm", "get-parameter", "--name", parameter)["Parameter"]["Value"]
    image, = aws.call("ec2", "describe-images", "--owners", "099720109477", "--image-ids", ami)["Images"]
    require(image["State"] == "available" and image["RootDeviceName"] == "/dev/sda1"
            and image["Architecture"] == "x86_64" and not image.get("ProductCodes"), "unexpected Ubuntu image")
    return ami


class Run:
    def __init__(self, aws, out, state):
        self.aws, self.out, self.s = aws, out, state
        self.name = out.name
        require(re.fullmatch(r"kuzelan-[0-9a-f]{20}", self.name) and self.s["run"] == self.name
                and self.s["account"] == aws.account, "wrong recovery target")

    def record(self, **updates):
        self.s.update(updates)
        save(self.out / "state.json", self.s)

    def cfn(self, operation, *args):
        return self.aws.call("cloudformation", operation, "--stack-name", self.s.get("arn", self.name), *args)

    def stack(self):
        stack, = self.cfn("describe-stacks")["Stacks"]
        arn = stack["StackId"]
        require(arn.startswith(f"arn:aws:cloudformation:{REGION}:{self.aws.account}:stack/{self.name}/")
                and stack["StackName"] == self.name, "unexpected stack identity")
        if not self.s.get("arn"):
            self.record(arn=arn)
        return stack

    def launch(self, spec):
        save(self.out / "template.json", spec)
        timeout = 10 if self.s["canary"] else STACK_MINUTES
        self.record(template=sha(self.out / "template.json"), attempted=True, timeout=timeout)
        result = self.cfn("create-stack", "--on-failure", "DELETE", "--timeout-in-minutes", str(timeout),
                          "--template-body", "file://" + str(self.out / "template.json"),
                          "--client-request-token", self.name, "--capabilities", "CAPABILITY_IAM")
        self.record(arn=result["StackId"])
        actual = self.cfn("get-template", "--template-stage", "Original")["TemplateBody"]
        require((json.loads(actual) if isinstance(actual, str) else actual) == spec, "changed template")
        until = time.monotonic() + 540
        while time.monotonic() < until:
            stack = self.stack()
            require(stack["StackStatus"] == "CREATE_IN_PROGRESS" and stack["TimeoutInMinutes"] == timeout
                    and not stack["DisableRollback"], "stack creation failed or unguarded")
            instances = self.instances()
            if len(instances) == 1 and instances[0]["State"]["Name"] == "running":
                self.inspect(instances[0])
                return
            time.sleep(7)
        raise TimeoutError("worker did not start")

    def instances(self):
        pages = self.aws.call("ec2", "describe-instances", "--filters", "Name=tag:KuzelanRun,Values=" + self.name)
        return [i for r in pages.get("Reservations", []) for i in r["Instances"]]

    def inspect(self, i):
        require(i["ImageId"] == self.s["ami"] and i["Placement"]["AvailabilityZone"].startswith(REGION),
                "wrong deployment")
        vol = i["BlockDeviceMappings"][0]["Ebs"]["VolumeId"]
        sg = i["SecurityGroups"][0]["GroupId"]
        v, = self.aws.call("ec2", "describe-volumes", "--volume-ids", vol)["Volumes"]
        group, = self.aws.call("ec2", "describe-security-groups", "--group-ids", sg)["SecurityGroups"]
        check_worker(i, v, group, self.name, self.s["canary"])
        self.record(instance=i["InstanceId"], volume=vol, eni=i["NetworkInterfaces"][0]["NetworkInterfaceId"],
                    vpc=i["VpcId"], sg=sg, checked=time.time(), launch=i["LaunchTime"])
        save(self.out / "worker.json", {"instance": i, "volume": v, "group": group})
        print("Observed running", i["InstanceType"], "encrypted gp3, IMDSv2, zero ingress", flush=True)

    def wait_deleted(self, automatic):
        deadline = time.monotonic() + 850
        signalled, retries = False, 0
        while time.monotonic() < deadline:
            status = self.stack()["StackStatus"]
            if status == "DELETE_COMPLETE":
                events = self.cfn("describe-stack-events")["StackEvents"]
                save(self.out / "events.json", events)
                return events
            if not automatic and status == "DELETE_FAILED" and signalled:
                require(retries < 2, "delete failed repeatedly, check stack events")
                retries += 1
                signalled = False
            if not automatic and not signalled and status in ("CREATE_IN_PROGRESS", "CREATE_COMPLETE", "DELETE_FAILED"):
                self.record(manual=True)
                if status == "CREATE_IN_PROGRESS" and self.s.get("instance"):
                    try:
                        self.cfn("signal-resource", "--logical-resource-id", "Worker",
                                 "--unique-id", self.name, "--status", "FAILURE")
                    except RuntimeError:
                        self.cfn("delete-stack")
                else:
                    self.cfn("delete-stack")
                signalled = True
            time.sleep(10)
        raise TimeoutError("deletion not confirmed")

    def verify_removed(self, events):
        require(all(i["State"]["Name"] == "terminated" for i in self.instances()), "instance still present")
        if self.s.get("instance"):
            matches = self.aws.call("ec2", "describe-instances", "--filters",
                                    "Name=instance-id,Values=" + self.s["instance"])
            require(all(i["State"]["Name"] == "terminated" for r in matches.get("Reservations", [])
                        for i in r["Instances"]), "worker ID remains live")
        checks = {"instances": 0}
        for kind, key in [("volumes", "Volumes"), ("security-groups", "SecurityGroups"), ("vpcs", "Vpcs"),
                          ("internet-gateways", "InternetGateways"), ("route-tables", "RouteTables"),
                          ("subnets", "Subnets")]:
            result = self.aws.call("ec2", "describe-" + kind, "--filters", "Name=tag:KuzelanRun,Values=" + self.name)
            require(not result.get(key), "remaining " + kind)
            checks[kind] = 0
        for kind, param, field, key in (("network-interfaces","network-interface-id","eni","NetworkInterfaces"),
                                        ("volumes","volume-id","volume","Volumes")):
            if field in self.s:
                result = self.aws.call("ec2", "describe-" + kind, "--filters", f"Name={param},Values={self.s[field]}")
                require(not result.get(key), "orphan " + field)
                checks[field] = 0
        for logical, name in [("Role", "role"), ("Controller", "role"), ("Profile", "instance-profile")]:
            for rid in {e.get("PhysicalResourceId") for e in events if e["LogicalResourceId"] == logical} - {None, ""}:
                try:
                    self.aws.call("iam", "get-" + name, "--" + name + "-name", rid)
                except RuntimeError as exc:
                    require("(NoSuchEntity)" in str(exc), "IAM cleanup unknown")
                else:
                    raise ValueError("IAM resource remains")
                checks[logical] = 0
        save(self.out / "absence.json", checks)
        print("Stack deletion confirmed and EC2 inventory clear", flush=True)

    def reconcile_launch(self):
        # CreateStack may have succeeded even if the CLI lost its reply.
        # List also sees already deleted stacks, which name lookup misses.
        for attempt in range(4):
            if attempt:
                time.sleep(10)
            matches = [s for s in self.aws.call("cloudformation", "list-stacks")["StackSummaries"]
                       if s["StackName"] == self.name]
            if matches:
                stack, = matches
                arn = stack["StackId"]
                require(arn.startswith(f"arn:aws:cloudformation:{REGION}:{self.aws.account}:stack/{self.name}/"),
                        "unexpected stack ARN")
                events = self.aws.call("cloudformation", "describe-stack-events",
                                       "--stack-name", arn)["StackEvents"]
                require(any(e.get("ClientRequestToken") == self.name and e["StackId"] == arn
                            and e["ResourceType"] == "AWS::CloudFormation::Stack"
                            and e["ResourceStatus"] == "CREATE_IN_PROGRESS" for e in events),
                        "unrecognised launch")
                self.record(arn=arn)
                return
        require(not self.s.get("sent") and not self.s.get("instance"), "missing known stack")
        self.record(no_stack_observed=True)

    def protected_cleanup(self, events=None):
        # Defer an interrupt through cleanup, but never lose a cancellation
        # between the canary and the paid replay in "all".
        cancelled = False

        def defer(*_):
            nonlocal cancelled
            cancelled = True

        handlers = {sig: signal.signal(sig, defer) for sig in
                    (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
        try:
            self.cleanup(events)
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
        if cancelled:
            raise KeyboardInterrupt()

    def cleanup(self, events=None):
        from m27_transfer import Transfer
        from verification_budget import settle, ledger
        if self.s.get("attempted"):
            if not self.s.get("arn"):
                self.reconcile_launch()
            if not self.s.get("arn"):
                events = []
            if events is None:
                events = self.wait_deleted(False)
            self.verify_removed(events)
        if self.s.get("storage") and not self.s.get("bucket_deleted"):
            transfer = Transfer(self.aws, self.name, self.out)
            if self.s.get("sent") and not (self.out / "receipt.json").exists() and not transfer._absent():
                status = transfer.status()
                if status and status["stage"] == "done":
                    save(self.out / "receipt.json", status)
            if (self.out / "receipt.json").exists() and not self.s.get("received"):
                # Leave the reservation open and the expiring object recoverable
                # if local retrieval failed. Compute is already gone.
                receipt = read(self.out / "receipt.json")
                if not (self.out / "evidence.tar.gz").exists() and transfer.result_absent():
                    self.record(evidence_lost=True)
                else:
                    archive = transfer.retrieve(receipt)
                    self.record(received=sha(archive))
            transfer.cleanup()
            self.record(bucket_deleted=True)
        elapsed = time.time() - self.s["start"]
        if self.s.get("no_stack_observed") and not self.s.get("arn"):
            # Treat a lost reply as a possible launch even after several empty
            # listings. Keep the reservation until a post-timeout inspection.
            require(elapsed >= self.s["timeout"] * 60 + 600,
                    "launch uncertain, retry destroy after stack deadline plus ten minutes")
        archive = self.out / "evidence.tar.gz"
        received = sum(int(p.read_text()) for p in self.out.glob("download-*.bytes"))
        charge = estimate(self.s, elapsed, max(received, archive.stat().st_size if archive.exists() else 0))
        self.record(elapsed_s=round(elapsed, 2), estimate_usd=charge)
        with ledger(self.aws.account) as rows:
            reserved = rows[self.name]["state"] == "reserved"
        if reserved:
            settle(self.aws.account, self.name, charge, cleanup_verified=True)
        self.record(cleanup_verified=True)
        print(f"Verified removal after {elapsed:.0f}s. Conservative estimate USD {charge:.4f}", flush=True)


def preflight(action, maximum):
    """Require the whole requested operation to fit before any reservation or write."""
    amounts = {"canary": CANARY, "interrupt-test": CANARY, "run": FULL, "all": CANARY + FULL}
    needed = amounts[action]
    try:
        cap = Decimal(maximum or "0")
    except InvalidOperation as exc:
        raise ValueError("invalid USD limit") from exc
    require(cap.is_finite() and cap >= needed, f"explicit --max-cost-usd of at least {needed} required")
    from verification_budget import ledger
    aws, info = cloud_login()
    spend = access.verify_budget(aws, info["alerts"])
    with ledger(aws.account) as rows:
        require(all(r["state"] == "cleaned" for r in rows.values()), "unresolved reservation")
        remaining = available(spend, rows)
        require(remaining >= needed, "insufficient authorised budget for the entire request")
    if action in ("all", "run"):
        require(shutil.disk_usage(ROOT).free >= 24 << 30, "need 24 GiB free for evidence review")
        require(0 < len(bundle()) <= 3 << 20, "invalid worker bundle")
        placeholder = "kuzelan-" + "0"*20
        user_data(placeholder, placeholder, "0"*64)
    quota = aws.call("service-quotas", "get-service-quota", "--service-code", "ec2",
                     "--quota-code", "L-1216C47A")["Quota"]["Value"]
    require(quota >= (2 if needed == CANARY else 16), "insufficient London quota")
    STORE.mkdir(parents=True, exist_ok=True)
    rates = rate_card()
    for small in ([True, False] if action == "all" else [needed == CANARY]):
        worst = estimate(dict(canary=small, rates=rates), 1200 if small else 12*3600, 2*MAX_ARCHIVE)
        require(worst <= reserve(float(spend), small), "price envelope exceeded")
        print("Expiry worker" if small else "Proof worker", f"estimated envelope USD {worst:.4f}", flush=True)
    print(f"{REGION} available USD {remaining}, requested reservations USD {needed}", flush=True)
    return aws.account


def start(canary, interrupt=False, *, expected_account=None):
    from kuzelan_access import verify_budget
    from verification_budget import reserve_run, ledger
    aws, info = cloud_login()
    require(expected_account is None or aws.account == expected_account, "account changed since preflight")
    spend = verify_budget(aws, info["alerts"])
    quota = aws.call("service-quotas", "get-service-quota", "--service-code", "ec2",
                     "--quota-code", "L-1216C47A")["Quota"]["Value"]
    require(quota >= (2 if canary else 16), "insufficient London quota")
    STORE.mkdir(parents=True, exist_ok=True)
    rates = rate_card()
    ami = platform_image(aws)
    with ledger(aws.account) as rows:
        if not canary or interrupt:
            # Never fall back to an older pass after a failed expiry test.
            for key, row in reversed(rows.items()):
                if not key.startswith("kuzelan-") or row["kind"] != "canary":
                    continue
                directory = STORE / key
                proven = read(directory / "state.json")
                if proven["interrupt"] is False:
                    break
            else:
                raise ValueError("automatic termination test required")
            require(row["state"] == "cleaned" and (directory / "passed.json").is_file(),
                    "latest automatic termination test did not pass")
            require(0 <= time.time() - proven["start"] < 86400 and proven["ami"] == ami,
                    "expired canary or changed image")
            require(proven["account"] == aws.account and proven["canary"] and not proven.get("manual")
                    and proven["cleanup_verified"] and proven["run"] == key and
                    read(directory / "passed.json")["event_sha256"] == sha(directory / "events.json")
                    and all(read(directory / "absence.json").get(k) == 0 for k in
                            ("instances", "volumes", "vpcs", "eni", "volume", "security-groups",
                             "internet-gateways", "route-tables", "subnets")),
                    "unconfirmed automatic termination")
            events = read(directory / "events.json")
            require(all(e["StackId"] == proven["arn"] for e in events) and
                    all(e.get("PhysicalResourceId") == proven["instance"] for e in events if
                        e["LogicalResourceId"] == "Worker" and e["ResourceStatus"] == "CREATE_FAILED"),
                    "mismatched canary")
            check_expiry(events)
            audit_cleanup(directory, proven)
    name = "kuzelan-" + secrets.token_hex(10)
    out = STORE / name
    out.mkdir(mode=0o700)
    data = b"" if canary else bundle()
    state = dict(run=name, account=aws.account, canary=canary, interrupt=interrupt,
                 start=time.time(), rates=rates, ami=ami, input_sha256=hashlib.sha256(data).hexdigest())
    require(estimate(state, 1200 if canary else 12*3600, 2*MAX_ARCHIVE) <= reserve(float(spend), canary),
            "price envelope exceeded")
    run = Run(aws, out, state)
    run.record()
    spec = template(name, ami, name, canary, state["input_sha256"])
    print("London", name, "STS and budget verified. Evidence", out, flush=True)
    reserve_run(aws.account, name, spend, canary)
    events = None
    try:
        if not canary:
            from m27_transfer import Transfer
            run.record(storage=True)
            Transfer(aws, name, out).create()
        run.launch(spec)
        if interrupt:
            raise KeyboardInterrupt("planned interruption")
        if canary:
            events = run.wait_deleted(True)
            check_expiry(events)
            require(all(e.get("PhysicalResourceId") == state["instance"] for e in events
                        if e["LogicalResourceId"] == "Worker" and e["ResourceStatus"] == "CREATE_FAILED"),
                    "expired a different worker")
        else:
            execute(run, data)
    finally:
        run.protected_cleanup(events)
    if canary:
        require(not state.get("manual"), "canary required manual intervention")
        save(out / "passed.json", {"event_sha256": sha(out / "events.json"), "test": "automatic expiry"})
        print("PASS automatic expiry", flush=True)
    else:
        validate(out)


def monitor(run, operator=None):
    from m27_transfer import Transfer
    transfer = Transfer(operator or run.aws, run.name, run.out)
    last, failures = None, 0
    while time.time() - run.s["start"] < 8.4 * 3600:
        try:
            status = transfer.status()
            failures = 0
        except (subprocess.TimeoutExpired, RuntimeError) as exc:
            failures += 1
            if failures == 1 or failures % 10 == 0:
                print("Remote status unavailable. Check ./kuzelan m2.7 aws login if expired.", exc, flush=True)
            time.sleep(30)
            continue
        if status != last and status:
            with (run.out / "progress.jsonl").open("a") as f:
                f.write(json.dumps(status) + "\n")
            print(status["stage"], status.get("session", ""), status.get("theory", ""),
                  f'{status.get("elapsed_s",0):.0f}s, CPU {status.get("cpu_percent",0):.1f}%, '
                  f'peak {status.get("peak_bytes",0)/2**30:.2f} GiB, {len(status.get("finished",[]))} finished',
                  flush=True)
            last = status
        if status and status["stage"] == "done":
            save(run.out / "receipt.json", status)
            require(status["input_sha256"] == run.s["input_sha256"], "wrong input receipt")
            archive = transfer.retrieve(status)
            run.record(received=sha(archive))
            return
        if status and status["stage"] == "failed":
            raise ValueError("worker failure: " + status.get("reason", "unknown"))
        if not status or status["stage"] == "waiting":
            elapsed = time.time() - run.s["start"]
            if elapsed > 900 or not any(i["State"]["Name"] == "running" for i in run.instances()):
                raise TimeoutError("bootstrap failed")
        time.sleep(30)
    raise TimeoutError("worker deadline exceeded")


def execute(run, data):
    from m27_transfer import Transfer
    require(run.stack()["StackStatus"] == "CREATE_IN_PROGRESS", "expiry guard inactive")
    operator = Operator(run)
    Transfer(operator, run.name, run.out).send(data)
    run.record(sent=True)
    monitor(run, operator)


def audit_cleanup(out, state):
    """Check the independent operation records again, without any AWS access."""
    run = out.name
    canary = state["canary"]
    require(state["run"] == run and state["cleanup_verified"] is True and
            state["arn"].startswith(f'arn:aws:cloudformation:{REGION}:{state["account"]}:stack/{run}/')
            and state["timeout"] == (10 if canary else STACK_MINUTES), "wrong operation record")
    spec = read(out / "template.json")
    require(sha(out / "template.json") == state["template"] and
            spec == template(run, state["ami"], run, canary, state["input_sha256"]),
            "launch template changed")
    inspected = read(out / "worker.json")
    check_worker(**inspected, run=run, canary=canary)
    worker = inspected["instance"]
    require(worker["ImageId"] == state["ami"] and worker["InstanceId"] == state["instance"]
            and inspected["volume"]["VolumeId"] == state["volume"]
            and worker["NetworkInterfaces"][0]["NetworkInterfaceId"] == state["eni"],
            "worker evidence mismatch")
    events = read(out / "events.json")
    require(all(e["StackId"] == state["arn"] for e in events), "unrelated stack events")
    deleted = {e["LogicalResourceId"]: e for e in events if e["ResourceStatus"] == "DELETE_COMPLETE"}
    require(set(deleted) == {*spec["Resources"], run} and
            deleted[run]["ResourceType"] == "AWS::CloudFormation::Stack" and
            deleted["Worker"]["PhysicalResourceId"] == state["instance"] and
            all(deleted[k]["ResourceType"] == v["Type"] for k, v in spec["Resources"].items()),
            "missing deletion event")
    checks = {"instances", "volumes", "vpcs", "eni", "volume", "security-groups",
              "internet-gateways", "route-tables", "subnets"}
    if not canary:
        checks.update(("Role", "Controller", "Profile"))
        require(state["bucket_deleted"] is True, "bucket not deleted")
    require(read(out / "absence.json") == dict.fromkeys(checks, 0), "incomplete cleanup inventory")


def validate(out):
    from m27_transfer import progress
    state = read(out / "state.json")
    require(not state["canary"] and state["run"] == out.name and state["cleanup_verified"]
            and state["bucket_deleted"], "missing cleanup")
    audit_cleanup(out, state)
    status = progress(read(out / "receipt.json"), out.name)
    archive = out / "evidence.tar.gz"
    require(status["stage"] == "done" and status["sha256"] == state["received"] == sha(archive)
            and hashlib.sha256(bundle()).hexdigest() == state["input_sha256"] == status["input_sha256"],
            "mismatched transfer")
    dest = out / "retrieved"
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        stage = Path(tmp) / "verified-transfer"
        unpack(archive, stage)
        if dest.exists():
            def manifest(directory):
                require(not directory.is_symlink(), "evidence symlink")
                items = {}
                for p in directory.rglob("*"):
                    require(not p.is_symlink(), "unexpected evidence link")
                    if p.is_file():
                        items[p.relative_to(directory)] = sha(p)
                return items
            require(manifest(stage) == manifest(dest), "local evidence changed")
        else:
            stage.rename(dest)
    root = dest / ".evidence"
    result = read(root / "worker/result.json")
    require(status["exit"] == result["exit"] == 0, "worker failed; inspect retrieved logs")
    require([(s["name"], s["exit"]) for s in result["stages"]] ==
            [(s, 0) for s in ("kernel", "builder", "setup", "all")], "missing or failed execution stage")
    require(result["stages"][-2]["command"] == ["./kuzelan", "m2.7", "setup"] and
            result["stages"][-1]["command"] == ["./kuzelan", "m2.7", "all", "--aws-worker"],
            "wrong execution")
    samples = [json.loads(line) for line in (root / "worker/samples.jsonl").read_text().splitlines()]
    require(len(samples) > 4 and result["vcpus"] == 16 and result["peak_bytes"] > 0 and
            result["peak_anon_bytes"] > 0 and result["cpu_s"] > 0 and
            result["elapsed_s"] > 0 and all(result[k] == v for k, v in samples[-1].items())
            and all(0 < a["elapsed_s"] < b["elapsed_s"] and a["cpu_s"] <= b["cpu_s"] and
                    a["peak_bytes"] <= b["peak_bytes"] for a,b in zip(samples,samples[1:])),
            "inconsistent resource samples")
    proof, = (root / "m27").glob("all-*")
    review(proof, out.name)
    save(out / "reviewed.json", dict(
        record=sha(archive), proof=sha(proof / "verified.json"), input_sha256=state["input_sha256"],
        profile="aws", sessions=read(proof / "verified.json")["checked"], samples=len(samples),
        worker_elapsed_s=result["elapsed_s"], cpu_s=result["cpu_s"], peak_bytes=result["peak_bytes"],
        operation_elapsed_s=state["elapsed_s"], estimate_usd=state["estimate_usd"],
        cleanup_verified=True, independent_review_required=True))
    print("PASS retrieved proof and metrics", out.name)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="./kuzelan m2.7 aws", description=__doc__, allow_abbrev=False)
    management = ("login", "logout", "budget", "check")
    recovery = ("destroy", "status", "resume", "review")
    parser.add_argument("action", nargs="?", default="all",
                        choices=management + recovery + ("canary", "interrupt-test", "run", "all", "test"))
    parser.add_argument("--region", choices=[REGION], default=REGION)
    parser.add_argument("--workspace", default="kuzelan", help="isolated member directory below ~/.aws")
    parser.add_argument("--max-cost-usd", help="explicit launch approval, USD 16.25 for all (estimate only)")
    parser.add_argument("run", nargs="?")
    args = parser.parse_args()
    require(args.run is None or args.action in recovery, "unexpected run ID")
    if args.action == "test":
        subprocess.run([sys.executable, "-B", "-m", "unittest", "test_m27_aws", "test_m27_transfer",
                        "test_m27_cloud", "test_verification_budget"], cwd=ROOT / "tools/aws", check=True)
        return
    access.select_workspace(args.workspace)
    if args.action in management:
        access.manage(args.action)
        return

    def interrupt(*_):
        raise KeyboardInterrupt()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    if args.action in recovery:
        require(re.fullmatch("kuzelan-[a-f0-9]{20}", args.run or ""), "missing run ID")
        out = STORE / args.run
        if args.action == "review":
            state = read(out / "state.json")
            if state["canary"]:
                audit_cleanup(out, state)
                events = read(out / "events.json")
                if state["interrupt"]:
                    require(state["manual"] and any(e["LogicalResourceId"] == "Worker" and
                            e.get("PhysicalResourceId") == state["instance"] and e["ResourceStatus"] == "CREATE_FAILED"
                            and e.get("ResourceStatusReason") == "Received FAILURE signal with UniqueId " + out.name
                            for e in events), "missing interruption evidence")
                    print("PASS interruption and cleanup")
                else:
                    require(not state.get("manual") and read(out / "passed.json")["event_sha256"] ==
                            sha(out / "events.json"), "invalid automatic expiry record")
                    check_expiry(events)
                    print("PASS automatic expiry and cleanup")
            else:
                validate(out)
            return
        aws, _ = cloud_login()
        state = read(out / "state.json")
        run = Run(aws, out, state)
        require(not state.get("cleanup_verified"), "already removed")
        if args.action == "destroy":
            run.protected_cleanup()
        elif args.action == "status":
            from m27_transfer import Transfer
            print(run.stack()["StackStatus"])
            if not state["canary"]:
                operator = Operator(run) if state.get("sent") and run.stack()["StackStatus"] == "CREATE_IN_PROGRESS" else aws
                print(Transfer(operator, args.run, out).status())
        else:
            require(state.get("sent"), "no active proof")
            # A failed role lookup has not reattached. Leave the worker recoverable.
            operator = Operator(run) if run.stack()["StackStatus"] == "CREATE_IN_PROGRESS" else None
            try:
                monitor(run, operator)
            finally:
                run.protected_cleanup()
            validate(out)
    else:
        account = preflight(args.action, args.max_cost_usd)
        if args.action != "run":
            start(True, interrupt=args.action == "interrupt-test", expected_account=account)
        if args.action in ("all", "run"):
            start(False, expected_account=account)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (ValueError, RuntimeError, OSError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"STOP {exc}")
