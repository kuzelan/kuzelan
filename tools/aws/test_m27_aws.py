"""M2.7 remote replay controls. Offline fixtures only, no AWS credentials."""

import gzip
import io
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m27_aws as pipeline
import review_m27


ACCOUNT = "123456789012"
PROFILE = "kuzelan-bootstrap"
OPERATOR = "kuzelan-verification"
PRINCIPAL = f"arn:aws:sts::{ACCOUNT}:assumed-role/OrganizationAccountAccessRole/example"
VERIFIER = f"arn:aws:sts::{ACCOUNT}:assumed-role/KuzelanVerificationOperator/example"
RUN = "kuzelan-0123456789abcdef0123"
BUCKET = RUN + "-proof"
WORKER = ".evidence/worker/result.json"
REPLAY = ".evidence/m27/all-01234567/replay.log"
FILES = {
    "kuzelan",
    "experiments/m2.7-kernel-proofs/run.py",
    "experiments/m2.6-classic-boot/Dockerfile",
    "experiments/m2.6-classic-boot/sources.json",
    "experiments/m2.7-kernel-proofs/replay/Dockerfile",
    "experiments/m2.7-kernel-proofs/replay/gate.py",
    "experiments/m2.7-kernel-proofs/replay/generate.sh",
    "experiments/m2.7-kernel-proofs/replay/test_gate.py",
    "experiments/m2.7-kernel-proofs/replay/audit/ROOT",
    "experiments/m2.7-kernel-proofs/replay/audit/KuzelanAudit.thy",
    "experiments/m2.7-kernel-proofs/replay/remote_worker.py",
    "tools/verification/review_m27.py",
    "tools/verification/test_review_m27.py",
}


class Authorisation(unittest.TestCase):
    @mock.patch.object(subprocess, "run")
    def test_initial_login_rejects_untrusted_paths(self, execute):
        import kuzelan_access
        self.config.unlink()
        with mock.patch.object(kuzelan_access, "settings", return_value={"account": ACCOUNT}):
            for name in ("credentials", "login", "config"):
                path = self.aws / name
                path.symlink_to("missing")
                with self.subTest(name=name), self.assertRaises((ValueError, FileNotFoundError)):
                    kuzelan_access.manage("login")
                path.unlink()
        execute.assert_not_called()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        env = mock.patch.dict(os.environ, {
            "HOME": str(self.home), "PATH": "/usr/bin:/bin", "AWS_PROFILE": "other", "AWS_REGION": "us-east-1",
            "AWS_CONFIG_FILE": "/unexpected/config", "AWS_SHARED_CREDENTIALS_FILE": "/unexpected/credentials",
            "AWS_LOGIN_CACHE_DIRECTORY": "/unexpected/login", "AWS_ENDPOINT_URL": "http://example.invalid",
            "AWS_SESSION_TOKEN": "synthetic",
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.aws = self.home / ".aws/kuzelan"
        self.aws.mkdir(mode=0o700, parents=True)
        self.config = self.aws / "config"
        self.config.write_text(f"[profile {PROFILE}]\nlogin_session = {PRINCIPAL}\nregion = eu-west-2\n"
                               f"[profile {OPERATOR}]\nlogin_session = {VERIFIER}\nregion = eu-west-2\n")
        self.config.chmod(0o600)

    @mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"{}"))
    def test_cli_does_not_inherit_ambient_session(self, execute):
        pipeline.AWS(PROFILE).call("sts", "get-caller-identity")
        command, = execute.call_args.args
        env = execute.call_args.kwargs["env"]
        self.assertEqual(Path(env["HOME"]), self.aws)
        self.assertEqual(command[command.index("--profile") + 1], PROFILE)
        self.assertEqual(command[command.index("--region") + 1], "eu-west-2")
        self.assertEqual(env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true")
        self.assertEqual(env["AWS_EC2_METADATA_DISABLED"], "true")
        self.assertFalse(set(env) & {"AWS_PROFILE", "AWS_ENDPOINT_URL", "AWS_REGION", "AWS_SESSION_TOKEN"})
        self.assertEqual(Path(env["AWS_CONFIG_FILE"]), self.config)
        self.assertEqual(Path(env["AWS_SHARED_CREDENTIALS_FILE"]), self.aws / "credentials")
        self.assertEqual(Path(env["AWS_LOGIN_CACHE_DIRECTORY"]), self.aws / "login")
        self.assertFalse((self.aws / "credentials").exists())

    @mock.patch.object(subprocess, "run")
    def test_deny_unverified_operations(self, execute):
        with self.assertRaises(ValueError):
            pipeline.AWS(PROFILE).call("budgets", "describe-budget")
        execute.assert_not_called()

    @mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
        [], 0, json.dumps(dict(Account=ACCOUNT, Arn=PRINCIPAL)).encode()))
    def test_wrong_config_rejected_before_sts(self, execute):
        original = self.config.read_text()
        for config in (original.replace(ACCOUNT, "0" * 12), original.replace(PRINCIPAL, VERIFIER),
                       original.replace("eu-west-2", "eu-west-1"),
                       original.replace("login_session", "source_profile = default\nlogin_session")):
            self.config.write_text(config)
            with self.subTest(config=config), self.assertRaises(ValueError):
                pipeline.identity(PROFILE, ACCOUNT)
        self.config.write_text(original)
        (self.aws / "credentials").touch()
        with self.assertRaises(ValueError):
            pipeline.identity(PROFILE, ACCOUNT)
        execute.assert_not_called()

    @mock.patch.object(pipeline.AWS, "call", return_value=dict(Account=ACCOUNT, Arn=PRINCIPAL))
    def test_only_explicit_identity(self, call):
        self.assertIsInstance(pipeline.identity(PROFILE, ACCOUNT), pipeline.AWS)
        call.assert_called_once_with("sts", "get-caller-identity")
        call.reset_mock()
        call.return_value = dict(Account=ACCOUNT, Arn=VERIFIER)
        self.assertIsInstance(pipeline.identity(OPERATOR, ACCOUNT), pipeline.AWS)
        call.assert_called_once_with("sts", "get-caller-identity")
        call.reset_mock()
        for profile, account in [("", ACCOUNT), ("default", ACCOUNT), ("unrelated", ACCOUNT), (PROFILE, ""),
                                 (PROFILE, "1234"), (PROFILE, "0" * 13)]:
            with self.subTest(profile=profile, account=account), self.assertRaises(ValueError):
                pipeline.identity(profile, account)
        call.assert_not_called()

    @mock.patch.object(pipeline.AWS, "call")
    def test_unexpected_identity(self, call):
        denied = [(PROFILE, "0" * 12, PRINCIPAL), (PROFILE, ACCOUNT, f"arn:aws:iam::{ACCOUNT}:root"),
                  (PROFILE, ACCOUNT, PRINCIPAL.replace(ACCOUNT, "0" * 12)), (PROFILE, ACCOUNT, ""),
                  (PROFILE, ACCOUNT, VERIFIER), (OPERATOR, ACCOUNT, PRINCIPAL),
                  (OPERATOR, ACCOUNT, VERIFIER.replace("Operator/", "OperatorExtra/"))]
        for profile, account, arn in denied:
            call.return_value = dict(Account=account, Arn=arn)
            with self.subTest(profile=profile, account=account, arn=arn), self.assertRaises(ValueError):
                pipeline.identity(profile, ACCOUNT)
        self.assertEqual(call.call_args_list, [mock.call("sts", "get-caller-identity")] * len(denied))

    def test_budget_includes_previous_attempts(self):
        canary = pipeline.reserve(0, True)
        full = pipeline.reserve(0, False)
        self.assertGreater(canary, 0)
        self.assertGreater(full, 9 * .93)
        self.assertLessEqual(canary + full, 20)
        pipeline.reserve(canary, False)
        for mode in (True, False):
            for spent in (20, 21, -1, math.nan, math.inf):
                with self.subTest(mode=mode, spent=spent), self.assertRaises(ValueError):
                    pipeline.reserve(spent, mode)
        with self.assertRaises(ValueError):
            pipeline.reserve(20 - full + .01, False)


class MonthlyBudget(unittest.TestCase):
    address = "alerts@example.invalid"

    def setUp(self):
        self.expected_name = "Kuzelan-Monthly"
        self.costs = dict(IncludeTax=True, IncludeCredit=False, IncludeRefund=False,
                          IncludeSubscription=True, IncludeSupport=True, IncludeOtherSubscription=True,
                          IncludeRecurring=True, IncludeUpfront=True, IncludeDiscount=True,
                          UseBlended=False, UseAmortized=False)
        self.budget = dict(BudgetName="Kuzelan-Monthly", BudgetType="COST", TimeUnit="MONTHLY",
                           BudgetLimit=dict(Amount="20.00", Unit="USD"), CostTypes=self.costs,
                           TimePeriod=dict(Start="2020-01-01T00:00:00+00:00", End="2087-06-15T00:00:00Z"),
                           CostFilters={}, CalculatedSpend=dict(ActualSpend=dict(Amount="0", Unit="USD")))
        self.notifications = [dict(NotificationType="ACTUAL", ComparisonOperator="GREATER_THAN",
                                   ThresholdType="ABSOLUTE_VALUE", Threshold=value)
                              for value in (20, 5, 15, 10)]
        self.targets = {n["Threshold"]: [dict(SubscriptionType="EMAIL", Address=self.address)]
                        for n in self.notifications}
        self.checked = []
        self.aws = mock.Mock(account=ACCOUNT)
        self.aws.call.side_effect = self.respond

    def respond(self, service, operation, *args):
        self.assertEqual(service, "budgets")
        self.assertEqual(args[args.index("--account-id") + 1], ACCOUNT)
        self.assertEqual(args[args.index("--budget-name") + 1], self.expected_name)
        if operation == "describe-budget":
            return dict(Budget=self.budget)
        if operation == "describe-notifications-for-budget":
            return dict(Notifications=self.notifications)
        self.assertEqual(operation, "describe-subscribers-for-notification")
        threshold = json.loads(args[args.index("--notification") + 1])["Threshold"]
        self.checked.append(threshold)
        return dict(Subscribers=self.targets.get(threshold, []))

    def check(self):
        from kuzelan_access import verify_budget
        verify_budget(self.aws, self.address)

    def test_extended_budget_requires_fifth_alert_and_preserves_earlier_ones(self):
        import kuzelan_access as access
        self.addCleanup(access.select_limit, "20")
        with self.assertRaises(ValueError):
            access.select_limit("300")
        access.select_limit("30")
        with self.assertRaises(ValueError):
            self.check()
        self.budget["BudgetLimit"]["Amount"] = "30.00"
        with self.assertRaises(ValueError):
            self.check()
        self.notifications.append(access.notification(30))
        self.targets[30] = self.targets[20]
        self.check()
        self.assertCountEqual(self.checked, [5, 10, 15, 20, 30])

    def test_45_preserves_all_prior_alerts_and_uses_higher_spend(self):
        import kuzelan_access as access
        self.addCleanup(access.select_limit, "20")
        access.select_limit("45")
        self.budget["BudgetLimit"]["Amount"] = "30"
        self.notifications.append(access.notification(30))
        self.targets[30] = self.targets[20]
        self.budget["CalculatedSpend"]["ActualSpend"]["Amount"] = "8.20"
        extra = MonthlyBudget()
        extra.setUp()
        extra.expected_name = "Kuzelan-Monthly-45"
        extra.budget.update(BudgetName=extra.expected_name, BudgetLimit=dict(Amount="45", Unit="USD"))
        extra.notifications = [access.notification(45)]
        extra.targets = {45: self.targets[20]}

        def respond(service, operation, *args):
            name = args[args.index("--budget-name") + 1]
            if name == "Kuzelan-Monthly":
                return self.respond(service, operation, *args)
            self.assertEqual(name, "Kuzelan-Monthly-45")
            return extra.respond(service, operation, *args)

        self.aws.call.side_effect = respond
        self.assertEqual(str(access.verify_budget(self.aws, self.address)), "8.20")
        self.assertCountEqual(self.checked + extra.checked, [5, 10, 15, 20, 30, 45])
        extra.budget["CalculatedSpend"]["ActualSpend"]["Amount"] = "9.10"
        self.assertEqual(str(access.verify_budget(self.aws, self.address)), "9.10")
        for budget in (self, extra):
            for alert in budget.notifications:
                with mock.patch.dict(alert, Threshold=1), self.assertRaises(ValueError):
                    self.check()
            with mock.patch.dict(budget.targets, clear=True), self.assertRaises(ValueError):
                self.check()
            with mock.patch.dict(budget.budget, BudgetName="Other"), self.assertRaises(ValueError):
                self.check()
        self.aws.call.side_effect = RuntimeError("missing (NotFoundException)")
        with self.assertRaises(ValueError):
            access.create_if_absent(self.aws, self.address)

    def test_all_four_recipients_checked(self):
        self.check()
        self.assertCountEqual(self.checked, [5, 10, 15, 20])

    def test_wrong_coverage(self):
        for changes in [dict(BudgetName="Unrelated"), dict(BudgetType="USAGE"), dict(TimeUnit="ANNUALLY"),
                        dict(BudgetLimit=dict(Amount="21", Unit="USD")),
                        dict(BudgetLimit=dict(Amount="20", Unit="GBP")),
                        dict(CostFilters={"Service": ["Amazon EC2"]}),
                        dict(CostFilters={"Region": ["eu-west-2"]}),
                        dict(FilterExpression={"Dimensions": {"Key": "REGION", "Values": ["eu-west-2"]}}),
                        dict(AutoAdjustData={"AutoAdjustType": "HISTORICAL"}),
                        dict(BillingViewArn="custom"),
                        dict(TimePeriod=dict(Start="2020-01-01T00:00:00Z", End="2021-01-01T00:00:00Z")),
                        dict(CalculatedSpend=dict(ActualSpend=dict(Amount="NaN", Unit="USD"))),
                        dict(CalculatedSpend=dict(ActualSpend=dict(Amount="0", Unit="GBP")))]:
            with self.subTest(changes=changes), mock.patch.dict(self.budget, changes), self.assertRaises(ValueError):
                self.check()
        for name in self.costs.copy():
            with self.subTest(name=name), mock.patch.dict(self.costs, {name: not self.costs[name]}):
                with self.assertRaises(ValueError):
                    self.check()

    def test_missing_or_modified_alert(self):
        for changes in [dict(Threshold=19), dict(Threshold=5), dict(ThresholdType="PERCENTAGE"),
                        dict(NotificationType="FORECASTED"), dict(ComparisonOperator="LESS_THAN")]:
            with self.subTest(changes=changes), mock.patch.dict(self.notifications[0], changes):
                with self.assertRaises(ValueError):
                    self.check()
        self.notifications.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_or_missing_recipient(self):
        other = dict(SubscriptionType="EMAIL", Address="other@example.invalid")
        for targets in [[], [other], self.targets[10] + [other], [dict(SubscriptionType="SNS", Address=self.address)]]:
            self.targets[10] = targets
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                self.check()


class Infrastructure(unittest.TestCase):
    def test_prearmed_expiry_and_host(self):
        for canary, ttl in ((True, "PT2M"), (False, "PT9H")):
            with self.subTest(canary=canary):
                stack = pipeline.template(RUN, "ami-0123456789abcdef0", BUCKET, canary)
                resources = stack["Resources"]
                worker = resources["Worker"]
                self.assertEqual(worker["Type"], "AWS::EC2::Instance")
                self.assertEqual(worker["CreationPolicy"]["ResourceSignal"]["Timeout"], ttl)
                self.assertEqual(sum(r["Type"] == "AWS::EC2::Instance" for r in resources.values()), 1)
                props = worker["Properties"]
                if not canary:
                    self.assertEqual(props["InstanceType"], "m7i.4xlarge")
                self.assertEqual(props["MetadataOptions"]["HttpTokens"], "required")
                self.assertNotIn("KeyName", props)
                self.assertNotIn("InstanceMarketOptions", props)
                volume, = props["BlockDeviceMappings"]
                self.assertIs(volume["Ebs"]["Encrypted"], True)
                self.assertIs(volume["Ebs"]["DeleteOnTermination"], True)
                self.assertEqual(volume["Ebs"]["VolumeType"], "gp3")
                groups = []
                for key, resource in resources.items():
                    self.assertNotIn(resource["Type"], ("AWS::EC2::SecurityGroupIngress",
                                                         "AWS::EC2::NatGateway", "AWS::EC2::EIP"))
                    if resource["Type"] == "AWS::EC2::SecurityGroup":
                        self.assertFalse(resource["Properties"].get("SecurityGroupIngress"))
                        groups.append(key)
                group, = groups
                expected = [{"Fn::GetAtt": [group, "GroupId"]}]
                refs = [{"Ref": group}]
                if "NetworkInterfaces" in props:
                    interface, = props["NetworkInterfaces"]
                    self.assertIn(interface["GroupSet"], [expected, refs])
                else:
                    self.assertIn(props["SecurityGroupIds"], [expected, refs])

    def test_bootstrap_requires_small_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp).resolve() / "bootstrap"
            other = script.with_name("other")
            other.write_text("private")
            script.symlink_to(other)
            with mock.patch.object(pipeline, "BOOTSTRAP", script):
                with self.assertRaisesRegex(ValueError, "bootstrap"):
                    pipeline.template(RUN, "ami-test", RUN, False)
                script.unlink()
                script.write_text("x" * (16 * 1024 + 1))
                with self.assertRaisesRegex(ValueError, "bootstrap"):
                    pipeline.template(RUN, "ami-test", RUN, False)

    def test_worker_permissions(self):
        stack = pipeline.template(RUN, "ami-0123456789abcdef0", BUCKET, False)
        roles = [r["Properties"] for r in stack["Resources"].values() if r["Type"] == "AWS::IAM::Role"]
        self.assertEqual(len(roles), 2)
        role = stack["Resources"]["Role"]["Properties"]
        controller = stack["Resources"]["Controller"]["Properties"]
        self.assertNotIn("ManagedPolicyArns", controller)
        statement = controller["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertEqual([s["Action"] for s in statement], ["s3:ListBucket", "s3:PutObject", "s3:GetObject"])
        self.assertTrue(all(BUCKET in str(s["Resource"]) and "*" not in str(s["Resource"]) for s in statement))
        self.assertFalse(role.get("ManagedPolicyArns"))
        allowed = set()
        for policy in role["Policies"]:
            for statement in policy["PolicyDocument"]["Statement"]:
                if statement["Effect"] == "Allow":
                    actions = statement["Action"]
                    resources = statement["Resource"]
                    for action in [actions] if isinstance(actions, str) else actions:
                        for arn in [resources] if isinstance(resources, str) else resources:
                            allowed.add((action, arn))
        prefix = f"arn:aws:s3:::{BUCKET}/"
        self.assertEqual(allowed, {("s3:GetObject", prefix + "input"), ("s3:PutObject", prefix + "status"),
                                   ("s3:PutObject", prefix + "result")})


class Transfer(unittest.TestCase):
    def test_transfer_encoding_independent_of_python_gzip_defaults(self):
        with mock.patch.object(gzip, "GzipFile", wraps=gzip.GzipFile) as encode:
            first = pipeline.bundle()
            self.assertEqual(encode.call_args.kwargs["compresslevel"], 6)
            self.assertEqual(encode.call_args.kwargs["mtime"], 0)
        self.assertEqual(first, pipeline.bundle())

    def test_upload_allowlist_and_metadata(self):
        base = Path(__file__).resolve().parents[2]
        with tarfile.open(fileobj=io.BytesIO(pipeline.bundle()), mode="r:gz") as archive:
            self.assertCountEqual(archive.getnames(), FILES)
            for entry in archive:
                self.assertTrue(entry.isreg())
                self.assertEqual(entry.mode, 0o755 if entry.name == "kuzelan" else 0o644)
                self.assertEqual((entry.uid, entry.gid, entry.uname, entry.gname), (0, 0, "", ""))
                self.assertEqual(archive.extractfile(entry).read(), (base / entry.name).read_bytes())

    def test_worker_bundle_runs_offline(self):
        with tarfile.open(fileobj=io.BytesIO(pipeline.bundle()), mode="r:gz") as archive:
            self.assertCountEqual(archive.getnames(), FILES)
            for entry in archive:
                self.assertTrue(entry.isreg())
                dest = self.root / entry.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(archive.extractfile(entry).read())
                dest.chmod(entry.mode)
        for option in ("--help", "check"):
            result = subprocess.run(["./kuzelan", "m2.7", option], cwd=self.root,
                                    text=True, capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            if option == "--help":
                self.assertIn("./kuzelan m2.7", result.stdout)

    def test_ignored_proof_files_block_launch(self):
        base = self.root.resolve()
        for name in FILES:
            path = base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture")
        (base / "experiments/m2.7-kernel-proofs/replay/.DS_Store").write_text("outside the upload list")
        with mock.patch.object(pipeline, "ROOT", base), self.assertRaisesRegex(ValueError, "replay inventory"):
            pipeline.bundle()

    def test_cannot_upload_symlink(self):
        base = self.root.resolve()
        (base / "unrelated").write_text("unrelated fixture")
        for name in ("kuzelan", "experiments/m2.7-kernel-proofs/run.py"):
            path = base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(base / "unrelated")
            with self.subTest(name=name), mock.patch.object(pipeline, "ROOT", base), \
                    self.assertRaisesRegex(ValueError, "invalid source " + name):
                pipeline.bundle()
            path.unlink()
            path.write_text("fixture")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "evidence.tar.gz"

    def archive(self, *names, kind=tarfile.REGTYPE):
        with tarfile.open(self.source, "w:gz") as archive:
            for name in names:
                item = tarfile.TarInfo(name)
                item.type = kind
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    item.linkname = "../../unexpected"
                if kind == tarfile.REGTYPE:
                    item.size = 2
                archive.addfile(item, io.BytesIO(b"{}"))

    def test_retrieve_regular_files(self):
        self.archive(WORKER, REPLAY)
        dest = self.root / "extracted"
        pipeline.unpack(self.source, dest)
        for name in (WORKER, REPLAY):
            self.assertEqual((dest / name).read_bytes(), b"{}")

    def test_reject_paths_and_duplicate_files(self):
        cases = [(WORKER, WORKER), (REPLAY, REPLAY), ("../unexpected",),
                 (".evidence/worker/../../../unexpected",), (str(self.root / "unexpected"),),
                 (".evidence/worker-other/log",), (".evidence/m27/previous/verified.json",),
                 (".evidence/m27/all-1/../../unrelated",), ("experiments/m2.7-kernel-proofs/replay/test_gate.py",)]
        for index, names in enumerate(cases):
            self.archive(*names)
            with self.subTest(names=names), self.assertRaises(ValueError):
                pipeline.unpack(self.source, self.root / str(index))
            self.assertFalse((self.root / "unexpected").exists())

    def test_reject_nonregular(self):
        for index, kind in enumerate((tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE)):
            self.archive(WORKER, kind=kind)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                pipeline.unpack(self.source, self.root / str(index))

    def test_reject_oversize_before_copy(self):
        item = tarfile.TarInfo(REPLAY)
        item.size = 128 << 30
        self.source.write_bytes(gzip.compress(item.tobuf()))
        with self.assertRaises(ValueError):
            pipeline.unpack(self.source, self.root / "extracted")
        self.assertFalse((self.root / "extracted" / REPLAY).exists())

    def test_remote_command_scope(self):
        out = Path("/opt/kuzelan/.evidence/m27/all-01234567")
        manifest = dict(host=["Linux", "x86_64"], profile="aws")
        cmd = [f"{out}/Isabelle2025-2/bin/isabelle", "build", "-v", "-b", "-j1",
               "-o", "threads=12", "-o", "document=false", "-o", "quick_and_dirty=false",
               "-o", "skip_proofs=false", "-d", f"{out}/l4v", "-d", "/opt/kuzelan/experiments/m2.7-kernel-proofs/replay/audit",
               "ExecSpec", "ASpec", "AInvs", "BaseRefine", "Refine", "Access", "InfoFlow",
               "CKernel", "CSpec", "CBaseRefine", "CRefine", "InfoFlowCBase", "InfoFlowC", "KuzelanAudit"]
        review_m27.check_command("replay", cmd, manifest, out)
        for old, new in (("quick_and_dirty=false", "quick_and_dirty=true"),
                         ("skip_proofs=false", "skip_proofs=true"),
                         ("InfoFlowC", "InfoFlowCBase"), (cmd[0], "/tmp/isabelle"),
                         (f"{out}/l4v", "/opt/kuzelan/.evidence/m27/all-98765432/l4v")):
            modified = [new if arg == old else arg for arg in cmd]
            with self.subTest(arg=new), self.assertRaises(ValueError):
                review_m27.check_command("replay", modified, manifest, out)


if __name__ == "__main__":
    unittest.main()
