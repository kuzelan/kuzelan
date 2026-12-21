"""Offline M2.7.6–7 checks for actual EC2 state and independent expiry evidence."""

from contextlib import ExitStack, nullcontext
import hashlib
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m27_aws as cloud
from m27_aws import check_expiry, check_worker
from m27_transfer import Transfer

RUN = "kuzelan-" + "a" * 20
FULL = "kuzelan-" + "b" * 20


def expiry_events(stack):
    # describe-stack-events returns the newest event first.
    worker = dict(LogicalResourceId="Worker", ResourceType="AWS::EC2::Instance",
                  PhysicalResourceId="i-synthetic", StackId=stack)
    return [
        dict(LogicalResourceId=RUN, ResourceType="AWS::CloudFormation::Stack",
             ResourceStatus="DELETE_COMPLETE", StackId=stack),
        dict(worker, ResourceStatus="DELETE_COMPLETE"),
        dict(worker, ResourceStatus="CREATE_FAILED",
             ResourceStatusReason="Failed to receive 1 resource signal(s) within the specified duration"),
    ]


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.group = dict(GroupId="sg-synthetic", VpcId="vpc-synthetic", IpPermissions=[],
                          Tags=[dict(Key="KuzelanRun", Value=RUN)])
        self.volume = dict(VolumeId="vol-synthetic", Encrypted=True, VolumeType="gp3", Size=80,
                           State="in-use", Tags=[dict(Key="KuzelanRun", Value=RUN)],
                           Attachments=[dict(InstanceId="i-synthetic", Device="/dev/sda1",
                                             State="attached", DeleteOnTermination=True)])
        self.interface = dict(NetworkInterfaceId="eni-synthetic", VpcId="vpc-synthetic",
                              Groups=[dict(GroupId="sg-synthetic")],
                              Attachment=dict(DeviceIndex=0, DeleteOnTermination=True))
        self.block = dict(DeviceName="/dev/sda1", Ebs=dict(VolumeId="vol-synthetic",
                                                         DeleteOnTermination=True))
        self.instance = dict(InstanceId="i-synthetic", InstanceType="m7i.4xlarge",
                             State=dict(Name="running"), Tags=[dict(Key="KuzelanRun", Value=RUN)],
                             VpcId="vpc-synthetic", SecurityGroups=[dict(GroupId="sg-synthetic")],
                             RootDeviceName="/dev/sda1", RootDeviceType="ebs",
                             NetworkInterfaces=[self.interface], BlockDeviceMappings=[self.block],
                             MetadataOptions=dict(HttpTokens="required", HttpPutResponseHopLimit=1))

    def check(self, canary=False):
        check_worker(self.instance, self.volume, self.group, RUN, canary)

    def test_exact_worker_and_canary(self):
        self.check()
        with self.assertRaises(ValueError):
            self.check(True)
        self.instance.update(InstanceType="t3.micro")
        self.volume.update(Size=12)
        self.check(True)
        with self.assertRaises(ValueError):
            self.check()

    def test_instance_policy(self):
        for change in (dict(State=dict(Name="stopping")), dict(Tags=[]),
                       dict(Tags=[dict(Key="KuzelanRun", Value=RUN + "x")]),
                       dict(InstanceLifecycle="spot"), dict(KeyName="unexpected"),
                       dict(MetadataOptions=dict(HttpTokens="optional", HttpPutResponseHopLimit=1))):
            with self.subTest(change=change), patch.dict(self.instance, change), self.assertRaises(ValueError):
                self.check()

    def test_single_encrypted_disposable_root(self):
        for item, change in ((self.volume, dict(VolumeId="vol-other")),
                             (self.volume, dict(Encrypted=False)),
                             (self.volume, dict(VolumeType="standard")),
                             (self.block["Ebs"], dict(DeleteOnTermination=False)),
                             (self.instance, dict(BlockDeviceMappings=[self.block, self.block])),
                             (self.instance, dict(BlockDeviceMappings=[])),
                             (self.block, dict(DeviceName="/dev/sdb"))):
            with self.subTest(change=change), patch.dict(item, change), self.assertRaises(ValueError):
                self.check()

    def test_network_binding(self):
        for item, change in ((self.group, dict(IpPermissions=[dict(IpProtocol="-1")])),
                             (self.group, dict(GroupId="sg-other")),
                             (self.group, dict(VpcId="vpc-other")),
                             (self.instance, dict(NetworkInterfaces=[self.interface, self.interface])),
                             (self.instance, dict(NetworkInterfaces=[])),
                             (self.interface, dict(Groups=[dict(GroupId="sg-other")])),
                             (self.interface, dict(Groups=[dict(GroupId="sg-synthetic"), dict(GroupId="sg-other")])),
                             (self.interface["Attachment"], dict(DeleteOnTermination=False))):
            with self.subTest(change=change), patch.dict(item, change), self.assertRaises(ValueError):
                self.check()


class ExpiryTests(unittest.TestCase):
    def setUp(self):
        self.events = expiry_events(RUN)

    def test_expiry(self):
        check_expiry(self.events)

    def test_mixed_resources_or_reversed_time(self):
        for change in (dict(StackId=FULL), dict(PhysicalResourceId="i-other")):
            with patch.dict(self.events[1], change), self.assertRaises(ValueError):
                check_expiry(self.events)
        with self.assertRaises(ValueError):
            check_expiry(self.events[::-1])

    def test_missing_or_wrong_resource(self):
        for index, event in enumerate(self.events):
            with self.subTest(missing=index), self.assertRaises(ValueError):
                check_expiry(self.events[:index] + self.events[index + 1:])
            with self.subTest(wrong=index), patch.dict(event, ResourceType="AWS::EC2::Subnet",
                    LogicalResourceId="Subnet"), self.assertRaises(ValueError):
                check_expiry(self.events)

    def test_explicit_teardown_or_boot_failure_is_not_expiry(self):
        for reason in ("Resource creation cancelled", "Received FAILURE signal with UniqueId cleanup",
                       "Received 0 SUCCESS signal(s) out of 10", "Received 0 SUCCESS signal(s) out of 1. Received FAILURE signal",
                       "Timed out waiting for instance to enter running state", "Insufficient capacity", ""):
            with self.subTest(reason=reason), patch.dict(self.events[-1], ResourceStatusReason=reason), \
                    self.assertRaises(ValueError):
                check_expiry(self.events)


class ControllerTests(unittest.TestCase):
    """Exercise real control flow, persisted recovery state and ledger transitions offline."""

    def setUp(self):
        contexts = ExitStack()
        self.addCleanup(contexts.close)
        enter = contexts.enter_context
        self.store = Path(enter(tempfile.TemporaryDirectory()))
        enter(patch.object(cloud.shutil, "disk_usage", return_value=Mock(free=32 << 30)))
        enter(patch.object(cloud, "STORE", self.store))
        enter(patch("subprocess.run", side_effect=AssertionError("external process")))
        enter(patch("builtins.print"))
        enter(patch("os.umask"))
        enter(patch("time.sleep", side_effect=[None] * 10))
        enter(patch("time.time", return_value=1000))
        self.aws = Mock(account="123456789012")
        self.aws.call.side_effect = self.respond
        enter(patch.object(cloud, "cloud_login", return_value=(self.aws, {"alerts": "synthetic"})))
        enter(patch("kuzelan_access.verify_budget", return_value=0))
        self.rows = {}
        enter(patch("verification_budget.ledger", side_effect=lambda *a, **kw: nullcontext(self.rows)))
        enter(patch.object(cloud, "platform_image", return_value="ami-synthetic"))
        enter(patch.object(cloud, "rate_card", return_value={"disk": .1, "t3.micro": .01, "m7i.4xlarge": .8}))
        enter(patch.object(cloud, "bundle", return_value=b"synthetic input"))
        enter(patch.object(cloud, "template", return_value={}))
        enter(patch.object(cloud, "audit_cleanup"))
        enter(patch("secrets.token_hex", side_effect=[RUN.split("-")[1], FULL.split("-")[1]]))
        self.launch = enter(patch.object(cloud.Run, "launch", autospec=True, side_effect=self.fake_launch))
        self.create = enter(patch.object(Transfer, "create"))
        self.remove = enter(patch.object(Transfer, "cleanup"))
        self.execute = enter(patch.object(cloud, "execute"))
        self.validate = enter(patch.object(cloud, "validate"))
        self.handlers = {signal.SIGINT: signal.default_int_handler, signal.SIGTERM: signal.SIG_DFL,
                         signal.SIGHUP: signal.SIG_DFL}
        enter(patch("signal.signal", side_effect=self.install))
        enter(patch("signal.getsignal", side_effect=self.handlers.get))
        self.deleted = False

    def install(self, number, handler):
        old = self.handlers[number]
        self.handlers[number] = handler
        return old

    def fake_launch(self, run, spec):
        self.run = run
        self.deleted = run.s["canary"]
        run.record(attempted=True, arn=f"arn:aws:cloudformation:eu-west-2:{self.aws.account}:stack/{run.name}/id",
                   instance="i-synthetic", volume="vol-synthetic", eni="eni-synthetic")

    def respond(self, service, operation, *args):
        if service == "service-quotas":
            return {"Quota": {"Value": 16}}
        if service == "ec2":
            self.assertTrue(self.deleted)
            self.assertTrue(operation.startswith("describe-"))
            return {}
        self.assertEqual(service, "cloudformation")
        self.assertEqual(args[:2], ("--stack-name", self.run.s["arn"]))
        if operation == "describe-stacks":
            status = "DELETE_COMPLETE" if self.deleted else "CREATE_IN_PROGRESS"
            return {"Stacks": [dict(StackName=self.run.name, StackId=args[1], StackStatus=status)]}
        if operation == "describe-stack-events" and self.deleted:
            return {"StackEvents": expiry_events(args[1]) if self.run.s["canary"] else []}
        self.assertEqual(operation, "signal-resource")
        self.assertFalse(self.run.s["canary"])
        self.assertEqual(args[args.index("--status") + 1], "FAILURE")
        self.deleted = True
        return {}

    def test_no_explicit_spend_no_launch(self):
        for args in ([], ["all"], ["canary"], ["run"], ["all", "--max-cost-usd", "16.24"],
                     ["--max-cost-usd", "NaN"], ["canary", "--max-cost-usd", "0"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["controller", *args]), self.assertRaises(ValueError):
                cloud.main()
        self.launch.assert_not_called()
        self.aws.call.assert_not_called()

    def test_account_switch_after_preflight_blocks_launch(self):
        with self.assertRaisesRegex(ValueError, "account changed"):
            cloud.start(True, expected_account="0" * 12)
        self.launch.assert_not_called()
        self.aws.call.assert_not_called()

    def test_entire_run_must_fit_before_canary(self):
        self.rows[FULL] = dict(kind="full", state="cleaned", usd="3.76")
        with patch.object(sys, "argv", ["controller", "--max-cost-usd", "16.25"]), self.assertRaisesRegex(
                ValueError, "insufficient"):
            cloud.main()
        self.launch.assert_not_called()

    def test_both_prices_must_fit_before_canary(self):
        with patch.object(cloud, "rate_card", return_value={"disk": .1, "t3.micro": .01, "m7i.4xlarge": 1}), \
                patch.object(sys, "argv", ["controller", "--max-cost-usd", "16.25"]), self.assertRaisesRegex(
                    ValueError, "price envelope"):
            cloud.main()
        self.launch.assert_not_called()

    def test_all_restores_interrupts_between_canary_and_full(self):
        def interrupted(run, data):
            self.assertIs(self.handlers[signal.SIGINT], signal.default_int_handler)
            self.handlers[signal.SIGTERM](signal.SIGTERM, None)

        def deleting():
            self.assertTrue(self.deleted)
            self.assertTrue(all(callable(handler) for handler in self.handlers.values()))
            self.handlers[signal.SIGINT](signal.SIGINT, None)

        self.execute.side_effect = interrupted
        self.remove.side_effect = deleting
        with patch.object(sys, "argv", ["controller", "all", "--max-cost-usd", "16.25"]), self.assertRaises(KeyboardInterrupt):
            cloud.main()
        self.assertIs(self.handlers[signal.SIGINT], signal.default_int_handler)
        self.assertTrue(callable(self.handlers[signal.SIGTERM]))
        self.assertTrue(self.run.s["cleanup_verified"])
        self.assertEqual([self.rows[k]["state"] for k in (RUN, FULL)], ["cleaned", "cleaned"])
        self.remove.assert_called_once()
        self.validate.assert_not_called()

    def test_interrupt_during_canary_cleanup_prevents_paid_followup(self):
        original = cloud.Run.verify_removed

        def interrupted(run, events):
            self.handlers[signal.SIGINT](signal.SIGINT, None)
            original(run, events)

        with patch.object(cloud.Run, "verify_removed", interrupted), \
                patch.object(sys, "argv", ["controller", "all", "--max-cost-usd", "16.25"]), self.assertRaises(KeyboardInterrupt):
            cloud.main()
        self.assertEqual(self.rows[RUN]["state"], "cleaned")
        self.assertEqual(self.launch.call_count, 1)
        self.execute.assert_not_called()
        self.assertIs(self.handlers[signal.SIGINT], signal.default_int_handler)

    def test_resume_lookup_failure_preserves_worker_and_reservation(self):
        out = self.store / FULL
        out.mkdir()
        state = dict(run=FULL, account=self.aws.account, sent=True, attempted=True,
                     start=1000, canary=False, storage=True, rates=cloud.rate_card())
        cloud.save(out / "state.json", state)
        self.rows[FULL] = dict(kind="full", state="reserved", usd="16")
        with patch.object(sys, "argv", ["controller", "resume", FULL]), \
                patch.object(cloud.Run, "stack", return_value={"StackStatus": "CREATE_IN_PROGRESS"}), \
                patch.object(cloud, "Operator", side_effect=TimeoutError("role lookup")), \
                patch.object(cloud.Run, "protected_cleanup") as cleanup, self.assertRaisesRegex(
                    TimeoutError, "role lookup"):
            cloud.main()
        cleanup.assert_not_called()
        self.assertEqual(self.rows[FULL]["state"], "reserved")
        self.assertEqual(state, cloud.read(out / "state.json"))

    def test_failure_propagates_after_cleanup(self):
        cloud.start(True)
        self.execute.side_effect = RuntimeError("synthetic worker failure")
        with self.assertRaisesRegex(RuntimeError, "worker failure"):
            cloud.start(False)
        self.assertTrue(self.deleted and self.run.s["bucket_deleted"])
        self.assertTrue((self.run.out / "absence.json").is_file())
        self.assertEqual(self.rows[FULL]["state"], "cleaned")
        self.validate.assert_not_called()

    def test_cleanup_failure_keeps_reservation_and_restores_handlers(self):
        cloud.start(True)
        before = self.handlers.copy()
        self.remove.side_effect = RuntimeError("unconfirmed bucket")
        with self.assertRaisesRegex(RuntimeError, "unconfirmed bucket"):
            cloud.start(False)
        self.assertTrue(self.deleted)
        self.assertEqual(self.handlers, before)
        self.assertFalse(self.run.s.get("cleanup_verified"))
        self.assertEqual(self.rows[FULL]["state"], "reserved")
        self.validate.assert_not_called()

    def test_lost_launch_response_checks_client_token_before_teardown(self):
        cloud.start(True)
        arn = f"arn:aws:cloudformation:eu-west-2:{self.aws.account}:stack/{FULL}/id"
        event = dict(ClientRequestToken="foreign", StackId=arn, ResourceType="AWS::CloudFormation::Stack",
                     ResourceStatus="CREATE_IN_PROGRESS", LogicalResourceId=FULL)

        def lost_launch(run, spec):
            self.run = run
            run.record(attempted=True)
            raise TimeoutError("lost response")

        def reconcile(service, operation, *args):
            if operation == "list-stacks":
                return {"StackSummaries": [dict(StackName=FULL, StackId=arn)]}
            if operation == "describe-stack-events":
                self.assertEqual(args, ("--stack-name", arn))
                return {"StackEvents": [event]}
            return self.respond(service, operation, *args)

        self.launch.side_effect = lost_launch
        self.aws.call.side_effect = reconcile
        with self.assertRaisesRegex(ValueError, "unrecognised launch"):
            cloud.start(False)
        self.assertEqual(self.rows[FULL]["state"], "reserved")
        self.remove.assert_not_called()
        event.update(ClientRequestToken=FULL)
        self.run.cleanup()
        self.assertEqual(self.run.s["arn"], arn)
        self.assertTrue(self.run.s["cleanup_verified"])
        self.assertEqual(self.rows[FULL]["state"], "cleaned")
        self.execute.assert_not_called()

    def test_missing_create_reply_blocks_followup_until_reinspection(self):
        cloud.start(True)

        def lost_launch(run, spec):
            self.run = run
            run.record(attempted=True, timeout=600)
            raise TimeoutError("no reply")

        def empty(service, operation, *args):
            if operation == "list-stacks":
                return {"StackSummaries": []}
            return self.respond(service, operation, *args)

        self.launch.side_effect = lost_launch
        self.aws.call.side_effect = empty
        with self.assertRaisesRegex(ValueError, "launch uncertain"):
            cloud.start(False)
        self.assertEqual(self.rows[FULL]["state"], "reserved")
        self.remove.assert_called_once()
        with patch("time.time", return_value=1000 + 610 * 60):
            self.run.cleanup()
        self.assertEqual(self.rows[FULL]["state"], "cleaned")
        self.execute.assert_not_called()

    def test_partially_created_bucket_goes_through_cleanup(self):
        cloud.start(True)
        self.create.side_effect = RuntimeError("bucket readback")
        with self.assertRaisesRegex(RuntimeError, "bucket readback"):
            cloud.start(False)
        self.assertEqual(self.launch.call_count, 1)
        self.remove.assert_called_once()
        self.assertEqual(self.rows[FULL]["state"], "cleaned")
        self.execute.assert_not_called()

    def test_newer_failure_or_stale_canary_blocks_full_attempt(self):
        cloud.start(True)
        with patch("time.time", return_value=1000 + 86400), self.assertRaisesRegex(ValueError, "expired"):
            cloud.start(False)
        newer = "kuzelan-" + "c"*20
        self.rows[newer] = dict(kind="canary", state="cleaned", usd="0.01")
        (self.store / newer).mkdir()
        cloud.save(self.store / newer / "state.json", dict(interrupt=False))
        with self.assertRaisesRegex(ValueError, "termination test"):
            cloud.start(False)
        self.create.assert_not_called()
        self.assertEqual(self.launch.call_count, 1)

    def test_canary_must_match_account_worker_stack_and_cleanup(self):
        with self.assertRaises(ValueError):
            cloud.start(False)
        cloud.start(True)
        path = self.store / RUN / "state.json"
        original = cloud.read(path)
        for change in (dict(account="0" * 12), dict(instance="i-other"), dict(arn="unrelated"),
                       dict(run=FULL), dict(manual=True), dict(cleanup_verified=False)):
            cloud.save(path, original | change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                cloud.start(False)
        cloud.save(path, original)
        cloud.save(self.store / RUN / "events.json", [])
        with self.assertRaises(ValueError):
            cloud.start(False)
        self.create.assert_not_called()
        self.assertEqual(self.launch.call_count, 1)

    def test_lost_download_recovers_after_compute_deletion(self):
        self.exercise_retrieval(recover=True)

    def test_attempt_limit_survives_restart(self):
        self.exercise_retrieval(recover=False)

    def exercise_retrieval(self, recover):
        cloud.start(True)
        payload = b"synthetic proof record"
        done = dict(run=FULL, stage="done", exit=0, sha256=hashlib.sha256(payload).hexdigest(),
                    input_sha256=hashlib.sha256(cloud.bundle()).hexdigest())
        downloads = []

        def download(operation, *args, **kwargs):
            if operation == "head-object":
                return dict(ServerSideEncryption="AES256", ETag="fixture", ContentLength=len(payload))
            self.assertEqual(operation, "get-object")
            self.assertEqual(args[:4], ("--key", "result", "--if-match", "fixture"))
            downloads.append(self.deleted)
            if len(downloads) == 1 or not recover:
                raise RuntimeError("lost transfer")
            Path(args[-1]).write_bytes(payload)

        def monitor(run, data):
            run.record(sent=True)
            cloud.monitor(run)

        self.execute.side_effect = monitor
        with patch.object(Transfer, "status", return_value=done), patch.object(Transfer, "_call", side_effect=download):
            with self.assertRaisesRegex(RuntimeError, "lost transfer"):
                cloud.start(False)
            out = self.store / FULL
            state = cloud.read(out / "state.json")
            self.assertEqual(cloud.read(out / "receipt.json"), done)
            self.assertEqual([int((out / f"download-{n}.bytes").read_text()) for n in range(2)],
                             [len(payload), len(payload)])
            self.validate.assert_not_called()
            if recover:
                self.assertEqual(state["received"], done["sha256"])
                self.assertTrue(state["cleanup_verified"])
                self.remove.assert_called_once()
                self.assertEqual(self.rows[FULL]["state"], "cleaned")
            else:
                self.assertFalse(state.get("cleanup_verified"))
                self.assertEqual(self.rows[FULL]["state"], "reserved")
                self.remove.assert_not_called()
                with self.assertRaisesRegex(ValueError, "budget exhausted"):
                    Transfer(self.aws, FULL, out).retrieve(done)
                recovery = cloud.Run(self.aws, out, state)
                with patch.object(Transfer, "_call", side_effect=RuntimeError("head failed (403)")), \
                        self.assertRaisesRegex(RuntimeError, "403"):
                    recovery.cleanup()
                self.remove.assert_not_called()
                self.assertEqual(self.rows[FULL]["state"], "reserved")
                with patch.object(Transfer, "_call", side_effect=RuntimeError("head failed (404)")):
                    recovery.cleanup()
                self.remove.assert_called_once()
                self.assertTrue(state["evidence_lost"])
                self.assertNotIn("received", state)
                self.assertEqual(self.rows[FULL]["state"], "cleaned")
            self.assertEqual(downloads, [False, True])


if __name__ == "__main__":
    unittest.main()
