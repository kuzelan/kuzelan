"""Offline S3 controller regressions for M2.7.6–8. The client is a local fixture."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from m27_transfer import Transfer


RUN = "kuzelan-" + "a" * 20
TAG = {"Key": "KuzelanRun", "Value": RUN}
INPUT = b"synthetic bundle"
RESULT = b"synthetic evidence"
DONE = dict(run=RUN, stage="done", exit=0, sha256=hashlib.sha256(RESULT).hexdigest(),
            input_sha256=hashlib.sha256(INPUT).hexdigest())
AES = {"ServerSideEncryption": "AES256"}


class TransferTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.archive = self.out / "evidence.tar.gz"
        self.client = Mock(account="123456789012")
        self.client.call.side_effect = self.respond
        self.transfer = Transfer(self.client, RUN, self.out)
        self.objects = {"result": RESULT, "status": json.dumps(DONE).encode()}
        self.tag = TAG
        self.location = "eu-west-2"
        self.exists = True
        self.head = dict(AES, ETag='"fixture"', ContentLength=len(RESULT))
        self.block = dict(BlockPublicAcls=True, BlockPublicPolicy=True, IgnorePublicAcls=True,
                          RestrictPublicBuckets=True)
        self.lifecycle = {"Rules": [dict(ID="expire-attempt", Filter={"Prefix": ""},
                                         Status="Enabled", Expiration={"Days": 1})]}
        self.encryption = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
        self.operations = []

    def respond(self, service, op, *args, **kwargs):
        self.assertEqual(service, "s3api")
        self.operations.append(op)

        def arg(flag):
            return args[args.index(flag) + 1]

        self.assertEqual(arg("--bucket"), RUN)
        if op == "create-bucket":
            self.assertEqual(arg("--object-ownership"), "BucketOwnerEnforced")
            self.assertEqual(json.loads(arg("--create-bucket-configuration")),
                             dict(LocationConstraint="eu-west-2", Tags=[TAG]))
            return {}
        self.assertEqual(arg("--expected-bucket-owner"), self.client.account)
        if op == "head-bucket":
            if not self.exists:
                raise RuntimeError("head-bucket failed (404)")
            return {}
        if op == "get-bucket-location":
            return dict(LocationConstraint=self.location)
        if op == "get-bucket-tagging":
            return dict(TagSet=[self.tag])
        if op == "put-public-access-block":
            self.assertEqual(json.loads(arg("--public-access-block-configuration")), self.block)
            return {}
        if op == "get-public-access-block":
            return dict(PublicAccessBlockConfiguration=self.block)
        if op == "put-bucket-lifecycle-configuration":
            self.assertEqual(json.loads(arg("--lifecycle-configuration")), self.lifecycle)
            return {}
        if op == "get-bucket-lifecycle-configuration":
            return self.lifecycle
        if op == "put-bucket-encryption":
            self.assertEqual(json.loads(arg("--server-side-encryption-configuration")), self.encryption)
            return {}
        if op == "get-bucket-encryption":
            return dict(ServerSideEncryptionConfiguration=self.encryption)
        if op == "put-object":
            self.assertEqual(arg("--key"), "input")
            self.assertEqual(arg("--if-none-match"), "*")
            self.assertEqual(arg("--server-side-encryption"), "AES256")
            self.assertEqual(Path(arg("--body")).read_bytes(), INPUT)
            checksum = base64.b64encode(hashlib.sha256(INPUT).digest()).decode()
            self.assertEqual(arg("--checksum-sha256"), checksum)
            return dict(AES, ChecksumSHA256=checksum)
        if op == "head-object":
            self.assertEqual(arg("--key"), "result")
            return self.head
        if op == "get-object":
            key = arg("--key")
            if key == "status":
                self.assertEqual(arg("--range"), "bytes=0-65536")
            else:
                self.assertEqual(key, "result")
                self.assertEqual(arg("--if-match"), self.head["ETag"])
            if key not in self.objects:
                raise RuntimeError("get-object failed (NoSuchKey)")
            Path(args[-1]).write_bytes(self.objects[key])
            return AES
        if op == "delete-object":
            self.objects.pop(arg("--key"), None)
            return {}
        if op == "delete-bucket":
            self.assertFalse(self.objects)
            self.exists = False
            return {}
        self.fail(op)

    def test_scoped_upload_and_retrieval(self):
        self.transfer.create()
        self.transfer.send(INPUT)
        self.assertFalse(list(self.out.iterdir()))
        status = self.transfer.status()
        self.assertEqual(status, DONE)
        self.assertEqual(self.transfer.retrieve(status), self.archive)
        self.assertEqual(self.archive.read_bytes(), RESULT)
        self.transfer.retrieve(status)
        self.assertEqual(self.operations.count("head-object"), 1)

    def test_refuse_mismatched_bucket_settings(self):
        for operation, result in (
                ("get-public-access-block", dict(PublicAccessBlockConfiguration={})),
                ("get-bucket-lifecycle-configuration", dict(Rules=[])),
                ("get-bucket-encryption", dict(ServerSideEncryptionConfiguration={"Rules": []}))):
            def changed(service, op, *args, **kwargs):
                if op == operation:
                    return result
                return self.respond(service, op, *args, **kwargs)
            self.client.call.side_effect = changed
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                self.transfer.create()

    def test_bad_input_receipt(self):
        self.client.call.side_effect = None
        self.client.call.return_value = dict(AES, ChecksumSHA256="wrong")
        with self.assertRaises(ValueError):
            self.transfer.send(INPUT)
        self.assertFalse(list(self.out.iterdir()))

    def test_missing_key_and_denied_read_are_distinct(self):
        del self.objects["status"]
        self.assertIsNone(self.transfer.status())
        for op in (self.transfer.status, self.transfer.cleanup):
            self.client.call.side_effect = RuntimeError("AccessDenied (403)")
            with self.assertRaises(RuntimeError):
                op()

    def test_wrong_status(self):
        for change in (dict(run="other"), dict(exit=True), dict(sha256="invalid"),
                       dict(theory="unsafe\n"), dict(elapsed_s=float("nan")), dict(finished=["\x1b"])):
            self.objects["status"] = json.dumps(DONE | change).encode()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.transfer.status()
        self.objects["status"] = json.dumps(DONE).encode().ljust(65537)
        with self.assertRaises(ValueError):
            self.transfer.status()

    def test_wrong_object_metadata_prevents_download(self):
        for change in (dict(ContentLength=0), dict(ContentLength=4 << 30),
                       dict(ServerSideEncryption="unexpected")):
            with self.subTest(change=change), patch.dict(self.head, change), self.assertRaises(ValueError):
                self.transfer.retrieve(DONE)
        self.assertNotIn("get-object", self.operations)

    def test_no_publication_on_hash_or_length_mismatch(self):
        for index, content in enumerate((RESULT[:-1], b"x" * len(RESULT))):
            self.objects["result"] = content
            with self.assertRaises(ValueError):
                self.transfer.retrieve(DONE)
            self.assertFalse(self.archive.exists())
            self.assertCountEqual([p.name for p in self.out.iterdir()],
                                  [f"download-{n}.bytes" for n in range(index+1)])
        self.objects["result"] = RESULT
        gets = self.operations.count("get-object")
        with self.assertRaisesRegex(ValueError, "budget exhausted"):
            self.transfer.retrieve(DONE)
        self.assertEqual(self.operations.count("get-object"), gets)

    def test_no_link_following_or_overwrite(self):
        target = self.out / "original"
        target.write_bytes(RESULT)
        self.archive.symlink_to(target)
        with self.assertRaises(ValueError):
            self.transfer.retrieve(DONE)
        self.archive.unlink()
        self.archive.write_bytes(b"prior")
        with self.assertRaises(ValueError):
            self.transfer.retrieve(DONE)
        self.assertEqual(self.archive.read_bytes(), b"prior")
        self.assertEqual(target.read_bytes(), RESULT)
        self.client.call.assert_not_called()

    def test_partial_cleanup_and_repeat(self):
        self.transfer.cleanup()
        self.assertFalse(self.exists)
        self.transfer.cleanup()
        deleted = [args[args.index("--key") + 1] for args, _ in self.client.call.call_args_list
                   if args[1] == "delete-object"]
        self.assertCountEqual(deleted, ["input", "status", "result"])
        self.assertEqual(self.operations[-3:], ["delete-bucket", "head-bucket", "head-bucket"])

    def test_wrong_bucket_refuses_writes(self):
        for name, value in (("tag", dict(TAG, Value="unrelated")), ("location", "eu-west-1")):
            with patch.object(self, name, value), self.assertRaises(ValueError):
                self.transfer.cleanup()
        self.assertFalse(any(op.startswith("delete-") for op in self.operations))


if __name__ == "__main__":
    unittest.main()
