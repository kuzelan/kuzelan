import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from unittest.mock import Mock
import kuzelan_access

from verification_budget import available, ledger, reserve_run, settle

ACCOUNT = "123456789012"
RUN = "kuzelan-" + "1"*20
SECOND = "kuzelan-" + "2"*20


class ReservationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enter = patch.dict(os.environ, HOME=str(Path(tmp.name).resolve()))
        self.enter.start()
        self.addCleanup(self.enter.stop)
        (Path(tmp.name) / ".aws/kuzelan").mkdir(mode=0o700, parents=True)
        with ledger(ACCOUNT, write=True, initialise=True):
            pass

    def test_existing_workspace_counts_prior_runs_without_reusing_their_ids(self):
        with patch.object(kuzelan_access, "WORKSPACE", "fixture"):
            self.assertEqual(kuzelan_access.base(), Path.home() / ".aws/fixture")
            self.assertEqual(kuzelan_access.bootstrap(), "fixture-bootstrap")
            self.assertEqual(kuzelan_access.budget_name(), "Fixture-Monthly")
            rows = {"fixture-" + "a"*20: dict(kind="full", state="cleaned", usd="4.01")}
            self.assertLess(available(0, rows), 16)
            with self.assertRaisesRegex(ValueError, "invalid new run"):
                reserve_run(ACCOUNT, "fixture-" + "b"*20, 0, True)
            for name in ("../other", "", "abc/", "/tmp", "default:account"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    kuzelan_access.select_workspace(name)

    def test_settings_cannot_raise_an_existing_ledger(self):
        self.addCleanup(kuzelan_access.select_limit, "20")
        for limit in ("30", "45"):
            kuzelan_access.select_limit(limit)
            with self.assertRaisesRegex(ValueError, "wrong account or budget"):
                reserve_run(ACCOUNT, RUN, 0, True)

    def test_missing_record(self):
        (Path.home() / ".aws/kuzelan/m27-budget.json").unlink()
        with self.assertRaises(ValueError):
            reserve_run(ACCOUNT, RUN, 0, False)

    def test_setup_cannot_reset_missing_record(self):
        reserve_run(ACCOUNT, RUN, 0, False)
        path = Path.home() / ".aws/kuzelan/m27-budget.json"
        path.rename(path.with_suffix(".held"))
        aws = Mock(account=ACCOUNT)
        with patch("builtins.print"), patch.object(kuzelan_access, "settings",
                return_value=dict(account=ACCOUNT, alerts="test@example.invalid")), patch.object(
                kuzelan_access, "identity", return_value=aws), patch.object(
                kuzelan_access, "verify_budget", return_value=0), self.assertRaisesRegex(ValueError, "missing ledger"):
            kuzelan_access.manage("budget")
        self.assertFalse(path.exists())
        aws.call.assert_called_once_with("budgets", "describe-budget", "--account-id", ACCOUNT,
                                         "--budget-name", "Kuzelan-Monthly")

    def test_failure_and_cleanup(self):
        reserve_run(ACCOUNT, RUN, 0, True)
        with self.assertRaises(ValueError):
            settle(ACCOUNT, RUN, 0, cleanup_verified=False)
        with self.assertRaises(ValueError):
            reserve_run(ACCOUNT, SECOND, 0, False)
        settle(ACCOUNT, RUN, "0.023", cleanup_verified=True)
        with self.assertRaises(ValueError):
            reserve_run(ACCOUNT, SECOND, "3.98", False)
        reserve_run(ACCOUNT, SECOND, "3.97", False)
        with ledger(ACCOUNT) as rows:
            self.assertEqual(available("3.97", rows), 0)
            self.assertEqual(rows[RUN]["usd"], "0.03")

    def test_lock_identity_and_accumulation(self):
        reserve_run(ACCOUNT, RUN, 0, False)
        with ledger(ACCOUNT):
            with self.assertRaises(BlockingIOError):
                reserve_run(ACCOUNT, SECOND, 0, False)
        settle(ACCOUNT, RUN, "4.001", cleanup_verified=True)
        with self.assertRaises(ValueError):
            reserve_run(ACCOUNT, SECOND, 0, False)
        with self.assertRaises(ValueError):
            reserve_run("432109876543", SECOND, 0, True)
        with self.assertRaises(ValueError):
            reserve_run(ACCOUNT, RUN, 0, True)


if __name__ == "__main__":
    unittest.main()
