"""Local experiment ledger shared across worktrees. Only verified cleanup settles a reservation."""
from contextlib import contextmanager
from decimal import Decimal, ROUND_CEILING
import fcntl
import json
import os
import re
import tempfile

import kuzelan_access as access
from kuzelan_access import base, private, require

# Conservative reservations in USD, including time to clean up and a tax margin.
FULL = Decimal("16")
CANARY = Decimal("0.25")


def dollars(value):
    amount = Decimal(str(value))
    require(amount.is_finite() and amount >= 0, "invalid cost")
    return amount.quantize(Decimal(".01"), rounding=ROUND_CEILING)


def available(spend, rows):
    # Never replace local charges with a delayed or lower monthly reading.
    total = Decimal(0)
    for run, row in rows.items():
        require(re.fullmatch(r"(?:kuzelan|" + access.WORKSPACE + r")-[0-9a-f]{20}", run), "invalid run")
        require(row["state"] in ("reserved", "cleaned") and row["kind"] in ("canary", "full"),
                "invalid reservation")
        cost = dollars(row["usd"])
        if row["state"] == "reserved":
            require(cost == (CANARY if row["kind"] == "canary" else FULL), "wrong reserve")
        total += cost
    # Count the entire account reading as additional exposure. Some prior
    # charges can be counted twice. This deliberately fails on the safe side.
    return access.LIMIT - total - dollars(spend)


@contextmanager
def ledger(account, write=False, initialise=False):
    root = base()
    private(root)
    file = root / "m27-budget.json"
    lockfile = root / "m27.lock"
    require(not lockfile.is_symlink(), "invalid lock")
    with lockfile.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(file):
            private(file)
            data = json.loads(file.read_text())
            require(data["account"] == account and data["limit"] == str(access.LIMIT), "wrong account or budget")
        else:
            require(initialise and write, "missing ledger, reconcile any previous runs first")
            data = {"account": account, "limit": str(access.LIMIT), "runs": {}}
        rows = data["runs"]
        require(isinstance(rows, dict), "invalid budget record")
        available(0, rows)
        yield rows
        if write:
            available(0, rows)
            with tempfile.NamedTemporaryFile("w", dir=root, delete=False) as tmp:
                json.dump(data, tmp, indent=2)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, file)
            fd = os.open(root, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def reserve_run(account, run, spend, canary):
    require(re.fullmatch("kuzelan-[0-9a-f]{20}", run), "invalid new run")
    cap = CANARY if canary else FULL
    with ledger(account, write=True) as rows:
        require(run not in rows and all(r["state"] == "cleaned" for r in rows.values()),
                "existing or unclosed run")
        require(available(spend, rows) >= cap, "insufficient authorised budget")
        rows[run] = dict(state="reserved", usd=str(cap), kind="canary" if canary else "full")


def settle(account, run, actual, *, cleanup_verified):
    require(cleanup_verified is True, "unconfirmed cleanup")
    with ledger(account, write=True) as rows:
        require(rows[run]["state"] == "reserved", "missing reservation")
        rows[run].update(state="cleaned", usd=str(dollars(actual)))
