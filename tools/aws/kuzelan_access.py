"""Isolated, temporary AWS CLI access and read-back of member account safeguards."""
import configparser
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

REGION = "eu-west-2"
WORKSPACE = "kuzelan"
LIMIT = Decimal("20")
LEVELS = (5, 10, 15, 20)
COST = dict(IncludeCredit=False, IncludeRefund=False, IncludeTax=True, UseBlended=False,
            UseAmortized=False, IncludeSubscription=True, IncludeUpfront=True, IncludeRecurring=True,
            IncludeOtherSubscription=True, IncludeSupport=True, IncludeDiscount=True)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def select_workspace(name):
    # An existing isolated member may already have a ledger and monthly budget.
    global WORKSPACE
    require(re.fullmatch("[a-z][a-z0-9]{2,29}", name), "invalid private workspace")
    WORKSPACE = name


def bootstrap():
    return WORKSPACE + "-bootstrap"


def role(profile):
    roles = {bootstrap(): "OrganizationAccountAccessRole",
             WORKSPACE + "-verification": WORKSPACE.capitalize() + "VerificationOperator"}
    require(profile in roles, "select a dedicated login")
    return roles[profile]


def budget_name():
    return WORKSPACE.capitalize() + "-Monthly"


def base():
    return Path.home() / ".aws" / WORKSPACE


def private(path):
    require(path.resolve() == path and path.stat().st_uid == os.getuid() and
            not path.stat().st_mode & 0o077, "check owner and private permissions on " + str(path))


def select_limit(value):
    global LIMIT, LEVELS
    require(value in ("20", "30", "45"), "unexpected experiment allowance")
    LIMIT = Decimal(value)
    LEVELS = tuple(level for level in (5, 10, 15, 20, 30, 45) if level <= LIMIT)


def settings():
    private(base())
    path = base() / "settings.json"
    private(path)
    info = json.loads(path.read_text())
    select_limit(info.get("limit_usd", "20"))
    require(re.fullmatch("[0-9]{12}", info["account"]) and
            re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", info["alerts"]), "invalid personal settings")
    return info


def check_paths():
    private(base())
    require(not os.path.lexists(base() / "credentials"), "static credentials prohibited")
    if os.path.lexists(base() / "login"):
        private(base() / "login")
        require((base() / "login").is_dir(), "invalid login cache")


def check_config(profile, account=None):
    check_paths()
    config = base() / "config"
    private(config)
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(config.read_text())
    section = "profile " + profile
    require(section in parser and set(parser[section]) == {"login_session", "region"} and
            parser[section]["region"] == REGION, "expected a London browser-login profile")
    expected = account or "[0-9]{12}"
    require(re.fullmatch(fr"arn:aws:sts::{expected}:assumed-role/{role(profile)}/[^/]+",
                         parser[section]["login_session"]), "unexpected cached account or role")


def environment():
    # No ambient AWS credentials, proxies, endpoint overrides or shared profiles.
    return dict(PATH=os.environ["PATH"], HOME=str(base()),
                AWS_CONFIG_FILE=str(base() / "config"),
                AWS_SHARED_CREDENTIALS_FILE=str(base() / "credentials"),
                AWS_LOGIN_CACHE_DIRECTORY=str(base() / "login"),
                AWS_EC2_METADATA_DISABLED="true", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
                AWS_MAX_ATTEMPTS="3", AWS_RETRY_MODE="standard", AWS_PAGER="")


class AWS:
    def __init__(self, profile):
        role(profile)
        self.profile = profile
        self.account = None
        self.expected = None

    def call(self, service, operation, *args, timeout=90):
        check_config(self.profile, self.expected)
        if (service, operation) != ("sts", "get-caller-identity"):
            require(self.account, "unverified session")
        cmd = ["aws", "--region", REGION, "--profile", self.profile, "--output", "json",
               "--no-cli-pager", service, operation, *map(str, args)]
        env = environment()
        if operation == "get-object":
            env["AWS_MAX_ATTEMPTS"] = "1"
        p = subprocess.run(cmd, env=env, capture_output=True, timeout=timeout)
        if p.returncode:
            code = re.search(rb"An error occurred \(([A-Za-z0-9.]+)\)", p.stderr)
            reason = code[1].decode() if code else "check session with ./kuzelan m2.7 aws login"
            raise RuntimeError(f"{service} {operation} failed ({reason})")
        return json.loads(p.stdout or b"{}")


def identity(profile, expected):
    require(re.fullmatch("[0-9]{12}", expected), "provide the confirmed personal account")
    aws = AWS(profile)
    aws.expected = expected
    caller = aws.call("sts", "get-caller-identity")
    require(caller["Account"] == expected and re.fullmatch(
        fr"arn:aws:sts::{expected}:assumed-role/{role(profile)}/[^/]+", caller["Arn"]),
        "unexpected AWS principal or account")
    aws.account = expected
    return aws


def notification(level):
    return dict(NotificationType="ACTUAL", ComparisonOperator="GREATER_THAN",
                ThresholdType="ABSOLUTE_VALUE", Threshold=level)


def create_if_absent(aws, address):
    try:
        aws.call("budgets", "describe-budget", "--account-id", aws.account, "--budget-name", budget_name())
        return False
    except RuntimeError as exc:
        if "(NotFoundException)" not in str(exc):
            raise
    require(LIMIT != 45, "USD 45 requires the existing USD 30 budget and ledger")
    spec = dict(AccountId=aws.account,
                Budget=dict(BudgetName=budget_name(), BudgetLimit=dict(Amount=str(LIMIT), Unit="USD"),
                            BudgetType="COST", TimeUnit="MONTHLY", CostTypes=COST),
                NotificationsWithSubscribers=[
                    dict(Notification=notification(level),
                         Subscribers=[dict(SubscriptionType="EMAIL", Address=address)]) for level in LEVELS])
    with tempfile.NamedTemporaryFile("w", dir=base()) as inp:
        json.dump(spec, inp)
        inp.flush()
        aws.call("budgets", "create-budget", "--cli-input-json", "file://" + inp.name)
    return True


def verify_budget(aws, address):
    if LIMIT == 45:
        # Keep the original five notifications and spend history. An AWS
        # budget update can temporarily set calculated spend back to zero.
        previous = verify_monitor(aws, address, budget_name(), 30, LEVELS[:-1])
        current = verify_monitor(aws, address, budget_name() + "-45", 45, (45,))
        return max(previous, current)
    return verify_monitor(aws, address, budget_name(), LIMIT, LEVELS)


def verify_monitor(aws, address, name, limit, levels):
    args = ("--account-id", aws.account, "--budget-name", name)
    budget = aws.call("budgets", "describe-budget", *args)["Budget"]
    now = datetime.now(timezone.utc)
    period = budget["TimePeriod"]
    start, end = (datetime.fromisoformat(period[key].replace("Z", "+00:00")) for key in ("Start", "End"))
    require(start <= now and now + timedelta(hours=12) < end and not budget.get("BillingViewArn")
            and budget["BudgetName"] == name and budget["BudgetType"] == "COST"
            and budget["TimeUnit"] == "MONTHLY" and budget["BudgetLimit"]["Unit"] == "USD"
            and Decimal(budget["BudgetLimit"]["Amount"]) == limit
            and not any(budget.get(k) for k in ("CostFilters", "FilterExpression", "AutoAdjustData",
                                                 "PlannedBudgetLimits"))
            and all(budget["CostTypes"].get(k) is value for k, value in COST.items()),
            "budget does not cover the expected monthly costs")
    alerts = aws.call("budgets", "describe-notifications-for-budget", *args)["Notifications"]
    require(len(alerts) == len(levels), "wrong number of notifications")
    for level in levels:
        wanted = notification(level)
        require(sum(all(a.get(k) == v for k, v in wanted.items()) for a in alerts) == 1,
                "wrong alert threshold or type")
        recipients = aws.call("budgets", "describe-subscribers-for-notification", *args,
                              "--notification", json.dumps(wanted))["Subscribers"]
        require(recipients == [dict(SubscriptionType="EMAIL", Address=address)], "unexpected subscriber")
    spend = budget["CalculatedSpend"]["ActualSpend"]
    amount = Decimal(spend["Amount"])
    require(spend["Unit"] == "USD" and amount.is_finite() and amount >= 0, "invalid reported spend")
    return amount


def manage(action):
    info = settings()
    profile = bootstrap()
    if action in ("login", "logout"):
        check_paths()
        if os.path.lexists(base() / "config"):
            check_config(profile, info["account"])
        subprocess.run(["aws", action, "--profile", profile, "--region", REGION],
                       env=environment(), check=True)
        if action == "logout":
            return
    aws = identity(profile, info["account"])
    print(f"STS verified member …{aws.account[-4:]} via {role(profile)} in {REGION}", flush=True)
    if action == "login":
        return
    created = action == "budget" and create_if_absent(aws, info["alerts"])
    spend = verify_budget(aws, info["alerts"])
    print(f"Verified monthly USD {LIMIT}, actual alerts at {LEVELS}, subscriber matched, reported spend {spend}")
    from verification_budget import ledger, available, FULL, CANARY
    with ledger(aws.account, write=created, initialise=created) as rows:
        remaining = available(spend, rows)
        print(f"Experiment USD {remaining:.2f} available after reservations and reported spend")
        pending = any(row["state"] == "reserved" for row in rows.values())
    require(not pending, "unresolved run, verify cleanup before another launch")
    require(remaining >= FULL + CANARY, f"insufficient remaining budget for USD {FULL + CANARY}")
    params = ["--service-code", "ec2", "--quota-code", "L-1216C47A"]
    limit = aws.call("service-quotas", "get-service-quota", *params)["Quota"]["Value"]
    print(f"London standard On-Demand quota {limit:g} vCPUs (worker needs 16)")
