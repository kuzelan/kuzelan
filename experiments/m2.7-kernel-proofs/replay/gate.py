"""Validate outcomes captured directly from pinned headless Isabelle processes."""

import re


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_sessions(log: str, status: int, expected: tuple[str, ...]) -> None:
    require(status == 0 and expected, f"empty selection or Isabelle exit {status}")
    require(not re.search(r"^(?:\S+ (?:FAILED|CANCELLED|SKIPPED)\b|Unfinished session)", log, re.M),
            "failed or skipped session")
    require(not re.search(r"^\*\*\*", log, re.M), "Isabelle diagnostic despite successful exit")
    finished = re.findall(r"^Finished (\S+) \([0-9:.]+ elapsed time[^\n]*\)$", log, re.M)
    for session in expected:
        require(finished.count(session) == 1, f"expected one fresh completion of {session}")


def check_control(log: str, status: int) -> None:
    require(status == 1, f"unexpected control exit {status}")
    require(not re.search(r"^Finished KuzelanProbe\b", log, re.M), "contradictory completion")
    diagnostics = [line for line in log.splitlines() if line.startswith("***")]
    require(len(diagnostics) == 4 and diagnostics[-1].startswith('*** At command "by"'),
            "unexpected diagnostic during negative control")
    failures = re.findall(r"^(\S+ (?:FAILED|CANCELLED|SKIPPED))\b", log, re.M)
    require(failures == ["KuzelanProbe FAILED"], "unexpected session failure")
    require(re.findall(r"^Unfinished session.*$", log, re.M) == ["Unfinished session(s): KuzelanProbe"],
            "unexpected unfinished sessions")
    require(re.search(r'^\*\*\* Failed to apply initial proof method .*["/]KuzelanProbe\.thy.*\n'
                      r'\*\*\* goal \(1 subgoal\):\n\*\*\* +1\. False$', log, re.M),
            "Isabelle did not reject the exact false goal")
