"""Validate outcomes captured directly from pinned headless Isabelle processes."""

import re

# Isabelle2025-2 Timing.message_resources and Time.message_hms.
HMS = r"[0-9]+:[0-5][0-9]:[0-5][0-9]"
COMPLETION = re.compile(rf"Finished (\S+) \({HMS} elapsed time"
                        rf"(?:, {HMS} cpu time(?:, factor [0-9]+\.[0-9]{{2}})?)?\)")

# Match even malformed spacing, retaining it for exact control comparisons.
FAILURE = re.compile(r"^[ \t]*\S+[ \t]+(?:FAILED|CANCELLED|SKIPPED)\b", re.M)
UNFINISHED = re.compile(r"^[ \t]*Unfinished[ \t]+session.*$", re.M)
DIAGNOSTIC = re.compile(r"^[ \t]*\*\*\*.*$", re.M)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_sessions(log: str, status: int, expected: tuple[str, ...]) -> None:
    require(status == 0 and expected, f"empty selection or Isabelle exit {status}")
    require(not FAILURE.search(log) and not UNFINISHED.search(log),
            "failed or skipped session")
    require(not DIAGNOSTIC.search(log), "Isabelle diagnostic despite successful exit")
    finished = []
    for line in log.splitlines():
        if line.lstrip().startswith("Finished") and not line.startswith("Finished at "):
            match = COMPLETION.fullmatch(line)
            require(match is not None, "malformed Isabelle completion")
            finished.append(match[1])
    for session in expected:
        require(finished.count(session) == 1, f"expected one fresh completion of {session}")


def check_control(log: str, status: int, kind="negative") -> None:
    require(status == 1, f"unexpected control exit {status}")
    require(not re.search(r"^\s*Finished\s+KuzelanProbe\b", log, re.M), "contradictory completion")
    diagnostics = DIAGNOSTIC.findall(log)
    failures = FAILURE.findall(log)
    require(failures == ["KuzelanProbe FAILED"], "unexpected session failure")
    require(UNFINISHED.findall(log) == ["Unfinished session(s): KuzelanProbe"],
            "unexpected unfinished sessions")
    if kind in ("admitted", "skipped"):
        message, command = {
            "admitted": ("Cheating requires quick_and_dirty mode!", "sorry"),
            "skipped": ("Kuzelan audit rejected skipped proof", "ML_val"),
        }[kind]
        lines = [s.rstrip() for s in diagnostics]
        if kind == "skipped" and len(lines) == 3 and lines[1] == "***":
            del lines[1]  # Poly/ML emits a blank separator before the command site.
        require(len(lines) == 2 and lines[0] == "*** " + message and
                re.fullmatch(rf'\*\*\* At command "{command}" \(line [0-9]+ of ".*/KuzelanProbe\.thy"\)',
                             lines[1]), f"wrong rejection for {kind} probe")
        return
    require(kind == "negative" and len(diagnostics) == 4 and diagnostics[-1].startswith('*** At command "by"'),
            "unexpected diagnostic during negative control")
    require(re.search(r'^\*\*\* Failed to apply initial proof method .*["/]KuzelanProbe\.thy.*\n'
                      r'\*\*\* goal \(1 subgoal\):\n\*\*\* +1\. False$', log, re.M),
            "Isabelle did not reject the exact false goal")
