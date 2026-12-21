"""M2.7.3–4. Synthetic Isabelle output distinguishes a fresh replay from a failed build."""

import unittest

from gate import check_control, check_sessions


REQUIRED = ("Refine", "Access", "InfoFlow", "CRefine", "InfoFlowC")


def finished(session):
    return f"Finished {session} (0:00:23 elapsed time, 0:01:12 cpu time, factor 3.12)\n"


SUCCESS = "".join(finished(name) for name in ("AInvs", *reversed(REQUIRED)))
CONTROL = """Running KuzelanProbe ...
KuzelanProbe FAILED (see also "isabelle build_log -H Error KuzelanProbe")
*** Failed to apply initial proof method (line 4 of "KuzelanProbe.thy"):
*** goal (1 subgoal):
***  1. False
*** At command "by" (line 4 of "KuzelanProbe.thy")
Unfinished session(s): KuzelanProbe
"""


class SessionTests(unittest.TestCase):
    def test_complete_replay_with_dependencies(self):
        check_sessions(SUCCESS, 0, REQUIRED)

    def test_nonempty_success_required(self):
        with self.assertRaises(ValueError):
            check_sessions("", 0, ())
        for status in (-9, 1, 124):
            with self.subTest(status=status), self.assertRaises(ValueError):
                check_sessions(SUCCESS, status, REQUIRED)

    def test_each_session_must_finish_exactly_once(self):
        for name in REQUIRED:
            line = finished(name)
            for replacement in ("", line * 2, f"Session {name}\n", f"Building {name} ...\n",
                                finished(name + "Base"), "previous run: " + line):
                with self.subTest(name=name, replacement=replacement), self.assertRaises(ValueError):
                    check_sessions(SUCCESS.replace(line, replacement), 0, REQUIRED)

    def test_contradictory_results(self):
        for failure in ("CRefine FAILED", "Refine SKIPPED", "InfoFlowC CANCELLED",
                        "Unfinished session(s): Access", '*** Consumer thread failure: "Isabelle.Session.manager"'):
            with self.subTest(failure=failure), self.assertRaises(ValueError):
                check_sessions(SUCCESS + failure + "\n", 0, REQUIRED)


class ControlTests(unittest.TestCase):
    def test_actual_goal_and_expected_exit_required(self):
        check_control(CONTROL, 1)
        for status in (0, -9, 2, 124):
            with self.subTest(status=status), self.assertRaises(ValueError):
                check_control(CONTROL, status)

    def test_wrong_reason_or_session(self):
        for old, new in (("KuzelanProbe FAILED", "OtherKuzelanProbe FAILED"),
                         ("KuzelanProbe.thy", "WrongKuzelanProbe.thy"),
                         ("Failed to apply initial proof method", "Outer syntax error"),
                         ("goal (1 subgoal):", "goal (2 subgoals):"),
                         ("1. False", "1. True"), ("1. False", "1. False = True")):
            with self.subTest(change=new), self.assertRaises(ValueError):
                check_control(CONTROL.replace(old, new), 1)

    def test_other_failures_invalidate_the_control(self):
        for bad in ("HOL FAILED\n" + CONTROL, "HOL CANCELLED\n" + CONTROL,
                    finished("KuzelanProbe") + CONTROL,
                    '*** Consumer thread failure: "Isabelle.Session.manager"\n' + CONTROL,
                    CONTROL.replace("session(s): KuzelanProbe", "session(s): KuzelanProbe, HOL")):
            with self.subTest(log=bad), self.assertRaises(ValueError):
                check_control(bad, 1)


if __name__ == "__main__":
    unittest.main()
