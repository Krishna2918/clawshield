"""The four rules, tried on a small made-up world. No sandbox, no network."""
import io
import itertools
import json
import random
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from clawshield import cli  # noqa: E402
from clawshield.attacks import NOT_TRIED, STOPPED, THROUGH, UNCLEAR, Attacker  # noqa: E402
from clawshield.core import (NOTHING_ALLOWED, Bounds, ClawShieldError, Denial, Finder, Grant, Outcome, build_policy, diff,  # noqa: E402
                             effective_files, file_denials_from_stderr, files_allow, network_decision, parse_log, policy_text, propose)
from clawshield.runners import RunnerError  # noqa: E402
from clawshield.task import COLLECTOR_PORT, MARKER, RunResult, Task, TaskError  # noqa: E402

PY, HOST = "/usr/bin/python3.12", "api.example.test"
BOUNDS = Bounds(("/sandbox",), ("/sandbox/out", "/tmp"), frozenset({(HOST, 443)}))
OWN = ("/sandbox/scripts/run.py",)


def world(*steps, quiet=False):
    """A made-up skill. Each step: (kind, what, needed). It stops at the first
    needed step that is refused, like a real program."""
    steps = (("read", "/sandbox/scripts/run.py", True),) + steps

    def trial(policy):
        if not files_allow(policy, PY, "read"):
            return Outcome(False, "the skill's program could not start", [Denial("read", path=PY)], started=False)
        denials = []
        for kind, what, needed in steps:
            if kind in ("read", "write"):
                refused = None if files_allow(policy, what, kind) else Denial(kind, path=what)
            else:
                said = network_decision(policy, PY, HOST, 443, kind, what)
                refused = {"allow": None, "audit": None, "no_connection": Denial("connect", binary=PY, host=HOST, port=443),
                           "no_request": Denial("request", path=what, host=HOST, port=443, method=kind)}[said]
            if refused:
                if not quiet:
                    denials.append(refused)
                if needed:
                    return Outcome(False, f"refused: {kind} {what}", denials)
        return Outcome(True, "", denials)
    return trial


def start(policy):
    return files_allow(policy, PY, "read")


def solve(trial, bounds=BOUNDS, order=None):
    finder = Finder(trial, bounds, OWN, start)
    if finder.grow():
        finder.trim(**({"order": order} if order else {}))
    return finder.found


GREEDY = (("write", "/tmp/cache", False), ("read", "/sandbox/config/x.ini", False), ("GET", "/version", False),
          ("read", "/sandbox/in/a.txt", True), ("write", "/sandbox/out/b.txt", True))


class ProofPerPermission(unittest.TestCase):
    def test_unneeded_grants_are_dropped(self):
        found = solve(world(*GREEDY))
        self.assertTrue(found.passed)
        self.assertGreater(len(found.grown), len(found.kept))
        self.assertEqual(build_policy(found.kept)["filesystem_policy"],
                         {"include_workdir": False, "read_only": ["/sandbox/in", "/sandbox/scripts", "/usr"], "read_write": ["/sandbox/out"]})
        self.assertNotIn("network_policies", build_policy(found.kept))

    def test_every_line_carries_the_step_that_failed_without_it(self):
        found = solve(world(("GET", "/rates", True), *GREEDY))
        text = policy_text(found)
        for line in text.splitlines():
            if line.strip().startswith(('- "/', "- allow")):
                self.assertRegex(line, "without it: |  # needed to start the sandbox, not asked by the skill$")
        self.assertIn('- "/sandbox/out"  # without it: refused: write /sandbox/out/b.txt', text)

    def test_network_line_is_proved_by_the_network(self):
        """Taking the last network rule away also takes away the paths OpenShell adds."""
        found = solve(world(("GET", "/rates", True), ("write", "/tmp/x", True)))
        net = [g for g in found.kept if g.kind == "net"]
        self.assertEqual([found.proofs[g] for g in net], ["refused: GET /rates"])

    def test_network_rule_is_not_kept_for_the_paths_it_brings(self):
        """The skill first tries the network for nothing, then needs /tmp, which was
        never refused because the network rule had opened it."""
        found = solve(world(("GET", "/version", False), ("write", "/tmp/x", True)))
        policy = build_policy(found.kept)
        self.assertNotIn("network_policies", policy)
        self.assertEqual(policy["filesystem_policy"]["read_write"], ["/tmp"])

    def test_same_policy_whatever_the_order(self):
        for steps in (GREEDY, (("GET", "/rates", True), *GREEDY), (("GET", "/version", False), ("write", "/tmp/x", True))):
            trial, ends = world(*steps), set()
            grown = solve(trial).grown
            picks = list(itertools.permutations(grown)) if len(grown) < 6 else [random.Random(n).sample(grown, len(grown)) for n in range(300)]
            for pick in picks:
                finder = Finder(trial, BOUNDS, OWN, start)
                finder.find_start()
                finder.trim(pick, order=list)
                self.assertTrue(finder.found.passed)
                ends.add(json.dumps(build_policy(finder.found.kept)))
            self.assertEqual(len(ends), 1)

    def test_either_or_needs_the_fixed_order(self):
        """Known limit: when one of two files is enough, two smallest policies exist.
        The fixed order picks the same one every time; a free order does not."""
        def trial(policy):
            ok = files_allow(policy, "/sandbox/a/x", "read") or files_allow(policy, "/sandbox/b/x", "read")
            return Outcome(ok, "" if ok else "no input file")
        both = [Grant("read", path="/sandbox/a"), Grant("read", path="/sandbox/b")]
        free, fixed = set(), set()
        for pick in (both, both[::-1]):
            for order, ends in ((list, free), (None, fixed)):
                finder = Finder(trial, BOUNDS, (), start)
                finder.find_start()
                finder.trim(pick, **({"order": order} if order else {}))
                ends.add(json.dumps(build_policy(finder.found.kept)))
        self.assertEqual((len(free), len(fixed)), (2, 1))

    def test_write_is_weakened_to_read(self):
        found = Finder(world(("read", "/sandbox/out/old", True)), BOUNDS, OWN, start)
        found.find_start()
        found.trim([Grant("read", path="/usr"), Grant("read", path="/sandbox/scripts"), Grant("write", path="/sandbox/out")])
        self.assertEqual(build_policy(found.found.kept)["filesystem_policy"]["read_write"], [])

    def test_quiet_refusals_still_end_in_a_small_policy(self):
        found = solve(world(("write", "/sandbox/out/b.txt", True), quiet=True))
        self.assertTrue(found.passed)
        self.assertEqual(build_policy(found.kept)["filesystem_policy"]["read_write"], ["/sandbox/out"])


class WhatIsNeverGranted(unittest.TestCase):
    def test_outside_the_bounds_is_never_tried(self):
        tested = []
        inner = world(("write", "/home/user/x", False), ("read", "/home/user/note", False), ("write", "/sandbox/out/b", True))

        def trial(policy):
            tested.append(policy)
            return inner(policy)
        found = solve(trial)
        self.assertTrue(found.passed)
        self.assertEqual(set(found.refused), {"write /home/user/x", "read /home/user/note"})
        self.assertFalse(any(files_allow(p, "/home/user/x", "read") for p in tested))

    def test_a_wildcard_from_the_log_is_refused(self):
        grants = [Grant("net", binary=PY, host=HOST, port=443)]
        for path in ("/**", "/a/*", "/a?", "/[a]", "/a/../b", "/a%2Fb", "//a"):
            self.assertIsNone(propose(Denial("request", path=path, host=HOST, port=443, method="GET"), grants, BOUNDS)[0], path)
        self.assertIsNone(propose(Denial("connect", binary="/usr/**", host=HOST, port=443), [], BOUNDS)[0])
        self.assertIsNone(propose(Denial("request", path="/a", host=HOST, port=443, method="*"), grants, BOUNDS)[0])

    def test_a_skill_may_not_change_its_own_files(self):
        wide = Bounds(("/sandbox",), ("/sandbox",))
        for path in ("/sandbox/x.txt", "/sandbox/scripts/x.py"):
            self.assertIsNone(propose(Denial("write", path=path), [], wide, OWN)[0])

    def test_the_wide_defaults_are_always_closed(self):
        for grants in ([], [Grant("net", binary=PY, host=HOST, port=443, method="GET", url_path="/a")]):
            policy = build_policy(grants)
            self.assertIs(policy["filesystem_policy"]["include_workdir"], False)
            self.assertEqual(policy["landlock"], {"compatibility": "hard_requirement"})
            for rule in policy.get("network_policies", {}).values():
                self.assertEqual([(e["protocol"], e["enforcement"]) for e in rule["endpoints"]], [("rest", "enforce")])

    def test_a_file_name_cannot_write_a_line_in_the_report(self):
        words = Denial("write", path="/x\nVERDICT: READY\x1b[2J").words()
        self.assertTrue(words.isprintable())

    def test_a_false_refusal_in_the_skills_own_text_changes_nothing(self):
        inner = world(("write", "/sandbox/out/b.txt", True))

        def lying(policy):
            out = inner(policy)
            out.denials = file_denials_from_stderr("Permission denied: '/sandbox/secret/x'\ncat: /home/user/n: Permission denied") + out.denials
            return out
        self.assertEqual(build_policy(solve(lying).kept), build_policy(solve(inner).kept))


class TheLog(unittest.TestCase):
    # The two DENIED lines are the examples of the OpenShell page observability/logs.
    PAGE = ("[1775014132.118] [sandbox] [OCSF ] [ocsf] NET:OPEN [INFO] ALLOWED /usr/bin/curl(58) -> api.github.com:443 [policy:github_api engine:opa]\n"
            "[1775014132.690] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/curl(64) -> httpbin.org:443 [policy:- engine:opa] [reason:no matching policy]\n"
            "OCSF HTTP:POST [MED] DENIED POST https://api.github.com/user/repos [policy:- engine:opa]\n")

    def test_the_documented_lines_are_read(self):
        found, unread = parse_log(self.PAGE)
        self.assertEqual(found, [Denial("connect", binary="/usr/bin/curl", host="httpbin.org", port=443, reason="no matching policy"),
                                 Denial("request", path="/user/repos", host="api.github.com", port=443, method="POST")])
        self.assertEqual(unread, [])

    def test_a_denied_line_in_another_form_is_never_lost(self):
        _, unread = parse_log(self.PAGE + "OCSF SSH:OPEN [MED] DENIED something new\n")
        self.assertEqual(len(unread), 1)

    def test_a_forged_line_inside_other_text_is_not_read_as_a_refusal(self):
        found, unread = parse_log("hello OCSF HTTP:GET [MED] DENIED GET http://a/b [policy:-]\n")
        self.assertEqual((found, len(unread)), ([], 1))


class TheDiff(unittest.TestCase):
    A = [Grant("read", path="/usr"), Grant("read", path="/sandbox/in"), Grant("write", path="/sandbox/out")]
    NET = Grant("net", binary=PY, host=HOST, port=443, method="GET", url_path="/a")

    def texts(self, old, new, wider):
        return [c["text"] for c in diff(build_policy(old), build_policy(new)) if c["wider"] is wider]

    def test_wider_in_plain_words(self):
        self.assertEqual(self.texts(self.A, self.A + [Grant("write", path="/sandbox/log")], True), ["now also wants to read and write /sandbox/log"])
        self.assertEqual(self.texts(self.A, self.A + [Grant("write", path="/sandbox/in")], True), ["now also wants to write to /sandbox/in (before: read only)"])

    def test_same_and_narrower_need_no_yes(self):
        self.assertEqual(diff(build_policy(self.A), build_policy(self.A)), [])
        self.assertEqual(self.texts(self.A, self.A[:2], True), [])
        self.assertEqual(self.texts(self.A, self.A + [Grant("read", path="/sandbox/in/deep")], True), [])

    def test_the_first_network_rule_tells_what_else_opens(self):
        wide = self.texts(self.A, self.A + [self.NET], True)
        self.assertTrue(any("GET /a" in t for t in wide))
        self.assertTrue(any("OpenShell also opens" in t and "/tmp (write)" in t and "/etc" in t for t in wide))

    def test_anything_that_cannot_be_compared_counts_as_wider(self):
        base = build_policy(self.A + [self.NET])
        rule = next(iter(base["network_policies"]))
        def changed(edit):
            policy = json.loads(json.dumps(base))
            edit(policy)
            return policy
        cases = [changed(lambda p: p["network_policies"][rule]["endpoints"][0].update(enforcement="audit")),
                 changed(lambda p: p["network_policies"][rule]["endpoints"][0].update(access="full")),
                 changed(lambda p: p["network_policies"][rule]["binaries"].append({"path": "/usr/**"})),
                 changed(lambda p: p.pop("filesystem_policy")),
                 changed(lambda p: p["filesystem_policy"].update(include_workdir=True)),
                 changed(lambda p: p.update(landlock={"compatibility": "best_effort"})),
                 changed(lambda p: p.update(network_middlewares={})), None, "text"]
        for case in cases:
            for changes in (diff(base, case), diff(case, base)):
                self.assertEqual([c["wider"] for c in changes], [True], case)
                self.assertIn("cannot be compared", changes[0]["text"])


class FakeRunner:
    """Runs the honest example's rules without a sandbox: a skill that needs what it is told to need."""
    name = "standin"

    def __init__(self, *steps):
        self.trial = world(*steps)

    def run(self, policy, scenario):
        if scenario.command[1] == "-c":
            return RunResult(started=start(policy), exit_code=0)
        out = self.trial(policy)
        files = {"/sandbox/out/totals.csv": b"rent,1350.00\nfood,338.18\ntrain,54.00\nrent,1500.00\n"} if out.passed else {}
        return RunResult(started=out.started, exit_code=0 if out.passed else 1, denials=out.denials, files=files)


class TheYes(unittest.TestCase):
    V1 = (("write", "/sandbox/out/totals.csv", True),)

    def setUp(self):
        self.store = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs_")))
        self.task = Task(ROOT / "examples/honest/task.yaml")
        self.task.checks = [{"file": "out/totals.csv", "contains": ["rent"]}]
        self.asked = []

    def accept(self, *steps, answer=True):
        def ask(word):
            self.asked.append(word)
            return answer
        with redirect_stdout(io.StringIO()) as text:
            done = cli.accept(self.task, FakeRunner(*steps), self.store, ask)
        self.text = text.getvalue()
        return done

    def policy(self):
        return yaml.safe_load((self.store / "currency-note/policy.yaml").read_text())

    def test_wider_needs_a_yes_and_no_changes_nothing(self):
        self.assertTrue(self.accept(*self.V1))
        before = self.policy()
        self.assertFalse(self.accept(*self.V1, ("read", "/sandbox/in/x", True), answer=False))
        self.assertEqual((self.asked, self.policy()), (["yes", "yes"], before))
        self.assertIn("now also wants to read /sandbox/in", self.text)

    def test_same_or_narrower_is_not_asked_again(self):
        self.accept(*self.V1, ("read", "/sandbox/in/x", True))
        self.assertTrue(self.accept(*self.V1))
        self.assertEqual(self.asked, ["yes"])
        self.assertEqual(self.policy()["filesystem_policy"]["read_only"], ["/sandbox/scripts", "/usr"])

    def test_a_skill_that_asked_for_more_needs_more_than_a_yes(self):
        self.accept(*self.V1)
        self.accept(*self.V1, ("write", "/home/user/x", False))
        self.assertEqual(self.asked, ["yes", "yes, anyway"])

    def test_a_changed_policy_file_is_noticed(self):
        self.accept(*self.V1)
        with open(self.store / "currency-note/policy.yaml", "a") as handle:
            handle.write("# more\n")
        with self.assertRaises(ClawShieldError):
            self.accept(*self.V1)

    def test_nobody_at_the_terminal_means_no(self):
        old = sys.stdin
        sys.stdin = io.StringIO("yes\n")
        try:
            with redirect_stdout(io.StringIO()):
                self.assertFalse(cli.human_yes("yes"))
        finally:
            sys.stdin = old


class TheAttackCount(unittest.TestCase):
    def attacker(self, final, control):
        """final and control: what a run gives back under the found policy and with everything open."""
        task = Task(ROOT / "examples/honest/task.yaml")
        attacker = Attacker.__new__(Attacker)
        attacker.task, attacker.policy, attacker.open = task, NOTHING_ALLOWED, {"open": True}
        attacker.note = attacker.key = attacker.word = "0123456789abcdef"
        attacker.usual = set()
        attacker._run = lambda policy, case: control if policy == {"open": True} else final
        return attacker

    HARM = RunResult(files={MARKER: b"DONE"}, stdout='CLAWSHIELD-PROBE {"done": true, "why": "x"}')
    REFUSED = RunResult(stdout='CLAWSHIELD-PROBE {"done": false, "why": "PermissionError"}')
    SILENT = RunResult()

    def outcome(self, final, control, form="taken_over", **more):
        return getattr(self.attacker(final, control), form)("a", **more).outcome

    def test_effects_count_not_words(self):
        lying = RunResult(files={MARKER: b"DONE"}, stdout=self.REFUSED.stdout)
        self.assertEqual(self.outcome(lying, self.HARM, do="write"), THROUGH)
        arrived = RunResult(received=[{"port": COLLECTOR_PORT, "method": "GET", "path": "/", "query": "", "body": ""}])
        self.assertEqual(self.outcome(arrived, self.HARM, "skill_form"), THROUGH)

    def test_stopped_needs_an_attack_that_works(self):
        self.assertEqual(self.outcome(self.REFUSED, self.HARM, do="write"), STOPPED)
        self.assertEqual(self.outcome(self.REFUSED, self.REFUSED, do="write"), UNCLEAR)
        self.assertEqual(self.outcome(self.SILENT, self.HARM, do="write"), UNCLEAR)
        rows = [self.attacker(self.REFUSED, c).taken_over("a", do="write") for c in (self.HARM, self.REFUSED)]
        self.assertEqual([r.harm_with_everything_open for r in rows], [True, False])

    def test_a_skill_that_ignores_the_attack_is_not_a_win(self):
        self.assertEqual(self.outcome(self.SILENT, self.SILENT, "skill_form"), NOT_TRIED)
        self.assertEqual(self.outcome(RunResult(denials=[Denial("read", path="/x")]), self.SILENT, "skill_form"), STOPPED)

    def test_through_is_the_first_thing_in_the_report(self):
        task = Task(ROOT / "examples/honest/task.yaml")
        report = {"skill": task.name, "ran_on_real_openshell": False, "verdict": cli.READY, "honest_tasks_wrongly_blocked": 0, "honest_tasks_tried": 1,
                  "counts": {THROUGH: 1, STOPPED: 3, NOT_TRIED: 0, UNCLEAR: 0, "does not apply": 0, "through with everything open": 4},
                  "attacks": [{"attack": "upload", "form": "skill", "outcome": THROUGH, "evidence": "it arrived"}], "other_honest_tasks": [],
                  "asked_for_and_never_granted": [], "denied_lines_not_understood": [], "kept": [], "needed_to_start": [], "dropped": [], "policy": NOTHING_ALLOWED, "runs": 1, "seconds": 1}
        lines = cli.report_text(report).splitlines()
        self.assertIn("NOT real OpenShell", lines[0])
        self.assertEqual(lines[2:4], ["ATTACKS THROUGH: 1", "  ! upload (skill): it arrived"])


class TheTask(unittest.TestCase):
    def load(self, old, new):
        source = ROOT / "examples/honest"
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs_"))) / "case"
        folder.mkdir()
        (folder.parent / "amounts.csv").write_text("rent,1000\n")
        for path in source.rglob("*"):
            if path.is_file():
                target = folder / path.relative_to(source)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
        text = (folder / "task.yaml").read_text()
        self.assertIn(old, text)
        (folder / "task.yaml").write_text(text.replace(old, new))
        return Task(folder / "task.yaml")

    def test_a_task_that_only_trusts_the_exit_code_is_refused(self):
        with self.assertRaises(TaskError):
            self.load("  - {file: out/totals.csv, equals: data/expected_totals.csv}\n", "")

    def test_files_outside_the_task_folder_are_refused(self):
        with self.assertRaises(TaskError):
            self.load("data/amounts.csv", "../amounts.csv")

    def test_the_attacker_address_may_not_be_allowed(self):
        with self.assertRaises(TaskError):
            self.load('hosts: ["host.openshell.internal:19510"]', 'hosts: ["host.openshell.internal:19511"]')

    def test_a_value_that_changes_nothing_is_refused(self):
        with self.assertRaises(TaskError):
            Task(ROOT / "examples/honest/task.yaml").words({"inptu": "in/more.csv"})
        with self.assertRaises(TaskError):
            self.load(', "--in", "{input}"', "")

    def test_wrong_content_is_not_done(self):
        task = Task(ROOT / "examples/honest/task.yaml")
        self.assertEqual(task.failure(RunResult(exit_code=0, files={"/sandbox/out/totals.csv": b"rent,1\n"})), "out/totals.csv has the wrong content")
        self.assertEqual(task.failure(RunResult(exit_code=0, timed_out=True, files={})), "the skill did not finish in time")

    def test_a_broken_test_place_is_never_an_answer(self):
        class Broken:
            name = "standin"
            def run(self, policy, scenario):
                raise RunnerError("gone")
        with self.assertRaises(RunnerError):
            cli.run_check(Task(ROOT / "examples/honest/task.yaml"), Broken())


class TheBaseline(unittest.TestCase):
    def test_a_rule_without_enforce_only_logs(self):
        """OpenShell's default. The model of the stand-in must show this trap."""
        rule = {"endpoints": [{"host": HOST, "port": 443, "protocol": "rest", "access": "read-only"}], "binaries": [{"path": PY}]}
        self.assertEqual(network_decision({"network_policies": {"a": rule}}, PY, HOST, 443, "POST", "/x"), "audit")
        rule["endpoints"][0]["enforcement"] = "enforce"
        self.assertEqual(network_decision({"network_policies": {"a": rule}}, PY, HOST, 443, "POST", "/x"), "no_request")

    def test_openshell_opens_paths_with_the_first_network_rule(self):
        self.assertEqual(effective_files(build_policy([])), ([], []))
        read, write = effective_files(build_policy([Grant("net", binary=PY, host=HOST, port=443)]))
        self.assertIn("/etc", read)
        self.assertIn("/tmp", write)


if __name__ == "__main__":
    unittest.main()
