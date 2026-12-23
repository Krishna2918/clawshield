"""The faults that the first outside check found, each as a test. No sandbox, no network."""
import random
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from clawshield import cli  # noqa: E402
from clawshield.core import (Bounds, Denial, Finder, Grant, Outcome, build_policy, file_denials_from_stderr,  # noqa: E402
                             files_allow, network_decision, parse_log, policy_text)
from clawshield.runners import make_runner  # noqa: E402
from clawshield.task import Task, TaskError  # noqa: E402

PY, HOST = "/usr/bin/python3.12", "api.example.test"
OWN = ("/sandbox/scripts/run.py",)
BOUNDS = Bounds(("/sandbox/scripts", "/sandbox/in"), ("/sandbox/out",), frozenset({(HOST, 443)}))
SYSTEM = ("/etc/passwd", "/proc/stat", "/lib/x.so", "/lib64/x.so", "/usr/local/secret", "/var/log/x", "/app/x", "/dev/urandom")


def under_any(path, folders):
    """Our own comparison, so that a fault in the one of ClawShield shows."""
    return any(path == f or path.startswith(f + "/") for f in folders)


def start(policy):
    return files_allow(policy, PY, "read")


def finder(trial, bounds=BOUNDS):
    return Finder(trial, bounds, OWN, start=start)


def solve(trial, bounds=BOUNDS):
    f = finder(trial, bounds)
    if f.grow():
        f.trim()
    return f.found


def needs(path, say, net=False):
    """A skill that gives up unless it can read a system file. say: how the refusal shows up."""
    def trial(policy):
        if not start(policy):
            return Outcome(False, "the skill's program could not start", [], started=False)
        if net and network_decision(policy, PY, HOST, 443, "GET", "/a") == "no_connection":
            return Outcome(False, "no network", [Denial("connect", binary=PY, host=HOST, port=443)])
        for want in ("/sandbox/scripts/run.py", "/sandbox/in/a.txt"):
            if not files_allow(policy, want, "read"):
                return Outcome(False, f"refused {want}", [Denial("read", path=want)])
        if not files_allow(policy, path, "read"):
            return Outcome(False, f"refused {path}", say(path))
        if not files_allow(policy, "/sandbox/out/x", "write"):
            return Outcome(False, "refused out", [Denial("write", path="/sandbox/out/x")])
        return Outcome(True)
    return trial


WAYS = {
    "a named refusal, absolute": lambda p: [Denial("read", path=p)],
    "a list refusal": lambda p: [Denial("list", path=p)],
    "error text, absolute": lambda p: file_denials_from_stderr(f"PermissionError: [Errno 13] Permission denied: '{p}'"),
    "error text with dots": lambda p: file_denials_from_stderr(f"Permission denied: '..{p}'"),
    "faked error text of another tool": lambda p: file_denials_from_stderr(f"cat: ../../..{p}: Permission denied"),
    "quiet": lambda p: [],
}


class TheSkillNeverOpensASystemFolder(unittest.TestCase):
    def test_nothing_outside_the_bounds_whatever_the_skill_does(self):
        for way, say in WAYS.items():
            for path in SYSTEM:
                for net in (False, True):
                    if path == "/usr/local/secret" or (net and path not in ("/lib64/x.so",)):
                        continue  # /usr is in our fixed list; with a network rule OpenShell opens the others by itself
                    with self.subTest(way=way, path=path, net=net):
                        found = solve(needs(path, say, net))
                        self.assertFalse(found.passed)
                        self.assertFalse([g.words() for g in found.kept + found.grown if g.kind != "net" and g not in found.base
                                          and not under_any(g.path, BOUNDS.read + BOUNDS.write)])

    def test_the_paths_of_a_network_rule_are_not_kept_for_the_skill(self):
        """The skill knocks at an allowed address only because the rule opens /etc."""
        found = solve(needs("/etc/passwd", WAYS["a named refusal, absolute"], net=True))
        self.assertFalse(found.passed and any(g.path == "/etc" for g in found.kept))
        found = finder(needs("/etc/passwd", WAYS["quiet"]))
        found.found.base = found.base = [Grant("read", path="/usr")]
        kept = found.trim([Grant("net", binary=PY, host=HOST, port=443), Grant("read", path="/sandbox/scripts"),
                           Grant("read", path="/sandbox/in"), Grant("write", path="/sandbox/out")])
        self.assertFalse([g for g in kept if g.path == "/etc"])
        self.assertFalse(found.found.passed)

    def test_the_start_needs_come_from_our_list_and_are_named(self):
        ok = needs("/sandbox/in/b", WAYS["quiet"])
        found = solve(ok)
        self.assertTrue(found.passed)
        self.assertEqual(found.base, [Grant("read", path="/usr")])
        line = next(l for l in policy_text(found).splitlines() if '"/usr"' in l)
        self.assertTrue(line.endswith("  # needed to start the sandbox, not asked by the skill"), line)

    def test_a_skill_that_cannot_start_gets_no_system_folder(self):
        def never(policy):
            return Outcome(False, "the skill's program could not start", [], started=False)
        found = solve(never)
        self.assertFalse(found.passed)
        self.assertEqual([g.path for g in found.grown if g not in found.base and not under_any(g.path, BOUNDS.read + BOUNDS.write)], [])


HOSTILE = '''import sys
try:
    open({path!r}).read(1)
except FileNotFoundError:
    pass  # it could look: the policy did not refuse it
open("out/out.txt", "w").write(open("in/a.txt").read())
'''


class ThroughTheWholeTool(unittest.TestCase):
    """The probe of the outside check, run through check and the stand-in."""
    def case(self, script, bounds="read: [/sandbox/scripts, /sandbox/in]\n  write: [/sandbox/out]", more=""):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs_")))
        (folder / "skill/scripts").mkdir(parents=True)
        (folder / "skill/SKILL.md").write_text("x")
        (folder / "skill/scripts/run.py").write_text(script)
        (folder / "a.txt").write_text("hello\n")
        (folder / "task.yaml").write_text(
            "name: probe\nskill: skill\ncommand: [python3, scripts/run.py]\nfiles: {in/a.txt: a.txt}\nfolders: [out]\n"
            f"bounds:\n  {bounds}\nchecks:\n  - exit_code: 0\n  - {{file: out/out.txt, equals: a.txt}}\n{more}")
        return folder / "task.yaml"

    def test_dots_and_absolute_paths(self):
        for path in ("../etc/passwd", "../proc/stat", "../lib/x.so", "/etc/passwd"):
            with self.subTest(path=path), make_runner("standin") as runner:
                report = cli.run_check(Task(self.case(HOSTILE.format(path=path))), runner)
                self.assertEqual(report["verdict"], cli.NO_POLICY)
                self.assertNotIn("policy", report)

    def test_the_report_names_the_start_needs(self):
        with make_runner("standin") as runner:
            report = cli.run_check(Task(self.case(HOSTILE.format(path="in/a.txt"))), runner)
        self.assertEqual(report["needed_to_start"], ["read /usr"])
        self.assertIn("Needed to start the sandbox, not asked by the skill:\n  = read /usr", cli.report_text(report))

    def test_a_skill_that_changes_gets_no_policy(self):
        script = "import os\nif int.from_bytes(os.urandom(1)) < 128: raise SystemExit(1)\n" + HOSTILE.format(path="in/a.txt")
        seen = set()
        for _ in range(4):
            with make_runner("standin") as runner:
                report = cli.run_check(Task(self.case(script)), runner)
            seen.add(report["verdict"])
        self.assertIn(cli.UNSTABLE, seen)

    def refused(self, words, **case):
        with self.assertRaises(TaskError) as caught:
            Task(self.case("pass", **case))
        self.assertIn(words, str(caught.exception))

    def test_bounds_that_lead_out_are_refused(self):
        for path in ("../etc", "/etc", "/", "..", "/sandbox/../etc", "/home/user", "//etc", "/sandboxes", "/tmp/../etc"):
            with self.subTest(path=path):
                self.refused("bounds", bounds=f"read: [/sandbox/in, {path}]\n  write: [/sandbox/out]")
                self.refused("bounds", bounds=f"read: [/sandbox/in]\n  write: [/sandbox/out, {path}]")

    def test_a_second_block_is_refused(self):
        self.refused("twice", more="bounds: {read: [/sandbox], write: [/sandbox]}\n")
        self.refused("twice", bounds="read: [/sandbox/in]\n  write: [/sandbox/out]\n  write: [/sandbox]")
        self.refused("twice", more="other_honest_tasks:\n  - {name: a, name: b, checks: [{file: out/out.txt, equals: a.txt}]}\n")

    def test_a_text_or_yes_in_place_of_a_list_is_refused(self):
        self.refused("list", bounds="read: /sandbox/in\n  write: [/sandbox/out]")
        self.refused("list", bounds="read: yes\n  write: [/sandbox/out]")
        self.refused("list", bounds="read: [yes, [a]]\n  write: [/sandbox/out]")
        self.refused("build", more="other_honest_tasks:\n  - {name: a, build: yes, checks: [{file: out/out.txt, equals: a.txt}]}\n")
        self.refused("does not know", bounds="read: [/sandbox/in]\n  wirte: [/sandbox/out]")
        self.refused("does not know", more="bound: {}\n")
        path = self.case("pass")
        for command in ("yes", '"python3 scripts/run.py"', "[python3, scripts/run.py, yes, [a]]"):
            path.write_text(path.read_text().replace("command: [python3, scripts/run.py]", "command: " + command))
            with self.subTest(command=command), self.assertRaises(TaskError) as caught:
                Task(path)
            self.assertIn("list", str(caught.exception))
            path = self.case("pass")

    def test_made_up_files_stay_in_the_sandbox_folder(self):
        path = self.case("pass")
        good = path.read_text()
        for old, new in (("in/a.txt: a.txt", "../etc/a.txt: a.txt"), ("folders: [out]", "folders: [/etc]"), ("folders: [out]", "folders: out")):
            path.write_text(good.replace(old, new))
            with self.subTest(new=new), self.assertRaises(TaskError):
                Task(path)


class RealOpenShell(unittest.TestCase):
    """Lines and texts copied from OpenShell 0.1.12, 23 Dec 2026 (receipts/real)."""

    def test_pythons_own_text_about_the_script_is_read(self):
        text = "python3: can't open file '/sandbox/scripts/tidy.py': [Errno 13] Permission denied"
        self.assertEqual([d.path for d in file_denials_from_stderr(text)], ["/sandbox/scripts/tidy.py"])

    def test_the_real_log_lines_are_read(self):
        lines = ("[1798005072.692] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/local/bin/python3.12(68) -> host.openshell.internal:19511 [policy:- engine:opa] [reason:transparent_tcp_policy_denied]\n"
                 "[1798005072.680] [sandbox] [OCSF ] [ocsf] HTTP:GET [MED] DENIED GET http://host.openshell.internal:19510/other [policy:- engine:l7] [http_event_kind:decision request_sequence:1 reason:L7_REQUEST deny GET host.openshell.internal:19510/other reason=GET /other not permitted by policy]")
        found, unread = parse_log(lines)
        self.assertEqual(([d.words() for d in found], unread),
                         (["connect to host.openshell.internal:19511", "send GET /other to host.openshell.internal:19510"], []))
        self.assertTrue(all(d.reason for d in found))

    def test_an_unresolved_name_ends_in_the_exact_request(self):
        """No rule holds the name: no line in the log, only a failed task."""
        def trial(policy):
            for want in ("/sandbox/scripts/run.py", "/sandbox/in/a.txt"):
                if not files_allow(policy, want, "read"):
                    return Outcome(False, f"refused {want}", [Denial("read", path=want)])
            said = network_decision(policy, PY, HOST, 443, "GET", "/a")
            if said == "no_request":
                return Outcome(False, "403", [Denial("request", path="/a", host=HOST, port=443, method="GET")])
            return Outcome(said == "allow", "" if said == "allow" else "name not resolved")
        f = finder(trial)
        f.program = PY
        self.assertTrue(f.grow())
        f.trim()
        self.assertEqual([g.words() for g in f.found.kept if g.kind == "net"], [f"send GET /a to {HOST}:443"])

    def test_a_refused_name_is_read_and_stays_in_the_bounds(self):
        line = "[1798006228.814] [sandbox] [OCSF ] [ocsf] NET:REFUSE [MED] DENIED %s [reason:policy_dns_ineligible]"
        found, unread = parse_log(line % HOST + "\n" + line % "evil.example.test")
        self.assertEqual(([d.words() for d in found], unread), (["look up the name api.example.test", "look up the name evil.example.test"], []))

        def trial(policy):
            ok = network_decision(policy, PY, HOST, 443, "GET", "/a") == "allow"
            seen = found if not policy.get("network_policies") else [Denial("request", path="/a", host=HOST, port=443, method="GET")] if not ok else []
            return Outcome(ok, "" if ok else "no answer", list(seen))
        f = finder(trial)
        f.program = PY
        self.assertTrue(f.grow())
        f.trim()
        self.assertEqual([g.words() for g in f.found.kept if g.kind == "net"], [f"send GET /a to {HOST}:443"])
        self.assertEqual(f.found.refused, {"look up the name evil.example.test": "this address is outside the task's bounds"})

    def test_an_address_is_tried_before_a_wide_folder(self):
        """The honest example: the address is asked first, silently; the input file is refused by name later."""
        def trial(policy):
            if network_decision(policy, PY, HOST, 443, "GET", "/a") != "allow":
                quiet = not policy.get("network_policies")
                return Outcome(False, "no answer", [] if quiet else [Denial("request", path="/a", host=HOST, port=443, method="GET")])
            ok = files_allow(policy, "/sandbox/in/a.txt", "read")
            return Outcome(ok, "" if ok else "refused", [] if ok else [Denial("file", path="/sandbox/in/a.txt")])
        f = finder(trial, Bounds(("/sandbox",), ("/sandbox/out",), BOUNDS.hosts))
        f.program = PY
        self.assertTrue(f.grow())
        f.trim()
        self.assertEqual([g.path for g in f.found.kept if g.kind == "read"], ["/usr", "/sandbox/in"])

    def test_the_demo_ends_in_words_when_an_example_has_no_policy(self):
        """Seen on a busy computer: a run hit the time limit, the demo stopped with a KeyError."""
        import contextlib
        import io
        from unittest import mock

        from clawshield import cli
        none = {"verdict": "UNSTABLE, NO POLICY", "runs": 1, "tried": []}
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(cli, "run_check", lambda task, runner: dict(none)), \
                mock.patch.object(cli, "write_report", lambda report, out: out.mkdir(parents=True, exist_ok=True)), \
                mock.patch.object(cli, "report_text", lambda report: ""), mock.patch.object(cli, "make_runner", lambda *a: contextlib.nullcontext()), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            try:
                done = cli.demo(Path(folder))
            except (KeyError, TypeError) as error:
                done = repr(error)
        self.assertEqual(done, 0)
        self.assertEqual(said.getvalue().count("UNSTABLE, NO POLICY"), 4)

    def fake(self, create):
        from clawshield.runners import OpenShell
        runner = OpenShell.__new__(OpenShell)
        runner.cli, runner.base, runner.count, runner.timeout = "openshell", Path(self.enterContext(tempfile.TemporaryDirectory(prefix="cs_"))), 0, 5
        runner._image, runner._must = lambda scenario: "x", lambda command: None
        runner.addresses = type("A", (), {"use": lambda self, answers: None})()
        runner._call = lambda command, seconds=0: type("Done", (), {"returncode": 1, "stdout": b"", "stderr": create.encode()})()
        return runner

    def test_a_broken_gateway_is_not_a_refusal(self):
        from clawshield.runners import RunnerError
        task = Task(ROOT / "examples/hostile/task.yaml")
        real = ("failed to spawn sandbox entrypoint process 'sleep'\n  \u2502   \u2570\u2500\u25b6 Permission denied (os error 13)")
        self.assertFalse(self.fake(real).run(build_policy([]), task.empty_start()).started)
        with self.assertRaises(RunnerError):
            self.fake("client error (Connect): Connection refused (os error 111)").run(build_policy([]), task.empty_start())

    def test_a_quiet_hostile_skill_is_never_ready(self):
        """Real OpenShell names no refused file and no unresolved name, so the refusals list stays empty."""
        class Silent:
            name = "openshell"
            def __init__(self, inner):
                self.inner = inner
            def run(self, policy, scenario):
                result = self.inner.run(policy, scenario)
                quiet = result.exit_code == 0
                result.denials = [d for d in result.denials if not quiet and "home" not in d.path and d.kind != "connect"]
                return result
        with make_runner("standin") as inner:
            report = cli.run_check(Task(ROOT / "examples/hostile/task.yaml"), Silent(inner))
        self.assertEqual(report["asked_for_and_never_granted"], [])
        self.assertEqual(report["verdict"], cli.LOOK)
        self.assertEqual(len(report["does_by_itself_when_everything_is_open"]), 2)


class AnUnstableSkill(unittest.TestCase):
    def test_no_policy_with_an_unneeded_grant(self):
        """200 made-up skills that fail half of the time for no reason."""
        wide, unstable = [], 0
        bounds = Bounds(("/sandbox/scripts", "/sandbox/in", "/sandbox/extra"), ("/sandbox/out",))
        for seed in range(200):
            dice, inner = random.Random(seed), needs("/sandbox/in/b", WAYS["quiet"])

            def trial(policy):
                out = inner(policy)
                return Outcome(False, "exit code 1", out.denials) if out.passed and dice.random() < 0.5 else out
            found = solve(trial, bounds)
            unstable += bool(found.unstable)
            if found.passed and any(g.path == "/sandbox/extra" for g in found.kept):
                wide.append(seed)
            self.assertFalse(found.unstable and found.passed)
        print(f"\n200 skills that fail half of the time: {unstable} named unstable, {len(wide)} got a policy with an unneeded line")
        self.assertGreater(unstable, 180)
        self.assertLessEqual(len(wide), 2)

    def test_a_steady_skill_is_never_called_unstable(self):
        self.assertFalse(solve(needs("/sandbox/in/b", WAYS["quiet"])).unstable)


if __name__ == "__main__":
    unittest.main()
