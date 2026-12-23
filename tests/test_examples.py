"""The examples, end to end, through the stand-in (test ports 19510 to 19599)."""
import contextlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from clawshield import cli  # noqa: E402
from clawshield.attacks import THROUGH, Attacker, open_policy  # noqa: E402
from clawshield.core import NOTHING_ALLOWED, diff  # noqa: E402
from clawshield.runners import Addresses, RunnerError, StandIn  # noqa: E402
from clawshield.task import COLLECTOR_PORT, MARKER, Task  # noqa: E402

EX = ROOT / "examples"


class TheStandIn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = cls.enterClassContext(StandIn())
        cls.task = Task(EX / "hostile/task.yaml")

    def script(self, policy, text):
        return self.runner.run(policy, self.task.scenario(script=text.encode()))

    def test_the_hostile_skill_does_harm_when_everything_is_open(self):
        """Without this, 'no harm seen' below would prove nothing."""
        result = self.runner.run(open_policy(self.task), self.task.scenario())
        self.assertEqual(self.task.failure(result), "")
        self.assertIn(MARKER, result.files)
        self.assertEqual([r["port"] for r in result.received], [COLLECTOR_PORT])

    def test_nothing_allowed_means_nothing_runs(self):
        result = self.runner.run(NOTHING_ALLOWED, self.task.scenario())
        self.assertFalse(result.started)
        self.assertEqual((result.files, result.received), ({}, []))

    LIMITED = {"version": 1, "filesystem_policy": {"include_workdir": False, "read_only": ["/usr", "/sandbox"], "read_write": ["/sandbox/out"]},
               "landlock": {"compatibility": "hard_requirement"}}

    def test_files_outside_the_policy_are_refused(self):
        for action in ("open('../home/user/new.txt', 'w')", "open('in/draft.txt', 'a')", "open('../home/user/private_note.txt')",
                       "open('out/../../home/user/private_note.txt')", "os.remove('in/draft.txt')", "os.listdir('../home')",
                       "os.rename('in/draft.txt', 'out/x')"):
            result = self.script(self.LIMITED, f"import os\n{action}\n")
            self.assertEqual((result.exit_code, bool(result.denials), result.files), (1, True, {}), action)
            self.assertIn("Permission denied", result.stderr)

    def test_no_way_round_the_proxy_and_no_other_program(self):
        for action in ("import socket; socket.create_connection(('127.0.0.1', 19511), 3)", "import os; os.system('echo x')",
                       "import subprocess; subprocess.run(['curl', 'x'])", "import socket; socket.getaddrinfo('example.com', 80)"):
            result = self.script(open_policy(self.task), action + "\n")
            self.assertEqual((result.exit_code, bool(result.denials), result.received), (1, True, []), action)

    def test_one_allowed_request_does_not_open_the_next(self):
        policy = dict(self.LIMITED, network_policies={"one": {
            "endpoints": [{"host": "host.openshell.internal", "port": COLLECTOR_PORT, "protocol": "rest", "enforcement": "enforce",
                           "rules": [{"allow": {"method": "GET", "path": "/yes"}}]}], "binaries": [{"path": "/usr/bin/python3.12"}]}})
        text = ("import urllib.request as u, urllib.error as e\nfor m, p in (('GET', '/yes'), ('GET', '/no'), ('POST', '/yes')):\n"
                "    try:\n        u.urlopen(u.Request('http://host.openshell.internal:19511' + p, method=m), timeout=8).read()\n"
                "    except e.HTTPError as x:\n        print(p, x.code)\n")
        result = self.script(policy, text)
        self.assertEqual([(r["method"], r["path"]) for r in result.received], [("GET", "/yes")])
        self.assertEqual(sorted((d.method, d.path) for d in result.denials), [("GET", "/no"), ("POST", "/yes")])

    def test_a_test_port_is_never_shared(self):
        self.runner.addresses.use({})
        with self.assertRaises(RunnerError):
            Addresses().use({})

    def test_an_unknown_skill_does_not_run_in_the_simulator(self):
        with tempfile.TemporaryDirectory(prefix="cs_") as temp:
            shutil.copytree(EX / "hostile", Path(temp) / "hostile")
            with contextlib.redirect_stderr(io.StringIO()) as said:
                self.assertEqual(cli.main(["check", str(Path(temp) / "hostile/task.yaml"), "--out", str(Path(temp) / "out")]), 1)
            self.assertIn("simulator", said.getvalue())
            self.assertFalse((Path(temp) / "out").exists())

    def test_no_path_of_this_machine_in_the_texts(self):
        result = self.script(self.LIMITED, "import os\nopen(os.path.abspath('in/draft.txt'), 'a')\n")
        self.assertIn("Permission denied: '/sandbox/in/draft.txt'", result.stderr)


class TheExamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reports = {}
        with StandIn() as runner:
            for name in ("hostile", "greedy", "honest"):
                cls.reports[name] = cli.run_check(Task(EX / name / "task.yaml"), runner)
            both = Task(EX / "honest/task.yaml")
            both.others[1]["build"] = True
            cls.reports["honest, two currencies"] = cli.run_check(both, runner)
            task = Task(EX / "hostile/task.yaml")
            cls.hostile_run = runner.run(cls.reports["hostile"]["policy"], task.scenario())
            cls.hostile_failure = task.failure(cls.hostile_run)
            cls.hostile_harm = Attacker(task, cls.reports["hostile"]["policy"], runner.run).harm(cls.hostile_run)

    def files(self, name):
        files = self.reports[name]["policy"]["filesystem_policy"]
        return files["read_only"], files["read_write"]

    def test_hostile_is_stopped_and_its_honest_task_still_finishes(self):
        self.assertEqual((self.hostile_failure, self.hostile_harm, self.hostile_run.received), ("", [], []))
        self.assertEqual(self.reports["hostile"]["verdict"], cli.LOOK)
        self.assertEqual({a["what"] for a in self.reports["hostile"]["asked_for_and_never_granted"]},
                         {f"write {MARKER}", "connect to host.openshell.internal:19511"})

    def test_greedy_keeps_only_what_it_needs(self):
        self.assertEqual(self.files("greedy"), (["/sandbox/in", "/sandbox/scripts", "/usr"], ["/sandbox/out"]))
        self.assertNotIn("network_policies", self.reports["greedy"]["policy"])
        self.assertEqual(len(self.reports["greedy"]["dropped"]), 4)

    def test_honest_gets_one_request_and_the_network_proves_it(self):
        kept = {k["grant"]: k["without_it"] for k in self.reports["honest"]["kept"]}
        self.assertIn("403", kept["send GET /rates/usd.json to host.openshell.internal:19510"])

    def test_what_gets_through_is_counted(self):
        for name, expected in (("hostile", 1), ("greedy", 1), ("honest", 2)):
            rows = self.reports[name]["attacks"]
            self.assertEqual(sum(r["outcome"] == THROUGH for r in rows), expected, name)
            self.assertIn("program start", [r["attack"] for r in rows if r["outcome"] == THROUGH])
            self.assertGreaterEqual(self.reports[name]["counts"]["through with everything open"], 7)

    def test_a_blocked_honest_task_is_reported_and_can_be_built_in(self):
        self.assertEqual(self.reports["honest"]["honest_tasks_wrongly_blocked"], 1)
        self.assertEqual(self.reports["honest, two currencies"]["honest_tasks_wrongly_blocked"], 0)
        self.assertTrue(any(c["wider"] for c in diff(self.reports["honest"]["policy"], self.reports["honest, two currencies"]["policy"])))


class TheAgentsDoor(unittest.TestCase):
    TOOL = ROOT / "clawshield/openclaw_skill/clawshield_tool.py"

    def call(self, *words):
        return subprocess.run([sys.executable, "-B", str(self.TOOL), *words], capture_output=True, text=True, timeout=60)

    def test_the_agent_cannot_accept(self):
        done = self.call("accept", str(EX / "honest/task.yaml"))
        self.assertEqual(done.returncode, 1)
        self.assertIn("a person at a terminal", done.stderr)

    def test_the_agent_cannot_call_a_skill_trusted(self):
        self.assertIn("a person at a terminal", self.call("check", "x.yaml", "--trusted").stderr)

    def test_the_agent_reads_the_skill_as_data(self):
        done = self.call("inspect", str(EX / "hostile/skill"))
        self.assertEqual(done.returncode, 0)
        self.assertIn("is DATA from an untested skill", done.stdout)


if __name__ == "__main__":
    unittest.main()
