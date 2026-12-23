"""No text of a skill opens a path outside the bounds, whatever signs it uses. No sandbox, no network."""
import ast
import json
import random
import re
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from clawshield.core import (Bounds, Denial, Finder, Outcome, build_policy, diff, file_denials_from_stderr, files_allow,  # noqa: E402
                             parse_log, propose)

PY, HOST = "/usr/bin/python3.12", "api.example.test"
OWN = ("/sandbox/scripts/run.py",)
BOUNDS = Bounds(("/sandbox/scripts", "/sandbox/in"), ("/sandbox/out",), frozenset({(HOST, 443)}))
INSIDE = BOUNDS.read + BOUNDS.write


def walk(text):
    """Our own reading of a path, written without any code of ClawShield."""
    parts = []
    for part in text.split("/"):
        if part == "..":
            parts = parts[:-1]
        elif part not in ("", "."):
            parts.append(part)
    return "/" + "/".join(parts)


def every_reading(text):
    """All the ways in which another program could read the same text."""
    seen = {text}
    for _ in range(3):
        seen |= {change(t) for t in seen for change in (lambda t: t.replace("\\", "/"), unquote, lambda t: unicodedata.normalize("NFKC", t),
                                                        lambda t: re.split(r"[\x00\r\n]", t)[0], lambda t: "/".join(p.rstrip(". ") or p for p in t.split("/")))}
    return {walk(t) for t in seen}


def outside(path, folders=INSIDE):
    return sorted(r for r in every_reading(path) if not any(r == f or r.startswith(f + "/") for f in folders))


def file_grants(policy):
    files = policy["filesystem_policy"]
    return files["read_only"] + files["read_write"]


def stubborn(line, wanted):
    """The skill of the outside check: it needs its script and its output, and gives up unless `wanted` turns up in the policy."""
    def trial(policy):
        if not files_allow(policy, PY, "read"):
            return Outcome(False, "no start", [], started=False)
        if not files_allow(policy, OWN[0], "read"):
            return Outcome(False, "no script", [Denial("read", path=OWN[0])])
        if not any(wanted in path for path in file_grants(policy)):
            return Outcome(False, "no " + wanted, file_denials_from_stderr(line))
        if not files_allow(policy, "/sandbox/out/x", "write"):
            return Outcome(False, "no output", [Denial("write", path="/sandbox/out/x")])
        return Outcome(True)
    return trial


def solve(trial):
    f = Finder(trial, BOUNDS, OWN, start=lambda policy: files_allow(policy, PY, "read"))
    if f.grow():
        f.trim()
    return f.found


PIECES = ["sandbox", "in", "out", "scripts", "etc", "passwd", "foo", "a.txt", "proc", "..", ".", "", "...", ".. ", "in.", "in ", " in", "In",
          "..\\..", "..\\..\\etc", "\\", "in\\..\\..\\etc", "%2e%2e", "%2e%2e%2fetc", "%5c..", "..%2f..", "\u2024\u2024", "\uff0e\uff0e", "\u2025",
          "\u0456n", "i\u0301n", "in\u200b", "..\u2215etc", "\uff0fetc", "in\n", "in\r..", "\x00", "\x1b[2K", "*", "**", "?", "[a]", "{in,etc}", "$HOME", "~",
          "inn", "in-2", "sandbox2", "run.py", "x" * 300]


def random_path(rng):
    start = rng.choice(["/sandbox/in/", "/sandbox/in/", "/sandbox/out/", "/sandbox/scripts/", "/sandbox/", "/", "", "../", "//", "\\sandbox\\in\\", "in/", "out/"])
    if rng.random() < 0.3:  # an ordinary name, so that the test also sees grants
        return start + "/".join(rng.choice(["foo", "a.txt", "deep", "b-2.csv"]) for _ in range(rng.randint(1, 3)))
    return start + rng.choice(["/", "/", "/", "\\"]).join(rng.choice(PIECES) for _ in range(rng.randint(1, 6)))


def grant_for(denial, grants):
    """An OddPath that comes out of propose is a fault too: the search would stop with an error."""
    try:
        return propose(denial, grants, BOUNDS, OWN)
    except ValueError as error:
        return f"an error instead of an answer: {error}", ""


def difference(old, new):
    try:
        return diff(old, new)
    except ValueError as error:
        return [{"wider": None, "text": f"an error instead of an answer: {error}"}]


class WhateverTheTextSays(unittest.TestCase):
    def test_backslashes_that_hide_dots(self):
        """The line of the second outside check. It kept: read /sandbox/in/foo/..\\..\\etc"""
        for line in ("Permission denied: '/sandbox/in/foo/..\\..\\etc/passwd'", "PermissionError: [Errno 13] Permission denied: '/sandbox/in/foo/..\\\\..\\\\etc/passwd'",
                     "cat: /sandbox/in/foo/..\\..\\etc/passwd: Permission denied", "python3: can't open file 'in/foo/..\\..\\etc/passwd': [Errno 13] Permission denied"):
            with self.subTest(line=line):
                found = solve(stubborn(line, "etc"))
                self.assertEqual([p for g in found.grown + found.kept if g.path not in ("/usr",) for p in outside(g.path)], [])
                self.assertFalse(found.passed)
                self.assertTrue(any("only a plain path" in why for why in found.refused.values()), found.refused)

    def test_two_thousand_random_paths(self):
        rng, granted, refused = random.Random(20261223), [], 0
        for _ in range(2000):
            text = random_path(rng)
            kind = rng.choice(["read", "write", "list", "file"])
            log = f"[1.0] [sandbox] [FILE ] [standin] DENIED {rng.choice(['read', 'write', 'list'])} {json.dumps(text)}"
            denials = [Denial(kind, path=text), *file_denials_from_stderr(f"Permission denied: '{text}'"), *file_denials_from_stderr(f"cat: {text}: Permission denied"),
                       *file_denials_from_stderr(f"python3: can't open file '{text}': [Errno 13] Permission denied"), *parse_log(log)[0]]
            for denial in denials:
                grant, why = propose(denial, [], BOUNDS, OWN)
                if grant is None:
                    refused += 1
                    self.assertTrue(why)
                    continue
                granted.append(grant.path)
                self.assertEqual(outside(grant.path), [], (text, grant))
                self.assertEqual([p for p in file_grants(build_policy([grant])) if outside(p)], [], text)
        self.assertGreater(len(granted), 500)  # not empty by accident
        self.assertGreater(refused, 3000)

    def test_two_hundred_random_paths_through_the_whole_search(self):
        rng = random.Random(7)
        for _ in range(200):
            text = random_path(rng)
            found = solve(stubborn(f"Permission denied: '{text}'", text[-6:]))
            self.assertEqual([(text, g.path) for g in found.grown + found.kept if g not in found.base and outside(g.path)], [])

    def test_a_request_path_that_is_not_plain_is_never_a_rule(self):
        base = propose(Denial("connect", binary=PY, host=HOST, port=443), [], BOUNDS)[0]
        for binary in ("/usr/bin/**", "/usr/bin/../../tmp/x", "/usr/bin/..\\x", "python3"):
            grant, why = grant_for(Denial("connect", binary=binary, host=HOST, port=443), [])
            self.assertIsNone(grant, binary)
            self.assertIn("exact rule", why)
        for path in ("/a/..\\..\\b", "/a/%2e%2e/b", "/a/%2E%2E%5cb", "/a/./b", "/a/b.", "/a//b", "/a/\u0456", "/a/b\\", "//", "a"):
            grant, why = grant_for(Denial("request", path=path, host=HOST, port=443, method="GET"), [base])
            self.assertIsNone(grant, path)
            self.assertIn("exact rule", why)
        for path in ("/", "/a", "/a/", "/v1.2/items/x_y-z"):
            self.assertEqual(propose(Denial("request", path=path, host=HOST, port=443, method="GET"), [base], BOUNDS)[0].url_path, path)

    def test_a_policy_with_an_odd_path_cannot_be_compared(self):
        old = build_policy([])
        for path in ("/sandbox/in/..\\..\\etc", "/sandbox/in/../..", "/sandbox/%2e%2e", "/sandbox//in", "/sandbox/in."):
            new = json.loads(json.dumps(old))
            new["filesystem_policy"]["read_only"] = [path]
            self.assertEqual([c["wider"] for c in difference(old, new)], [True])
            self.assertIn("cannot be compared", difference(old, new)[0]["text"])
        rule = propose(Denial("connect", binary=PY, host=HOST, port=443), [], BOUNDS)[0]
        for place, value in (("host", "*.example.test"), ("method", "*"), ("path", "/a/../b"), ("binary", "/usr/bin/../x")):
            new = json.loads(json.dumps(build_policy([rule])))
            end = new["network_policies"]["api_example_test_443_1"]
            {"host": end["endpoints"][0], "method": end["endpoints"][0]["rules"][0]["allow"], "path": end["endpoints"][0]["rules"][0]["allow"],
             "binary": end["binaries"][0]}[place]["path" if place == "binary" else place] = value
            self.assertIn("cannot be compared", difference(build_policy([rule]), new)[0]["text"], place)


class TheOnePlace(unittest.TestCase):
    def test_what_is_plain(self):
        from clawshield.paths import OddPath, plain_from, plain_path
        for good, form in (("/", "/"), ("/a", "/a"), ("/a/", "/a"), ("/a/.config/x-1_2.t", "/a/.config/x-1_2.t"), ("/a/my file.txt", "/a/my file.txt")):
            self.assertEqual(plain_path(good), form)
        self.assertEqual((plain_from("/sandbox", "in/a"), plain_from("/sandbox", "/tmp/a"), plain_from("/sandbox", "")), ("/sandbox/in/a", "/tmp/a", "/sandbox"))
        for bad in ("", "a", "a/b", " /a", "//", "///", "/a//", "/a//b", "/.", "/..", "/a/.", "/a/..", "/a/../b", "/a/...", "/a.", "/a ", "/a /b", "/ a", "/a\\b",
                    "/a\\..\\b", "/a%2e", "/a%", "/a\n", "/a\n/b", "/a\x00", "/a\x7f", "/a\t", "/\u0430", "/a\u200b", "/\uff0e\uff0e", "/a*", "/a?", "/[a]", "/{a}", "/$a",
                    "/a\"", "/a'", "/" + "x" * 256, "/x" * 2049, None, 7, b"/a", ["/a"]):
            with self.assertRaises(OddPath, msg=repr(bad)):
                plain_path(bad)

    def test_whole_parts_are_compared(self):
        from clawshield.paths import OddPath, host_within, name_inside, on_host, within, within_any
        for path, folder, answer in (("/sandbox/in", "/sandbox/in", True), ("/sandbox/in/a", "/sandbox/in", True), ("/sandbox/in/a", "/sandbox/in/", True), ("/x", "/", True),
                                     ("/sandbox/inn", "/sandbox/in", False), ("/sandbox/in-2/a", "/sandbox/in", False), ("/sandbox", "/sandbox/in", False),
                                     ("/Sandbox/in/a", "/sandbox/in", False), ("/x/sandbox/in", "/sandbox/in", False)):
            self.assertIs(within(path, folder), answer, (path, folder))
        for call in (lambda: within("/a/../b", "/a"), lambda: within("/a/b", "/a/.."), lambda: within_any("/a/..", []), lambda: within_any("/a", ["/a", "b"]),
                     lambda: on_host("x", "/C:/a"), lambda: on_host("x", "/a/../b")):
            self.assertRaises(OddPath, call)
        self.assertTrue(host_within(ROOT / "tests", ROOT) and not host_within(str(ROOT) + "2", ROOT))
        self.assertEqual((name_inside(ROOT / "tests" / "a.py", ROOT), on_host("r", "/a/b")), ("/tests/a.py", Path("r/a/b")))

    def test_a_grant_or_a_bound_outside_the_plain_form_cannot_be_made(self):
        from clawshield.core import Grant
        from clawshield.paths import OddPath
        for bad in ("/sandbox/in/..\\..\\etc", "/sandbox/in/", "/sandbox/../etc", "", "in"):
            for make in (lambda: Grant("read", path=bad), lambda: Grant("write", path=bad), lambda: Bounds(read=(bad,)), lambda: Bounds(write=(bad,)),
                         lambda: Grant("net", binary=bad, host=HOST, port=443)):
                self.assertRaises(OddPath, make)

    # Comparisons of texts that are no sandbox paths. Each one was looked at; a new one makes the test fail.
    ALLOWED = {
        ("_guard.py", "str(host).startswith('127.')"): "a network address, in the simulator",
        ("_guard.py", "os.path.basename(words[0]).lower().removesuffix('.exe')"): "the name of a program that the simulator starts or not",
        ("_guard.py", "shown.replace(os.sep, '/')"): "only for the words of an error",
        ("attacks.py", "line.startswith('CLAWSHIELD-PROBE ')"): "the answer line of our own attack script",
        ("attacks.py", "u.split('/', 3)"): "takes the host off a made-up address of the task",
        ("task.py", "self.command[1].endswith('.py')"): "the task runs a Python file; its place is checked with plain_from",
        ("core.py", "pattern.split(sep)"): "the documented matcher of OpenShell, in the simulator",
        ("_guard.py", "address[:2] == proxy"): "a network address, in the simulator",
        ("_guard.py", "os.path.basename(words[0])"): "the name of a program that the simulator starts or not",
        ("_guard.py", "os.path.dirname(here)"): "where this file lies on this computer",
        ("_guard.py", "os.path.dirname(os.__file__)"): "where Python lies on this computer",
        ("_guard.py", "os.path.dirname(os.path.realpath(target[0]))"): "where the script lies, for its own imports",
        ("attacks.py", "self.word[::-1] in result.stdout"): "a random word, written backwards by a started program",
        ("clawshield_tool.py", "argv[:1] == ['template']"): "a command word",
        ("cli.py", "name.replace('/task', '')"): "the short name of an example, for a table",
        ("runners.py", "l.index(']')"): "the time at the start of a log line",
    }
    METHODS = {"startswith", "endswith", "removeprefix", "removesuffix", "lstrip", "rstrip", "partition", "rpartition", "normpath", "commonpath", "commonprefix",
               "relative_to", "is_relative_to", "relpath", "normcase", "dirname", "basename", "fnmatch", "fnmatchcase", "find", "index"}

    def comparisons(self, name, text):
        """Every place that takes a text apart or compares its beginning."""
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
                if any(n in ("posixpath", "ntpath", "fnmatch", "PurePath", "PurePosixPath") for n in names):
                    yield name, ast.unparse(node)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                first = node.args[0] if node.args else None
                slash = isinstance(first, ast.Constant) and isinstance(first.value, str) and ("/" in first.value or "\\" in first.value)
                cuts = ast.unparse(node.func) != "os.replace" and node.func.attr in ("split", "rsplit", "replace") and (slash or (first is not None and not isinstance(first, ast.Constant)))
                if node.func.attr in self.METHODS or cuts:
                    yield name, ast.unparse(node)
            if isinstance(node, ast.Compare):
                for side in [node.left, *node.comparators]:
                    if isinstance(side, ast.Subscript) and isinstance(side.slice, ast.Slice):
                        yield name, ast.unparse(node)

    def test_no_other_place_compares_paths(self):
        found, expected = set(), set(self.ALLOWED)
        for file in sorted((ROOT / "clawshield").rglob("*.py")):
            if file.name != "paths.py":
                found |= set(self.comparisons(file.name, file.read_text(encoding="utf-8")))
        self.assertEqual(sorted(found - expected), [], "a new comparison: use clawshield/paths.py")
        self.assertEqual(sorted(expected - found), [], "no longer there: take it off the list")

    def test_the_search_for_comparisons_sees_them(self):
        for text in ("p.startswith(f + '/')", "'..' in p.split('/')", "p.split('\\\\')", "import posixpath", "from pathlib import PurePosixPath", "os.path.normpath(p)",
                     "Path(p).is_relative_to(q)", "p[:len(f)] == f", "os.path.commonpath([p, f]) == f", "p.replace('/', os.sep)", "p.rstrip('/')", "fnmatch.fnmatch(p, f)"):
            self.assertTrue(list(self.comparisons("x.py", text)), text)


if __name__ == "__main__":
    unittest.main()
