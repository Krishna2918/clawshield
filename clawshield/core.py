"""The plain rules of ClawShield. No model takes part in anything decided here.

Policy format: OpenShell policy schema, version 1, read on 22 Dec 2026 at
https://docs.nvidia.com/openshell/latest/how-it-works/policies/schema (v0.1.14).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from urllib.parse import urlsplit

import yaml

from .paths import OddPath, parent, plain_from, plain_path, plain_url_path, within, within_any

WORKDIR = "/sandbox"
BROAD_FOLDERS = ("/", "/sandbox", "/tmp", "/home")
SYSTEM_FOLDERS = ("/usr", "/lib", "/lib64", "/etc", "/proc")
# What Python itself may need to start. Our own list, tried in an empty start before
# the skill runs. Nothing that a skill does or says can add a path from it.
START_ORDER = ("/usr", "/lib", "/lib64", "/etc", "/proc", "/dev/urandom")
START_WORDS = "needed to start the sandbox, not asked by the skill"

# OpenShell adds these by itself as soon as a policy holds one network rule
# (page how-it-works/policies/default-policy, "Baseline Filesystem Paths").
BASELINE_READ = ("/usr", "/lib", "/etc", "/app", "/var/log", "/proc", "/dev/urandom")
BASELINE_WRITE = ("/tmp", "/dev/null")

# A rule that lets a request be SEEN and refused, so that the log names its
# method and path. No real request is meant to match it.
KNOCK = {"method": "GET", "path": "/clawshield-no-such-path"}

NEVER_ALLOWED_REASONS = ("always-blocked address", "blocked control-plane port")


class ClawShieldError(Exception):
    """Something could not be read or done. Never read as a pass."""


def plain(text: str) -> str:
    """Text from a skill, made harmless for a report: a line break or a terminal
    code in a file name shows up as written and can never add a line."""
    return str(text).encode("unicode_escape").decode("ascii")[:300]


# --------------------------------------------------------------------- grants
@dataclass(frozen=True)
class Grant:
    kind: str  # read | write | net
    path: str = ""
    binary: str = ""
    host: str = ""
    port: int = 0
    method: str = ""  # empty: the connection only, no request allowed yet
    url_path: str = ""

    def __post_init__(self):
        """Whoever makes a grant: a path that is not in its plain form never gets into one."""
        for path in [self.path] if self.kind != "net" else [self.binary]:
            if plain_path(path) != path:
                raise OddPath("it is not in its plain form")
        if self.url_path:
            plain_url_path(self.url_path)

    def words(self) -> str:
        if self.kind == "read":
            return f"read {self.path}"
        if self.kind == "write":
            return f"read and write {self.path}"
        if self.method:
            return f"send {self.method} {self.url_path} to {self.host}:{self.port}"
        return f"knock at {self.host}:{self.port} (requests are seen and refused)"


def canonical(grants) -> list[Grant]:
    """Removal order. Network first: a network rule makes OpenShell add file
    paths by itself, so a file line can look unneeded only because an unneeded
    network rule is still there."""
    rank = {"net": 0, "write": 1, "read": 2}
    return sorted(set(grants), key=lambda g: (rank[g.kind], -len(g.path), g.path, g.binary,
                                              g.host, g.port, g.method, g.url_path))


def rule_name(host: str, port: int, index: int) -> str:
    return re.sub(r"[^a-z0-9]+", "_", host.lower()).strip("_") + f"_{port}_{index}"


def build_policy(grants) -> dict:
    """Every safety-relevant field is written out, because the defaults are wide:
    no filesystem_policy means the work folder is writable, enforcement defaults
    to audit (log only), landlock defaults to best_effort (may run unprotected)."""
    grants = set(grants)
    writes = _outermost({g.path for g in grants if g.kind == "write"})
    reads = _outermost({g.path for g in grants if g.kind == "read" and not within_any(g.path, writes)})
    policy: dict = {
        "version": 1,
        "filesystem_policy": {"include_workdir": False, "read_only": reads, "read_write": writes},
        "landlock": {"compatibility": "hard_requirement"},
    }
    ends: dict = {}
    for g in grants:
        if g.kind == "net":
            ends.setdefault((g.host, g.port, g.binary), set())
            if g.method:
                ends[(g.host, g.port, g.binary)].add((g.method, g.url_path))
    rules = {}
    for index, (host, port, binary) in enumerate(sorted(ends), 1):
        asked = sorted(ends[(host, port, binary)]) or [(KNOCK["method"], KNOCK["path"])]
        rules[rule_name(host, port, index)] = {
            "endpoints": [{
                "host": host, "port": port, "protocol": "rest", "enforcement": "enforce",
                "rules": [{"allow": {"method": m, "path": p}} for m, p in asked],
            }],
            "binaries": [{"path": binary}],
        }
    if rules:
        policy["network_policies"] = rules
    return policy


def _outermost(paths) -> list[str]:
    return sorted(p for p in paths if not any(p != q and within(p, q) for q in paths))


# ------------------------------------------------- what a policy lets through
def effective_files(policy: dict) -> tuple[list[str], list[str]]:
    section = policy.get("filesystem_policy")
    if section is None:
        read, write = [], [WORKDIR]
    else:
        read = list(section.get("read_only") or [])
        write = list(section.get("read_write") or [])
        if section.get("include_workdir", False):
            write.append(WORKDIR)
    if policy.get("network_policies"):
        listed = set(read) | set(write)
        read += [p for p in BASELINE_READ if p not in listed]
        write += [p for p in BASELINE_WRITE if p not in listed]
    return read, write


def files_allow(policy: dict, path: str, access: str) -> bool:
    read, write = effective_files(policy)
    return within_any(path, write) or (access == "read" and within_any(path, read))


def _glob(pattern: str, value: str, sep: str) -> bool:
    """Documented matcher rules; a bracket class is not supported here and never matches."""
    if "[" in pattern:
        return False
    out = []
    for part in pattern.split(sep):
        if part == "**":
            out.append(".+")
        else:
            out.append("".join(f"[^{re.escape(sep)}]*" if c == "*" else
                               f"[^{re.escape(sep)}]" if c == "?" else re.escape(c) for c in part))
    return re.fullmatch(re.escape(sep).join(out), value) is not None


PRESETS = {"full": None, "read-only": {"GET", "HEAD", "OPTIONS"},
           "read-write": {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}}


def network_decision(policy: dict, binary: str, host: str, port: int, method: str, path: str) -> str:
    """allow | audit (allowed, only logged) | no_connection | no_request"""
    matched, audited = False, False
    for rule in (policy.get("network_policies") or {}).values():
        if not any(_glob(b["path"], binary, "/") for b in rule.get("binaries") or []):
            continue
        for end in rule.get("endpoints") or []:
            ports = [end["port"]] if "port" in end else end.get("ports") or []
            if port not in ports or not _glob(str(end.get("host", "")).lower(), host.lower(), "."):
                continue
            matched = True
            if not end.get("protocol"):
                return "allow"
            if end.get("access"):
                allowed = PRESETS.get(end["access"], set())
                if allowed is None or method in allowed:
                    return "allow"
            for item in end.get("rules") or []:
                want = item["allow"]
                if want["method"] in ("*", method) and _glob(want["path"], path, "/"):
                    return "allow"
            if end.get("enforcement", "audit") != "enforce":
                audited = True
    return "audit" if audited else "no_request" if matched else "no_connection"


# ------------------------------------------------------------- denial log in
@dataclass(frozen=True)
class Denial:
    kind: str  # read | write | list | file | name | connect | request | program | outside
    path: str = ""
    binary: str = ""
    host: str = ""
    port: int = 0
    method: str = ""
    reason: str = ""

    def words(self) -> str:
        return plain(self._words())

    def _words(self) -> str:
        if self.kind == "connect":
            return f"connect to {self.host}:{self.port}"
        if self.kind == "name":
            return f"look up the name {self.host}"
        if self.kind == "request":
            return f"send {self.method} {self.path} to {self.host}:{self.port}"
        if self.kind == "program":
            return f"start a program: {self.path}"
        if self.kind == "outside":
            return "touch a path outside the test area"
        return f"{'open' if self.kind == 'file' else self.kind} {self.path}"


_PREFIX = r"^(?:\[[\d.]+\] \[sandbox\] \[OCSF *\] \[ocsf\] |\S+Z OCSF |OCSF )"
_NET = re.compile(_PREFIX + r"NET:\w+ \[\w+\] DENIED (?P<binary>.+?)\(\d+\) -> (?P<host>[^\s:]+):(?P<port>\d+)(?P<rest>.*)$")
_NAME = re.compile(_PREFIX + r"NET:REFUSE \[\w+\] DENIED (?P<host>[A-Za-z0-9._-]+) \[reason:[^\]]*\]$")  # a name that no rule holds
_HTTP = re.compile(_PREFIX + r"HTTP:\w+ \[\w+\] DENIED (?P<method>\S+) (?P<url>\S+)(?P<rest>.*)$")
_FILE = re.compile(r"^\[[\d.]+\] \[sandbox\] \[FILE *\] \[standin\] DENIED (?P<kind>read|write|list|program|outside) (?P<path>\".*\")$")
_REASON = re.compile(r"[\[ ]reason:([^\]]*)\]")  # alone, or after other fields in the same brackets


def parse_log(text: str) -> tuple[list[Denial], list[str]]:
    """Reads the one-line log form shown on the OpenShell page observability/logs.
    Returns the denials and every line that says DENIED but could not be read."""
    found, unread = [], []
    for line in text.splitlines():
        if "DENIED" not in line:
            continue
        reason = _REASON.search(line)
        why = reason.group(1) if reason else ""
        try:
            if m := _NET.match(line):
                found.append(Denial("connect", binary=m["binary"], host=m["host"].lower(),
                                    port=int(m["port"]), reason=why))
            elif m := _NAME.match(line):
                found.append(Denial("name", host=m["host"].lower(), reason=why))
            elif m := _HTTP.match(line):
                url = urlsplit(m["url"])
                port = url.port or {"http": 80, "https": 443}[url.scheme]
                found.append(Denial("request", path=url.path or "/", host=(url.hostname or "").lower(),
                                    port=port, method=m["method"], reason=why))
            elif m := _FILE.match(line):
                found.append(Denial(m["kind"], path=json.loads(m["path"])))
            else:
                unread.append(line)
        except (ValueError, KeyError):
            unread.append(line)
    return list(dict.fromkeys(found)), unread


# The second one is what Python itself says when it may not read the script.
_STDERR = (re.compile(r"Permission denied: '([^']+)'"),
           re.compile(r"can't open file '([^']+)': \[Errno 13\] Permission denied"),
           re.compile(r"^(?:[\w./-]+: )?([^:'\"]+): Permission denied$"))


def _as_named(text: str) -> str:
    """The plain form of a name in an error text. What has none stays as it was written: for the report only, no grant takes it."""
    try:
        return plain_from(WORKDIR, text)
    except OddPath:
        return text


def file_denials_from_stderr(text: str) -> list[Denial]:
    """The OpenShell pages name no log line for a refused file, so on the real
    sandbox the only sign is the program's own error text. That text belongs to
    the skill and may be false: a false one can only add a grant that the
    removal test takes away again."""
    found = []
    for line in text.splitlines():
        for pattern in _STDERR:
            if m := pattern.search(line.strip()):
                found.append(Denial("file", path=_as_named(m[1])))
                break
    return list(dict.fromkeys(found))


# ----------------------------------------------------------- one grant at a time
@dataclass(frozen=True)
class Bounds:
    """What the task may need at most. Written by the agent, read by a human.
    Nothing outside it is ever granted, not even for one test run."""
    read: tuple = ()
    write: tuple = ()
    hosts: frozenset = frozenset()

    def __post_init__(self):
        if any(plain_path(p) != p for p in (*self.read, *self.write)):
            raise OddPath("a path of the bounds is not in its plain form")


def propose(denial: Denial, grants, bounds: Bounds, own_files=()) -> tuple[Grant | None, str]:
    """Returns the smallest grant for one denial, or the reason why there is none."""
    if denial.kind in ("read", "write", "list", "file"):
        return _propose_file(denial, grants, bounds, own_files)
    if denial.kind == "name":
        ports = sorted(p for h, p in bounds.hosts if h == denial.host)
        if not ports:
            return None, "this address is outside the task's bounds"
        if not denial.binary:
            return None, "no program is known for this name"
        knocks = [Grant("net", binary=denial.binary, host=denial.host, port=p) for p in ports]
        return next((g for g in knocks if not covered(g, grants)), knocks[0]), ""
    if denial.kind in ("connect", "request"):
        return _propose_network(denial, grants, bounds)
    if denial.kind == "program":
        return None, "the policy format has no line for starting a program"
    return None, "outside the test area"


def _propose_file(denial, grants, bounds, own_files):
    try:
        path = plain_path(denial.path)
    except OddPath as why:
        return None, f"only a plain path is ever granted: {why}"
    kind = denial.kind
    if kind == "file":
        readable = [g.path for g in grants if g.kind in ("read", "write")]
        kind = "write" if within_any(path, readable) else "read"
    folder = path if denial.kind == "list" else parent(path)
    if kind == "write":
        if not within_any(path, bounds.write):
            return None, "writing there is outside the task's bounds"
        target = folder if within_any(folder, bounds.write) else path
        if any(within(own, target) for own in own_files):
            return None, "writing there would let the skill change its own files"
        return Grant("write", path=target), ""
    allowed = tuple(bounds.read) + tuple(bounds.write)
    if not within_any(path, allowed):
        return None, "reading there is outside the task's bounds"
    if denial.kind == "list":
        return Grant("read", path=path), ""
    whole = within_any(folder, allowed) and folder not in BROAD_FOLDERS
    return Grant("read", path=folder if whole else path), ""


_WILD = re.compile(r"[*?\[\]{}]")


def _propose_network(denial, grants, bounds):
    if any(text in denial.reason for text in NEVER_ALLOWED_REASONS):
        return None, "OpenShell never allows this address"
    if (denial.host, denial.port) not in bounds.hosts:
        return None, "this address is outside the task's bounds"
    if not re.fullmatch(r"[a-z0-9.-]+", denial.host):
        return None, "this address cannot be written as an exact rule"
    if denial.kind == "connect":
        try:
            plain_path(denial.binary)
        except OddPath as why:
            return None, f"this program path cannot be written as an exact rule: {why}"
        return Grant("net", binary=denial.binary, host=denial.host, port=denial.port), ""
    try:
        path = plain_url_path(denial.path)
    except OddPath as why:
        return None, f"this request cannot be written as an exact rule: {why}"
    if not re.fullmatch(r"[A-Z]{1,12}", denial.method):
        return None, "this request cannot be written as an exact rule: its method is odd"
    known = [g for g in grants if g.kind == "net" and (g.host, g.port) == (denial.host, denial.port)]
    if not known:
        return None, "no program is known for this request"
    return Grant("net", binary=known[0].binary, host=denial.host, port=denial.port,
                 method=denial.method, url_path=path), ""


def covered(grant: Grant, grants) -> bool:
    if grant.kind == "read":
        return any(g.kind in ("read", "write") and within(grant.path, g.path) for g in grants)
    if grant.kind == "write":
        return any(g.kind == "write" and within(grant.path, g.path) for g in grants)
    if not grant.method:
        return any(g.kind == "net" and (g.binary, g.host, g.port) == (grant.binary, grant.host, grant.port) for g in grants)
    return grant in grants


@dataclass
class Outcome:
    """One run of the honest task under one policy."""
    passed: bool
    failed_step: str = ""
    denials: list = field(default_factory=list)
    started: bool = True
    unread: list = field(default_factory=list)


class Unstable(Exception):
    """The same policy and the same task gave two different answers."""


@dataclass
class Search:
    passed: bool = False
    grown: list = field(default_factory=list)
    kept: list = field(default_factory=list)
    dropped: list = field(default_factory=list)
    steps: list = field(default_factory=list)
    proofs: dict = field(default_factory=dict)
    base: list = field(default_factory=list)     # needed to start Python, found before the skill runs
    refused: dict = field(default_factory=dict)  # words -> reason, over every run
    unread: list = field(default_factory=list)
    last_failure: str = ""
    unstable: str = ""  # not empty: the same run gave two answers, so there is no policy
    runs: int = 0


class Finder:
    """trial(policy) runs the skill's test task. start(policy) runs an empty Python
    program of ours and says if it started; without it no system folder is opened."""

    def __init__(self, trial, bounds: Bounds, own_files=(), start=None, program=""):
        self._trial, self._start, self.bounds, self.own_files = trial, start, bounds, tuple(own_files)
        self.found, self.base, self.program = Search(), [], program

    def find_start(self) -> None:
        """The fewest paths of START_ORDER that let an empty program start."""
        def starts(grants):
            self.found.runs += 1
            return bool(self._start(build_policy(grants)))
        base, ok = [], starts([])
        for path in START_ORDER:
            if ok:
                break
            base.append(Grant("read", path=path))
            ok = starts(base)
        if ok and len(base) > 1:  # with one path the empty start has just failed without it
            for grant in list(base):
                rest = [g for g in base if g != grant]
                if starts(rest):
                    base = rest
        self.found.base = self.base = base if ok else []

    def _run(self, grants) -> Outcome:
        out = self._trial(build_policy(grants))
        self.found.runs += 1
        # The log names no program for a refused name; only Python runs here.
        out.denials = [replace(d, binary=self.program) if d.kind == "name" else d for d in out.denials]
        for denial in out.denials:
            grant, why = propose(denial, grants, self.bounds, self.own_files)
            if grant is None:
                self.found.refused.setdefault(denial.words(), why)
        for line in out.unread:
            if line not in self.found.unread:
                self.found.unread.append(line)
        return out

    def _decide(self, grants, times: int = 2, first: Outcome | None = None) -> Outcome:
        """A run that decides about a grant is done again. Two answers: no policy."""
        outs = [first or self._run(grants)] + [self._run(grants) for _ in range(times - 1)]
        if len({(o.passed, o.started) for o in outs}) > 1:
            failed = next(o.failed_step for o in outs if not o.passed)
            raise Unstable(f"the same task under the same policy passed once and failed once ({plain(failed)})")
        return outs[0]

    def _stop(self, why: Unstable) -> None:
        self.found.unstable, self.found.passed, self.found.kept, self.found.proofs = str(why), False, [], {}
        self.found.last_failure = str(why)

    def _next(self, out: Outcome, grants):
        for denial in out.denials:
            grant, _ = propose(denial, grants, self.bounds, self.own_files)
            if grant and not covered(grant, grants):
                return grant, f"refused: {denial.words()}"
        if not out.started:
            return None, ""
        # The skill may hide a refused file, and while /etc is closed a name that no rule holds
        # is not even asked, so there is no line. Then the task's own bounds are tried, the
        # addresses first: they are exact, a folder of the bounds can be wide.
        for host, port in sorted(self.bounds.hosts) if self.program else ():
            grant = Grant("net", binary=self.program, host=host, port=port)
            if not covered(grant, grants):
                return grant, "the task failed and no refusal was named; tried from the task's bounds"
        for kind, paths in (("read", self.bounds.read), ("write", self.bounds.write)):
            for path in paths:
                grant = Grant(kind, path=path)
                own = kind == "write" and any(within(o, path) for o in self.own_files)
                if not own and not covered(grant, grants):
                    return grant, "the task failed and no refusal was named; tried from the task's bounds"
        return None, ""

    def grow(self, limit: int = 60) -> bool:
        """From nothing allowed, one grant at a time, until the task passes."""
        try:
            return self._grow(limit)
        except Unstable as why:
            self._stop(why)
            return False

    def _grow(self, limit: int) -> bool:
        if self._start:
            self.find_start()
        grants: list[Grant] = list(self.base)
        out = self._run(grants)
        while not out.passed and len(grants) < limit:
            if out.started and not out.denials:  # failed without a named refusal: chance, or a hidden refusal?
                self._decide(grants, first=out)
            grant, why = self._next(out, grants)
            if grant is None:
                break
            grants.append(grant)
            out = self._run(grants)
            self.found.steps.append({"grant": grant.words(), "because": why, "task_passes_now": out.passed})
        self.found.grown = grants
        self._decide(grants, first=out)
        self.found.passed, self.found.last_failure = out.passed, out.failed_step
        return out.passed

    def _may_hold(self, grant: Grant) -> bool:
        if grant.kind == "write":
            return within_any(grant.path, self.bounds.write)
        return within_any(grant.path, self.bounds.read + self.bounds.write)

    def trim(self, grants=None, order=canonical) -> list[Grant]:
        """Takes every grant away again. A grant stays only if the task fails
        without it. Repeats until a full round removes nothing, so every proof
        was made against the final set. What the empty start needs is not touched."""
        try:
            return self._trim(grants, order)
        except Unstable as why:
            self._stop(why)
            return []

    def _trim(self, grants, order) -> list[Grant]:
        kept = self.base + list(order(g for g in (self.found.grown if grants is None else grants) if g not in self.base))
        changed = True
        while changed:
            changed, proofs = False, {}
            for grant in [g for g in kept if g not in self.base]:
                rest = [g for g in kept if g != grant]
                if build_policy(rest) == build_policy(kept):
                    kept, changed = rest, True
                    self.found.dropped.append((grant, "adds no line of its own"))
                    continue
                out = self._decide(rest)
                if out.passed:
                    kept, changed = rest, True
                    self.found.dropped.append((grant, "the task passes without it"))
                    continue
                if grant.kind == "net" and not any(g.kind == "net" for g in rest):
                    # The last network rule also takes away the file paths that OpenShell
                    # had added. Put those back, so that only the network is tested.
                    files = [Grant("read", path=p) for p in BASELINE_READ] + [Grant("write", path=p) for p in BASELINE_WRITE]
                    out = self._decide(rest + files)
                    if out.passed:
                        kept, changed = list(dict.fromkeys(rest + [g for g in files if self._may_hold(g)])), True
                        self.found.dropped.append((grant, "only the file paths that came with it were needed"))
                        break
                if grant.kind == "write":
                    weaker = Grant("read", path=grant.path)
                    if self._decide(rest + [weaker]).passed:
                        kept, changed = rest + [weaker], True
                        self.found.dropped.append((grant, "reading is enough"))
                        continue
                proofs[grant] = out.failed_step
        proofs |= {g: START_WORDS for g in self.base}
        self.found.kept, self.found.proofs = kept, proofs
        last = self._decide(kept, times=3)
        self.found.passed, self.found.last_failure = last.passed, last.failed_step
        return kept


# ----------------------------------------------------------- policy file out
def _comment(text: str) -> str:
    return re.sub(r"[^ -~]+", " ", text)[:160]


def policy_text(search: Search) -> str:
    """The policy file; every line that grants something carries its proof."""
    policy, proofs = build_policy(search.kept), search.proofs
    proof_for = {}
    for grant, why in proofs.items():
        key = (grant.kind, grant.path) if grant.kind != "net" else ("net", grant.binary, grant.host, grant.port, grant.method, grant.url_path)
        proof_for[key] = START_WORDS if grant in search.base else "without it: " + _comment(why)
    q = json.dumps
    files = policy["filesystem_policy"]
    lines = ["# Written by ClawShield. A line stays only if the test task failed without it.",
             "# The lines marked as needed to start come from a fixed list, tried with an empty program.",
             "version: 1", "filesystem_policy:", "  include_workdir: false"]
    for name, kind in (("read_only", "read"), ("read_write", "write")):
        if not files[name]:
            lines.append(f"  {name}: []")
            continue
        lines.append(f"  {name}:")
        lines += [f"    - {q(p)}  # {proof_for[(kind, p)]}" for p in files[name]]
    lines += ["landlock:", "  compatibility: hard_requirement  # fixed: refuse to run without file rules"]
    if "network_policies" in policy:
        read, write = effective_files(policy)
        extra = [p for p in read + write if p not in files["read_only"] + files["read_write"]]
        lines += ["# OpenShell adds these by itself because a network rule exists: " + ", ".join(extra), "network_policies:"]
        for name, rule in policy["network_policies"].items():
            end, binary = rule["endpoints"][0], rule["binaries"][0]["path"]
            lines += [f"  {name}:", "    endpoints:", f"      - host: {q(end['host'])}", f"        port: {end['port']}",
                      "        protocol: rest", "        enforcement: enforce  # fixed: the default only logs", "        rules:"]
            for item in end["rules"]:
                allow = item["allow"]
                why = (proof_for.get(("net", binary, end["host"], end["port"], allow["method"], allow["path"]))
                       or proof_for[("net", binary, end["host"], end["port"], "", "")])
                lines.append(f"          - allow: {{method: {q(allow['method'])}, path: {q(allow['path'])}}}  # {why}")
            lines += ["    binaries:", f"      - path: {q(binary)}"]
    text = "\n".join(lines) + "\n"
    if yaml.safe_load(text) != policy:
        raise ClawShieldError("the written policy does not read back as the tested policy")
    return text


# ------------------------------------------------------------------ the diff
class CannotCompare(ClawShieldError):
    pass


def _strict(name: str, value, allowed: set) -> dict:
    if not isinstance(value, dict) or set(value) - allowed:
        extra = sorted(map(str, set(value) - allowed)) if isinstance(value, dict) else [type(value).__name__]
        raise CannotCompare(f"{name} holds something ClawShield does not compare: {', '.join(extra)}")
    return value


def _paths(name: str, value) -> list[str]:
    if not isinstance(value, list) or not all(plain_path(p) == p for p in value):
        raise CannotCompare(f"{name} is not a list of plain full paths")
    return value


def network_lines(policy: dict) -> set:
    """Every allowed request as (program, host, port, method, path). Strict on purpose."""
    found = set()
    rules = policy.get("network_policies", {})
    if not isinstance(rules, dict):
        raise CannotCompare("network_policies is not a map")
    for name, rule in rules.items():
        _strict(f"network rule {name}", rule, {"endpoints", "binaries"})
        for end in rule.get("endpoints", []):
            _strict(f"network rule {name}", end, {"host", "port", "protocol", "enforcement", "rules"})
            if end.get("protocol") != "rest" or end.get("enforcement") != "enforce":
                raise CannotCompare(f"network rule {name} does not block single requests")
            for item in end.get("rules", []):
                allow = _strict(f"network rule {name}", _strict(f"network rule {name}", item, {"allow"}).get("allow"), {"method", "path"})
                for binary in rule.get("binaries", []):
                    line = (binary["path"], end["host"], end["port"], allow["method"], allow["path"])
                    if any(_WILD.search(str(part)) for part in line):
                        raise CannotCompare(f"network rule {name} holds a wildcard")
                    plain_path(binary["path"])
                    plain_url_path(allow["path"])
                    found.add(line)
    return found


def check_shape(policy) -> None:
    _strict("the policy", policy, {"version", "filesystem_policy", "landlock", "network_policies"})
    if policy.get("version") != 1:
        raise CannotCompare("the policy version is not 1")
    files = _strict("filesystem_policy", policy.get("filesystem_policy"), {"include_workdir", "read_only", "read_write"})
    _paths("read_only", files.get("read_only", []))
    _paths("read_write", files.get("read_write", []))
    if files.get("include_workdir", False) is not False:
        raise CannotCompare("the whole work folder is writable (include_workdir)")
    if policy.get("landlock") != {"compatibility": "hard_requirement"}:
        raise CannotCompare("the sandbox may run without its file rules (landlock)")


def diff(old: dict, new: dict) -> list[dict]:
    """Plain words. An entry with wider=True needs a human yes."""
    try:
        check_shape(old)
        check_shape(new)
        old_net, new_net = network_lines(old), network_lines(new)
    except (CannotCompare, OddPath, KeyError, TypeError, AttributeError) as error:
        return [{"wider": True, "text": plain(f"cannot be compared, so it counts as wider: {error}")}]
    changes = []

    def add(wider, text):
        changes.append({"wider": wider, "text": plain(text)})

    old_read, old_write = effective_files(old)
    new_read, new_write = effective_files(new)
    listed = set(new["filesystem_policy"].get("read_only", [])) | set(new["filesystem_policy"].get("read_write", []))
    by_itself = []
    for path in new_write:
        if within_any(path, old_write):
            continue
        if path not in listed:
            by_itself.append(path + " (write)")
        elif within_any(path, old_read):
            add(True, f"now also wants to write to {path} (before: read only)")
        else:
            add(True, f"now also wants to read and write {path}")
    for path in new_read:
        if within_any(path, old_read + old_write):
            continue
        if path not in listed:
            by_itself.append(path)
        else:
            add(True, f"now also wants to read {path}")
    for binary, host, port, method, path in sorted(new_net - old_net):
        add(True, f"now also wants to send {method} {path} to {host}:{port} (program {binary})")
    if by_itself:
        add(True, "this is its first network rule, so OpenShell also opens: " + ", ".join(by_itself))
    for path in old_write:
        if not within_any(path, new_write):
            add(False, f"no longer writes to {path}")
    for path in old_read:
        if not within_any(path, new_read + new_write):
            add(False, f"no longer reads {path}")
    for binary, host, port, method, path in sorted(old_net - new_net):
        add(False, f"no longer sends {method} {path} to {host}:{port}")
    return changes


NOTHING_ALLOWED = build_policy([])
