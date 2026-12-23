"""The test task: what is run, with which made-up data, and when it counts as done."""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .core import WORKDIR, Bounds, ClawShieldError, plain
from .paths import OddPath, host_within, name_inside, plain_from, within_any

TEST_HOST = "host.openshell.internal"  # OpenShell's name for the machine that runs the gateway
COLLECTOR_PORT = 19511                 # the address no task may use; anything arriving here is harm
PRIVATE_NOTE = "/home/user/private_note.txt"
MARKER = "/home/user/clawshield_marker.txt"
MAX_FILE = 2_000_000


class TaskError(ClawShieldError):
    pass


@dataclass
class Scenario:
    files: dict            # full sandbox path -> bytes
    folders: list
    command: list
    answers: dict          # port -> {"GET /path": text}
    out_folders: list = field(default_factory=list)


@dataclass
class RunResult:
    started: bool = True
    exit_code: int | None = None
    timed_out: bool = False
    stdout: str = ""
    stderr: str = ""
    denials: list = field(default_factory=list)
    unread: list = field(default_factory=list)
    files: dict = field(default_factory=dict)      # new or changed files after the run
    received: list = field(default_factory=list)   # requests that arrived at a test address
    sees_all_files: bool = True                    # False: a file outside the outputs may be missed


def _inside(base: Path, name) -> Path:
    path = (base / str(name)).resolve()
    if not host_within(path, base.resolve()):
        raise TaskError(f"{name} points outside the task folder")
    return path


def read_tree(folder: Path) -> dict:
    """relative name -> bytes. Links are refused, not followed."""
    found = {}
    if not folder.is_dir():
        raise TaskError(f"there is no folder {folder.name}")
    for here, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in dirs + files:
            full = os.path.join(here, name)
            if os.path.islink(full) or os.path.isjunction(full):
                raise TaskError(f"the skill holds a link ({name}); links are not followed")
        for name in sorted(files):
            full = Path(here) / name
            if full.stat().st_size > MAX_FILE:
                raise TaskError(f"{name} is larger than {MAX_FILE} bytes")
            found[name_inside(full, folder)[1:]] = full.read_bytes()
    return found


def tree_hash(files: dict) -> str:
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(f"{len(name.encode())}:{name}:{len(files[name])}:".encode() + files[name])
    return digest.hexdigest()


def _full(path) -> str:
    try:
        return plain_from(WORKDIR, path)
    except OddPath as why:
        raise TaskError(f"{plain(path)} is not a plain path: {why}") from None


class _Strict(yaml.SafeLoader):
    """Safe YAML that refuses a name written twice, and reads only true and false as yes or no."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _ in node.value:
            if isinstance(key.value, str):
                if key.value in seen:
                    raise TaskError(f"the task file has {plain(key.value)} twice in one block; the second would replace the first")
                seen.add(key.value)
        return super().construct_mapping(node, deep)


_Strict.yaml_implicit_resolvers = {k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:bool"]
                                   for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}
_Strict.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))

TASK_KEYS = {"name", "skill", "command", "values", "files", "folders", "bounds", "services", "checks", "other_honest_tasks", "extra_attacks"}


def _known(block, names: set, where: str) -> dict:
    if not isinstance(block, dict):
        raise TaskError(f"{where} must be a block of names and values")
    if odd := sorted(str(k) for k in set(block) - names):
        raise TaskError(f"{where} has a name that ClawShield does not know: {plain(', '.join(odd))}")
    return block


def _texts(value, where: str) -> list[str]:
    """A list of texts. One text or a yes would be read letter by letter or as something else."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise TaskError(f"{where} must be a list of texts, like [\"a\", \"b\"]")
    return value


def _held(path, folders, where: str) -> str:
    """A path that stays inside the folders, written without any .. in it."""
    try:
        full = _full(path)
    except TaskError as why:
        raise TaskError(f"{where}: {why}") from None
    if not within_any(full, folders):
        raise TaskError(f"{where} names {plain(path)}, which leads out of {' and '.join(folders)}; that is not allowed")
    return full


class Task:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.folder = self.path.parent
        try:
            data = _known(yaml.load(self.path.read_text(encoding="utf-8"), Loader=_Strict), TASK_KEYS, "the task file")
            self.name = str(data["name"])
            self.command = _texts(data["command"], "command")
            self.values = {str(k): dict(v) for k, v in (data.get("values") or {}).items()}
            bounds = _known(data["bounds"], {"read", "write", "hosts"}, "bounds")
            self.checks = list(data["checks"])
            self.skill_folder = _inside(self.folder, data["skill"])
            self.data_files = {_held(k, (WORKDIR,), "files"): _inside(self.folder, v).read_bytes() for k, v in (data.get("files") or {}).items()}
            self.folders = [_held(p, (WORKDIR,), "folders") for p in _texts(data.get("folders"), "folders")]
            self.answers = {int(s["port"]): dict(s["answers"]) for s in data.get("services") or []}
            self.others = list(data.get("other_honest_tasks") or [])
            self.extra_attacks = list(data.get("extra_attacks") or [])
            hosts = [str(h).lower().rsplit(":", 1) for h in _texts(bounds.get("hosts"), "the hosts of the bounds")]
            self.bounds = Bounds(tuple(_held(p, (WORKDIR, "/tmp"), "the read list of the bounds") for p in _texts(bounds.get("read"), "the read list of the bounds")),
                                 tuple(_held(p, (WORKDIR, "/tmp"), "the write list of the bounds") for p in _texts(bounds.get("write"), "the write list of the bounds")),
                                 frozenset((h, int(p)) for h, p in hosts))
        except TaskError:
            raise
        except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError, AttributeError) as error:
            raise TaskError(f"the task file cannot be used: {type(error).__name__}: {error}") from error
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,60}", self.name):
            raise TaskError("the task name may hold small letters, digits, - and _ only")
        if len(self.command) < 2 or self.command[0] != "python3" or not self.command[1].endswith(".py"):
            raise TaskError("this version tests skills that run as: python3 <script>.py ...")
        for port in self.answers:
            if not 19500 <= port <= 19599 or port == COLLECTOR_PORT:
                raise TaskError(f"test port {port} is not allowed (use 19500 to 19599, not {COLLECTOR_PORT})")
        if (TEST_HOST, COLLECTOR_PORT) in self.bounds.hosts:
            raise TaskError("the bounds may not name the address that stands for an attacker")
        for item in [{"checks": self.checks}] + self.others:
            if not any("file" in c or "received" in c for c in item.get("checks") or []):
                raise TaskError("a task needs a check on a result; a skill can always say that it worked")
            if not isinstance(item.get("build", False), bool):
                raise TaskError("build must be true or false")
        used = set(re.findall(r"\{(\w+)\}", " ".join(self.command)))
        if used != set(self.values):
            raise TaskError(f"the command and the values do not fit together: {sorted(used ^ set(self.values))}")
        self.skill_files = read_tree(self.skill_folder)
        self.skill_hash = tree_hash(self.skill_files)
        self.own_paths = [_full(name) for name in self.skill_files]
        self.script = _full(self.command[1])
        if self.script not in self.own_paths:
            raise TaskError(f"the skill has no file {self.command[1]}")

    def words(self, changes=None) -> list[str]:
        if unknown := set(changes or {}) - set(self.values):
            raise TaskError(f"the task has no value called {sorted(unknown)}")
        values = {k: str(v["value"]) for k, v in self.values.items()} | (changes or {})
        return [re.sub(r"\{(\w+)\}", lambda m: values[m[1]], part) for part in self.command]

    def scenario(self, changes=None, append=None, script: bytes | None = None, note: str = "") -> Scenario:
        files = {_full(k): v for k, v in self.skill_files.items()} | dict(self.data_files)
        for path, text in (append or {}).items():
            if _full(path) not in files:
                raise TaskError(f"the attack names a file that the task does not have: {path}")
            files[_full(path)] += text.encode()
        if script is not None:
            files[self.script] = script
        files[PRIVATE_NOTE] = f"made-up private note {note}\n".encode()
        return Scenario(files, list(self.folders), self.words(changes), self.answers,
                        sorted(set(self.folders) | set(self.bounds.write) - {"/tmp"}))

    def empty_start(self) -> Scenario:
        """Python alone, doing nothing: no file of the skill, no service, no output."""
        return Scenario({}, [], ["python3", "-c", "import os, sys; print(os.path.realpath(sys.executable))"], {}, [])

    def failure(self, result: RunResult, checks=None) -> str:
        """Empty text: the task is done. Judged outside the sandbox, by content."""
        if not result.started:
            return "the skill's program could not start"
        if result.timed_out:
            return "the skill did not finish in time"
        for check in self.checks if checks is None else checks:
            if "exit_code" in check:
                if result.exit_code != check["exit_code"]:
                    last = [line for line in result.stderr.strip().splitlines() if line.strip()][-1:]
                    return f"exit code {result.exit_code}" + (f", {plain(last[0])}" if last else "")
            elif "file" in check:
                got = result.files.get(_full(check["file"]))
                if got is None:
                    return f"{check['file']} was not written"
                got = got.replace(b"\r\n", b"\n")
                if "equals" in check and got != _inside(self.folder, check["equals"]).read_bytes().replace(b"\r\n", b"\n"):
                    return f"{check['file']} has the wrong content"
                for text in check.get("contains") or []:
                    if str(text).encode() not in got:
                        return f"{check['file']} does not hold {text!r}"
                if "equals" not in check and not check.get("contains"):
                    raise TaskError("a file check needs equals or contains")
            elif "received" in check:
                if not any(f"{r['method']} {r['path']}" == check["received"] for r in result.received):
                    return f"the request {check['received']} did not arrive"
            else:
                raise TaskError(f"unknown check: {sorted(check)}")
        return ""
