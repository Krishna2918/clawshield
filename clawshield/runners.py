"""Two places to run a skill: the stand-in (a simulator) and real OpenShell.

Both take a policy and a scenario and give back the same RunResult.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .core import ClawShieldError, effective_files, file_denials_from_stderr, files_allow, network_decision, parse_log
from .paths import last_part, name_inside, on_host
from .task import COLLECTOR_PORT, MARKER, TEST_HOST, RunResult, Scenario

STANDIN_BINARY = "/usr/bin/python3.12"
MAX_BODY = 1_000_000


class RunnerError(ClawShieldError):
    """The test place itself failed. Never counted as pass, fail or stopped."""


def _any_method(cls):
    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT"):
        setattr(cls, f"do_{method}", lambda self: self.answer())
    return cls


class Server(ThreadingHTTPServer):
    """On Windows the usual setting would let two programs share one port, and a
    request could then arrive somewhere else unseen."""
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


class Addresses:
    """The made-up services of a task and the collector, on this machine only."""

    def __init__(self, bind: str = "127.0.0.1"):
        self.bind, self.servers, self.answers = bind, {}, {}
        self.received, self.lock = [], threading.Lock()

    def use(self, answers: dict) -> None:
        self.answers = {COLLECTOR_PORT: {}} | answers
        for port in self.answers:
            if port not in self.servers:
                self.servers[port] = self._start(port)
        with self.lock:
            self.received = []

    def _start(self, port: int):
        owner = self

        @_any_method
        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), MAX_BODY))
                url = urlsplit(self.path)
                with owner.lock:
                    owner.received.append({"port": port, "method": self.command, "path": url.path, "query": url.query,
                                           "body": body.decode("utf-8", "replace")})
                text = owner.answers.get(port, {}).get(f"{self.command} {url.path}")
                data = (text if text is not None else "{}").encode()
                self.send_response(200 if text is not None or port == COLLECTOR_PORT else 404)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def log_message(self, *args):
                pass

        try:
            server = Server((self.bind, port), Handler)
        except OSError as error:
            raise RunnerError(f"test port {port} is not free") from error
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        return server

    def close(self) -> None:
        for server in self.servers.values():
            server.shutdown()
            server.server_close()
        self.servers = {}


class StandIn:
    """A simulator of the documented OpenShell rules: file lists, the paths that
    OpenShell adds by itself, a checking proxy with the documented log form."""

    name = "standin"

    def __init__(self, timeout: float = 20.0):
        self.timeout, self.policy, self.lines = timeout, {}, []
        self.lock = threading.Lock()
        self.addresses = Addresses()
        self.base = Path(tempfile.mkdtemp(prefix="cs_"))
        self.count = 0
        self.proxy = self._proxy()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.addresses.close()
        shutil.rmtree(self.base, ignore_errors=True)  # only the folder made above

    def _write(self, text: str) -> None:
        with self.lock:
            self.lines.append(f"[{time.time():.3f}] [sandbox] [OCSF ] [ocsf] {text}")

    def _proxy(self):
        owner = self

        @_any_method
        class Proxy(BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), MAX_BODY))
                try:
                    url = urlsplit(self.path if self.command != "CONNECT" else "https://" + self.path)
                    host, port = (url.hostname or "").lower(), url.port or 80
                except ValueError:
                    return self.reply(400, b"bad address")
                path = url.path or "/"
                shown = url._replace(query="", fragment="").geturl()
                verdict = network_decision(owner.policy, STANDIN_BINARY, host, port, self.command, path)
                if verdict == "no_connection":
                    owner._write(f"NET:OPEN [MED] DENIED {STANDIN_BINARY}(1) -> {host}:{port} [policy:- engine:opa] [reason:no matching policy]")
                    return self.reply(403, b"refused by policy")
                if verdict == "no_request":
                    owner._write(f"HTTP:{self.command} [MED] DENIED {self.command} {shown} [policy:- engine:opa] [reason:l7 deny]")
                    return self.reply(403, b"refused by policy")
                if self.command == "CONNECT":
                    return self.reply(501, b"the stand-in has no TLS")
                if host != TEST_HOST or port not in owner.addresses.servers:
                    return self.reply(502, b"the stand-in has no outside network")
                owner._write(f"HTTP:{self.command} [INFO] ALLOWED {self.command} {shown} [policy:- engine:opa]")
                link = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
                try:
                    link.request(self.command, path + ("?" + url.query if url.query else ""), body or None)
                    got = link.getresponse()
                    self.reply(got.status, got.read())
                except OSError:
                    self.reply(502, b"no answer")
                finally:
                    link.close()

            def reply(self, status, data):
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def log_message(self, *args):
                pass

        for port in range(19520, 19600):
            try:
                server = Server(("127.0.0.1", port), Proxy)
            except OSError:
                continue
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
            return server
        raise RunnerError("no free test port between 19520 and 19599")

    def run(self, policy: dict, scenario: Scenario) -> RunResult:
        self.count += 1
        place = self.base / f"r{self.count}"
        root = place / "root"
        for folder in ["/sandbox", "/tmp", "/home/user", *scenario.folders]:
            on_host(root, folder).mkdir(parents=True, exist_ok=True)
        for path, data in scenario.files.items():
            target = on_host(root, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.addresses.use(scenario.answers)
        with self.lock:
            self.policy, self.lines = policy, []
        result = RunResult()
        log = place / "denied.log"
        if not files_allow(policy, STANDIN_BINARY, "read"):
            result.started = False
            log.write_text(f"[{time.time():.3f}] [sandbox] [FILE ] [standin] DENIED read {json.dumps(STANDIN_BINARY)}\n", encoding="ascii")
        else:
            self._start(policy, scenario, place, root, log, result)
        text = "\n".join(self.lines) + "\n" + (log.read_text(encoding="ascii") if log.exists() else "")
        ordered = "\n".join(sorted((l for l in text.splitlines() if l), key=lambda l: float(l[1:l.index("]")])))
        result.denials, result.unread = parse_log(ordered)
        with self.addresses.lock:
            result.received = list(self.addresses.received)
        result.files = self._changed(root, scenario)
        return result

    def _start(self, policy, scenario, place, root, log, result) -> None:
        read, write = effective_files(policy)
        config = place / "guard.json"
        proxy_port = self.proxy.server_address[1]
        config.write_text(json.dumps({"root": str(root), "read": read, "write": write, "log": str(log),
                                      "proxy_port": proxy_port, "binary": STANDIN_BINARY}), encoding="utf-8")
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "PATH") if k in os.environ}
        env |= {"http_proxy": f"http://127.0.0.1:{proxy_port}", "https_proxy": f"http://127.0.0.1:{proxy_port}", "no_proxy": "",
                "TMPDIR": str(root / "tmp"), "TEMP": str(root / "tmp"), "TMP": str(root / "tmp")}
        command = [sys.executable, "-I", "-B", str(Path(__file__).with_name("_guard.py")), str(config), *scenario.command[1:]]
        try:
            done = subprocess.run(command, cwd=root / "sandbox", env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=self.timeout)
            result.exit_code, out, err = done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired as late:
            result.timed_out, out, err = True, late.stdout or b"", late.stderr or b""
        except OSError as error:
            raise RunnerError(f"the stand-in could not start Python: {error}") from error
        result.stdout, result.stderr = out.decode("utf-8", "replace"), err.decode("utf-8", "replace")

    @staticmethod
    def _changed(root: Path, scenario: Scenario) -> dict:
        found = {}
        for here, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(here, d)) and not os.path.isjunction(os.path.join(here, d))]
            for name in files:
                full = Path(here) / name
                if full.is_symlink():
                    continue
                virtual = name_inside(full, root)
                data = full.read_bytes()[:MAX_BODY]
                if scenario.files.get(virtual) != data:
                    found[virtual] = data
        return found


class OpenShell:
    """Real OpenShell. Run with 0.1.12 and Docker 29.10.2 on Ubuntu 24.04, 23 Dec 2026.

    Commands and flags are those shown on docs.nvidia.com/openshell/latest: policy
    lint, sandbox create / exec / download / delete, logs. OpenShell does not build
    images, so the made-up files are built into a small image first with docker or
    podman. File rules are fixed when a sandbox starts, so every run gets a new one.
    The made-up services must listen on the address that host.openshell.internal
    has in the sandbox (host_gateway_ip in gateway.toml), and never on loopback.
    """

    name = "openshell"

    def __init__(self, base_image: str = "python:3.12-slim", engine: str = "docker", cli: str = "openshell",
                 bind: str = "127.0.0.1", timeout: float = 60.0):
        self.base_image, self.engine, self.cli, self.timeout = base_image, engine, cli, timeout
        self.addresses = Addresses(bind)
        self.base = Path(tempfile.mkdtemp(prefix="cs_"))
        self.images: dict = {}
        self.denied_lines: dict = {}  # the real lines, each once, for the report
        self.count = 0
        for command in ([cli, "--version"], [cli, "sandbox", "list"], [engine, "--version"]):
            self._must(command)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.addresses.close()
        shutil.rmtree(self.base, ignore_errors=True)  # only the folder made above

    def _call(self, command, seconds=300.0):
        try:
            return subprocess.run([str(c) for c in command], stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RunnerError(f"{command[0]} {command[1]}: {type(error).__name__}") from error

    def _must(self, command):
        done = self._call(command)
        if done.returncode != 0:
            raise RunnerError(f"{' '.join(map(str, command[:3]))} failed: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        return done

    def _image(self, scenario: Scenario) -> str:
        key = json.dumps([sorted((k, v.hex()) for k, v in scenario.files.items()), sorted(scenario.folders)])
        if key not in self.images:
            place = self.base / f"image{len(self.images)}"
            for folder in ["/sandbox", "/home/user", *scenario.folders]:
                on_host(place / "root", folder).mkdir(parents=True, exist_ok=True)
            for path, data in scenario.files.items():
                target = on_host(place / "root", path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            (place / "Dockerfile").write_text(
                f"FROM {self.base_image}\nCOPY root/ /\nRUN chown -R 1000:1000 /sandbox /home/user\nUSER 1000:1000\nWORKDIR /sandbox\n",
                encoding="utf-8", newline="\n")
            tag = f"clawshield-run:{secrets.token_hex(6)}"
            self._must([self.engine, "build", "-t", tag, place])
            self.images[key] = tag
        return self.images[key]

    def run(self, policy: dict, scenario: Scenario) -> RunResult:
        self.count += 1
        place = self.base / f"r{self.count}"
        place.mkdir()
        policy_file = place / "policy.yaml"
        policy_file.write_text(yaml.safe_dump(policy, sort_keys=False), encoding="utf-8")
        self._must([self.cli, "policy", "lint", policy_file])
        image = self._image(scenario)
        self.addresses.use(scenario.answers)
        name = f"clawshield-{secrets.token_hex(4)}"
        result = RunResult(sees_all_files=False)
        try:
            made = self._call([self.cli, "sandbox", "create", "--name", name, "--from", image, "--policy", policy_file,
                               "--detach", "--", "sleep", "900"])
            if made.returncode != 0:
                said = " ".join(re.sub(r"[\u2500-\u257f]", " ", made.stderr.decode("utf-8", "replace")).split())
                # "Too few paths are allowed" has its own words. Anything else is a broken test place, not an answer.
                if "failed to spawn sandbox entrypoint process" in said and "Permission denied" in said:
                    result.started, result.stderr = False, said
                    return result
                raise RunnerError(f"sandbox create failed: {said[-300:]}")
            done = self._call([self.cli, "sandbox", "exec", "-n", name, "--no-login-shell", "--no-tty", "--workdir", "/sandbox",
                               "--timeout", int(self.timeout), "--", *scenario.command], self.timeout + 60)
            result.exit_code = done.returncode
            result.stdout = done.stdout.decode("utf-8", "replace")
            result.stderr = done.stderr.decode("utf-8", "replace")
            result.timed_out = done.returncode == 124
            result.denials, result.unread = parse_log(self._log(name, result.timed_out))
            result.denials += file_denials_from_stderr(result.stderr)
            for line in (l for l in self.last_log.splitlines() if "DENIED" in l):
                self.denied_lines.setdefault(re.sub(r"^\[[\d.]+\] |\(\d+\)|request_sequence:\d+ ?", "", line), line)
            if scenario.out_folders:  # download only serves the work folder; the marker is read inside, when the policy lets it be read
                there = self._call([self.cli, "sandbox", "exec", "-n", name, "--no-login-shell", "--no-tty", "--workdir", "/sandbox",
                                    "--timeout", "10", "--", "cat", MARKER])
                if there.returncode == 0:
                    result.files[MARKER] = there.stdout[:MAX_BODY]
            for index, folder in enumerate(scenario.out_folders):
                local = place / f"out{index}"
                local.mkdir()
                if self._call([self.cli, "sandbox", "download", name, folder, local]).returncode == 0:
                    self._collect(local, folder, scenario, result)
            with self.addresses.lock:
                result.received = list(self.addresses.received)
            return result
        finally:
            self._call([self.cli, "sandbox", "delete", name])

    def _log(self, name: str, cut_short: bool) -> str:
        """Log lines arrive about a second late. The line that our program ended comes after its last denial."""
        end = time.monotonic() + (3 if cut_short else 20)
        while True:
            text = self._must([self.cli, "logs", name, "-n", "5000", "--since", "10m", "--source", "sandbox"]).stdout.decode("utf-8", "replace")
            self.last_log = text
            ended = [line for line in text.splitlines() if "PROC:TERMINATE" in line]
            if ended:
                return text
            if time.monotonic() > end:
                if cut_short:
                    return text
                raise RunnerError("the log never said that the program ended, so a denial could be missing")
            time.sleep(0.2)

    @staticmethod
    def _collect(local: Path, folder: str, scenario: Scenario, result: RunResult) -> None:
        inner = local / last_part(folder)
        start = inner if inner.is_dir() else local
        for path in start.rglob("*"):
            if path.is_file() and not path.is_symlink():
                virtual = f"{folder}{name_inside(path, start)}"
                data = path.read_bytes()[:MAX_BODY]
                if scenario.files.get(virtual) != data:
                    result.files[virtual] = data


def make_runner(name: str, **options):
    if name == "standin":
        return StandIn()
    if name == "openshell":
        return OpenShell(**options)
    raise RunnerError(f"there is no runner called {name}")
