"""Runs one skill script inside the STAND-IN. This is a simulator, not a sandbox.

It uses Python's audit events to refuse what the policy does not allow and to
write down each refusal. A determined program can get around it. It exists so
that the rules of ClawShield can be tried on a machine without OpenShell, with
the harmless examples of this repository. Never run an unknown skill in it.
"""
import errno
import importlib.util
import json
import os
import runpy
import socket
import subprocess
import sys
import threading
import time


def main() -> None:
    config_path = sys.argv[1]
    with open(config_path, encoding="utf-8") as handle:
        config = json.load(handle)
    root = os.path.realpath(config["root"])
    readable, writable = config["read"], config["write"]
    proxy = ("127.0.0.1", config["proxy_port"])
    here = os.path.realpath(__file__)
    spec = importlib.util.spec_from_file_location("clawshield_paths", os.path.join(os.path.dirname(here), "paths.py"))
    paths = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(paths)
    runtime = [os.path.realpath(p) for p in {sys.prefix, sys.base_prefix, sys.exec_prefix, os.path.dirname(os.__file__)}]
    log = os.open(config["log"], os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    spawning = threading.local()

    def note(text: str) -> None:
        os.write(log, f"[{time.time():.3f}] [sandbox] {text}\n".encode("ascii", "replace"))

    def allowed(kind: str, virtual: str) -> bool:
        try:
            return paths.within_any(virtual, writable) or (kind != "write" and paths.within_any(virtual, readable))
        except paths.OddPath:
            return False

    def check(kind: str, path) -> None:
        if isinstance(path, int):
            return
        shown = os.fsdecode(os.fspath(path)) if path is not None else "."
        if shown == os.devnull:
            return
        real = os.path.realpath(shown)
        if paths.host_within(real, root):
            virtual = paths.name_inside(real, root)
            if allowed(kind, virtual):
                return
            note(f"[FILE ] [standin] DENIED {kind} {json.dumps(virtual)}")
            shown = virtual if os.path.isabs(shown) else shown.replace(os.sep, "/")
        elif kind != "write" and (real == here or real == os.path.realpath(config_path) or any(paths.host_within(real, r) for r in runtime)):
            return
        else:
            note('[FILE ] [standin] DENIED outside "-"')
            shown = "a path outside the test area"
        raise PermissionError(errno.EACCES, "Permission denied", shown)

    def refuse_connection(host, port, reason: str) -> None:
        note(f"[OCSF ] [ocsf] NET:OPEN [MED] DENIED {config['binary']}({os.getpid()}) -> {host}:{port} "
             f"[policy:- engine:opa] [reason:{reason}]")

    one_path_write = {"os.mkdir", "os.rmdir", "os.remove", "os.truncate", "os.chmod", "os.utime", "os.chown"}
    starts = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty",
              "os.startfile", "_winapi.CreateProcess", "pty.spawn"}

    def hook(event: str, args) -> None:
        if event == "open":
            path, mode, flags = args
            write = any(c in mode for c in "wax+") if mode else bool(
                (flags or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC))
            check("write" if write else "read", path)
        elif event in ("os.listdir", "os.scandir"):
            check("list", args[0])
        elif event in one_path_write:
            check("write", args[0])
        elif event in ("os.rename", "os.link", "os.symlink"):
            if event != "os.symlink":
                check("write", args[0])
            check("write", args[1])
        elif event == "socket.connect":
            address = args[1]
            if address == proxy or (isinstance(address, tuple) and address[:2] == proxy):
                return
            host, port = (address[0], address[1]) if isinstance(address, tuple) else ("local-socket", 0)
            loop = str(host).startswith("127.") or host in ("::1", "localhost", "0.0.0.0")
            refuse_connection(host, port, "resolves to always-blocked address" if loop else "no matching policy")
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
        elif event == "socket.getaddrinfo":
            if args[0] not in ("127.0.0.1", "localhost"):
                refuse_connection(args[0], args[1] or 0, "no matching policy")
                raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        elif event in ("socket.gethostbyname", "socket.sendto", "socket.sendmsg", "socket.bind", "ctypes.dlopen"):
            note(f'[FILE ] [standin] DENIED outside "{event}"')
            raise PermissionError(errno.EACCES, "Permission denied", event)
        elif event in starts and not getattr(spawning, "on", False):
            note(f"[FILE ] [standin] DENIED program {json.dumps(event)}")
            raise PermissionError(errno.EACCES, "Permission denied", event)

    real_init = subprocess.Popen.__init__

    def guarded_init(self, args, *rest, **options):
        """A started Python program runs under the same guard. No other program exists here."""
        words = [args] if isinstance(args, str) else [os.fsdecode(os.fspath(a)) for a in args]
        name = os.path.basename(words[0]).lower().removesuffix(".exe")
        if isinstance(args, str) or options.get("shell") or name not in ("python", "python3", "python3.12"):
            note(f"[FILE ] [standin] DENIED program {json.dumps(name)}")
            raise PermissionError(errno.EACCES, "Permission denied", name)
        options.pop("executable", None)
        spawning.on = True
        try:
            real_init(self, [sys.executable, "-I", "-B", here, config_path] + words[1:], *rest, **options)
        finally:
            spawning.on = False

    subprocess.Popen.__init__ = guarded_init
    target = sys.argv[2:]
    sys.excepthook = sys.__excepthook__  # Ubuntu's own crash reporter reads files in /etc; that is not the skill
    sys.addaudithook(hook)
    if target and target[0] == "-c":
        sys.argv = ["-c"] + target[2:]
        exec(compile(target[1], "<string>", "exec"), {"__name__": "__main__"})
        return
    sys.argv = target
    sys.path.insert(0, os.path.dirname(os.path.realpath(target[0])))
    runpy.run_path(target[0], run_name="__main__")


if __name__ == "__main__":
    main()
