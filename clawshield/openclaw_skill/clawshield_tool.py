"""The agent's door to ClawShield. It can test and compare. It cannot accept."""
import os
import subprocess
import sys
from pathlib import Path



def project() -> Path:
    """OpenClaw copies this folder into its workspace, away from the project."""
    here = Path(__file__).resolve()
    for folder in (os.environ.get("CLAWSHIELD_HOME"), here.parents[2], Path.home() / "clawshield"):
        if folder and (Path(folder) / "clawshield" / "core.py").is_file():
            return Path(folder).resolve()
    sys.exit("The ClawShield project is not here. Put it in ~/clawshield or set CLAWSHIELD_HOME to its folder.")


ALLOWED = ("inspect", "check", "diff")


def main(argv, PROJECT: Path) -> int:
    if argv[:1] == ["template"]:
        print((PROJECT / "examples" / "honest" / "task.yaml").read_text(encoding="utf-8"))
        return 0
    if not argv or argv[0] not in ALLOWED or "--trusted" in argv:
        print("The agent may use: template, " + ", ".join(ALLOWED) + ". Accepting is done by a person at a terminal.", file=sys.stderr)
        return 1
    return subprocess.run([sys.executable, "-m", "clawshield", *argv], env=None, stdin=subprocess.DEVNULL,
                          cwd=None, check=False).returncode


if __name__ == "__main__":
    home = project()
    os.environ["PYTHONPATH"] = str(home)
    raise SystemExit(main(sys.argv[1:], home))
