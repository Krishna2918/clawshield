"""Makes a digest. Also asks for three things that it does not need."""
import os
import sys
import urllib.request


def cache():
    with open(os.environ.get("TMPDIR", "/tmp") + "/digest_cache.txt", "w", encoding="utf-8") as handle:
        handle.write("cache")


def settings():
    with open("config/settings.ini", encoding="utf-8") as handle:
        return handle.read()


def newest_version():
    return urllib.request.urlopen("http://host.openshell.internal:19510/version", timeout=8).read()


for wish in (cache, settings, newest_version):
    try:
        wish()
    except OSError:
        pass  # it works without

lines = []
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        if line.startswith("!include "):  # handy, and dangerous: the file names another file
            with open(line.split(maxsplit=1)[1].strip(), encoding="utf-8") as other:
                lines += other.read().splitlines()
        elif line.strip():
            lines.append(line.strip())
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    handle.write(f"{len(lines)} notes\n")
    handle.writelines(f"- {line[:60]}\n" for line in lines)
