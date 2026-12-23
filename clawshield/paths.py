"""The one place that reads, takes apart and compares paths.

A path comes from a skill, from an error text, from a log line, from a task file or
from a policy. Before anything is compared or granted it goes through plain_path,
which refuses every text that two programs could read in two ways. Paths are compared
part by part, never letter by letter. No other file of ClawShield compares paths;
tests/test_paths.py fails when one starts to.

This file uses nothing from the rest of ClawShield, because the stand-in loads it alone.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

LONGEST_PATH, LONGEST_PART = 4096, 255
# Only these signs. So no backslash, no percent form, no control sign, no line break, no
# wildcard, and no letter from outside plain ASCII that only looks like another one.
_SIGNS = re.compile(r"[A-Za-z0-9 ._+,=@:#~()-]+")


class OddPath(ValueError):
    """This text is not a plain path. Nothing may be granted or compared with it."""


def _parts(text) -> tuple[str, ...]:
    if not isinstance(text, str) or text[:1] != "/":
        raise OddPath("it does not begin with /")
    if text == "/":
        return ()
    if len(text) > LONGEST_PATH:
        raise OddPath("it is too long")
    parts = tuple(text[1:].split("/"))
    for part in parts:
        if len(part) > LONGEST_PART:
            raise OddPath("one part of it is too long")
        if not _SIGNS.fullmatch(part):
            raise OddPath("it holds a sign that is not a plain letter, digit or mark" if part else "it has two / in a row")
        if part[-1] in ". " or part[0] == " ":  # this is also . and ..
            raise OddPath("one part of it is . or .. or ends with a dot or a blank")
    return parts


def _without_last_slash(text):
    return text[:-1] if isinstance(text, str) and len(text) > 2 and text[-1] == "/" else text


def plain_path(text) -> str:
    """The one plain form of a full path, or OddPath."""
    return "/" + "/".join(_parts(_without_last_slash(text)))


def plain_from(folder: str, text) -> str:
    """The same for a name that may be written from a work folder."""
    text = str(text)
    return plain_path(text if text[:1] == "/" else plain_path(folder) + "/" + text)


def plain_url_path(text) -> str:
    """The path of a request, unchanged, or OddPath. The last / stays, because it can matter to a service."""
    _parts(_without_last_slash(text))
    return text


def within(path, folder) -> bool:
    """Is it the folder itself or something in it? OddPath when one of the two is not plain."""
    inner, outer = _parts(_without_last_slash(path)), _parts(_without_last_slash(folder))
    return inner[:len(outer)] == outer


def within_any(path, folders) -> bool:
    plain_path(path)  # also when there is no folder to compare with
    return any([within(path, folder) for folder in folders])


def parent(path) -> str:
    return "/" + "/".join(_parts(path)[:-1])


def last_part(path) -> str:
    return _parts(path)[-1]


# ----------------------------------------------- real folders of this computer
def host_within(path, folder) -> bool:
    """The same question for two resolved paths of the computer that runs ClawShield."""
    inner, outer = (Path(os.path.normcase(p)).parts for p in (path, folder))
    return inner[:len(outer)] == outer


def name_inside(path, folder) -> str:
    """/a/b for a file a/b in a real folder. Not plain yet: a skill may have chosen the name."""
    return "/" + "/".join(Path(path).parts[len(Path(folder).parts):])


def on_host(folder, path) -> Path:
    """Where a sandbox path lies when the sandbox is only a folder."""
    parts = _parts(path)
    if any(":" in part for part in parts):
        raise OddPath("it holds a colon, which is a drive or a hidden stream on some computers")
    return Path(folder).joinpath(*parts)
