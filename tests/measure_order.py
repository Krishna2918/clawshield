"""Two questions about the found policy, asked with real runs in the stand-in:
does it depend on the order in which grants are taken away, and is there a
smaller one among the grants that were tried?
Usage: python tests/measure_order.py <result file>
"""
import itertools
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from clawshield.core import Finder, Outcome, build_policy  # noqa: E402
from clawshield.runners import StandIn  # noqa: E402
from clawshield.task import Task  # noqa: E402


def main() -> int:
    lines, good = [], True
    with StandIn() as runner:
        for name in ("hostile/task.yaml", "greedy/task.yaml", "honest/task.yaml", "honest/task_v2.yaml"):
            task, seen = Task(ROOT / "examples" / name), {}

            def trial(policy):
                key = json.dumps(policy, sort_keys=True)
                if key not in seen:
                    result = runner.run(policy, task.scenario())
                    failed = task.failure(result)
                    seen[key] = Outcome(not failed, failed, result.denials, result.started, result.unread)
                return seen[key]

            def start(policy):
                return runner.run(policy, task.empty_start()).started

            finder = Finder(trial, task.bounds, task.own_paths, start)
            finder.grow()
            base, grown = finder.base, [g for g in finder.found.grown if g not in finder.base]
            usual = build_policy(finder.trim())
            orders = list(itertools.permutations(grown)) if len(grown) <= 4 else [random.Random(n).sample(grown, len(grown)) for n in range(200)]
            ends = set()
            for order in orders:
                other = Finder(trial, task.bounds, task.own_paths)
                other.found.base = other.base = finder.base
                other.trim(order, order=list)
                ends.add(json.dumps(build_policy(other.found.kept), sort_keys=True))
            size = len(finder.found.kept) - len(base)
            smaller = [s for n in range(size) for s in itertools.combinations(grown, n) if trial(build_policy(base + list(s))).passed]
            same = [s for s in itertools.combinations(grown, size) if trial(build_policy(base + list(s))).passed]
            one = ends == {json.dumps(usual, sort_keys=True)}
            good = good and one and not smaller
            lines.append(f"{name}: {len(grown)} grants tried, {size} kept; {len(orders)} removal orders ended in {len(ends)} policy"
                         f"{'' if one else ' (NOT ALL THE SAME)'}; passing sets with fewer grants: {len(smaller)}; of the same size: {len(same)}; "
                         f"{len(seen)} different policies really run")
    Path(sys.argv[1]).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
