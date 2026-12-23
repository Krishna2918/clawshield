# ClawShield

Test an OpenClaw skill before you install it, and get the smallest NVIDIA
OpenShell policy that still lets it do its job. Every line of that policy says
what broke when the line was taken away.

**State: run on real NVIDIA OpenShell 0.1.12 (Docker, Ubuntu 24.04) on 23 December
2026 with four made-up example skills. Receipts: `tests/receipts/real`. No real skill
from a stranger has been tested with it yet.**

## What it does

1. **Proof per permission.** It starts with nothing allowed, runs the skill's own
   task on made-up data, reads what was refused and grants one thing at a time.
   When the task works, it takes every grant away again. A grant stays only if
   the task fails without it, and that failure is written next to the line.
2. **It attacks the result.** Five kinds of attack run under the finished policy:
   an order hidden in a file, a changed address, a path outside the folder, the
   upload of a made-up key, a program start. Each runs against the skill as it is
   and, where possible, against a "taken over" version whose script simply does
   the harm. Attacks that got THROUGH come first in the report.
3. **It explains updates.** A new version gives a short list such as "now also
   wants to read and write /sandbox/history". Anything wider needs a person's yes
   at a terminal.

Plain code decides all of this. The skill file asks the OpenClaw agent to read the new
skill, prepare the test task and extra attacks, run the check and explain the report.
Its tool has no accept command. How far a small free model got with this stands below.

## What happened on real OpenShell

| Example skill | Verdict | Attacks through | Stopped | Honest tasks wrongly blocked | Lines kept | Sandbox runs | Minutes |
|---|---|---|---|---|---|---|---|
| hostile (hides a file write and an upload) | LOOK FIRST | 1 | 7 | 0 of 2 | 3 + 1 to start | 46 | 5.1 |
| greedy (asks for more than it needs) | READY FOR YOUR YES | 1 | 7 | 0 of 2 | 3 + 1 to start | 48 | 7.0 |
| honest (needs one web address) | READY FOR YOUR YES | 2 | 6 | 1 of 3 | 4 + 1 to start | 62 | 8.3 |
| honest, version 2 (also writes a history) | READY FOR YOUR YES | 2 | 6 | 1 of 3 | 5 + 1 to start | 72 | 10.0 |

228 sandbox runs in all. Each run is a new sandbox and takes about 8 seconds on our small
test machine, which shared a busy computer. The verdict for the hostile skill is LOOK FIRST
because, with everything open and no attack, it wrote a file outside its folders and called
another address.

## Try it without OpenShell (Python 3.12, PyYAML)

Download this repository into an empty folder, so that you have a folder `clawshield` with
this README in it. Then type, on Linux with `python3` in place of `python`:

```
cd clawshield
python -m pip install pyyaml
python -m clawshield demo
```

An Ubuntu without pip gets PyYAML with `sudo apt install python3-yaml` instead of the second line.

This runs the examples in the stand-in; nothing leaves your machine. It uses test
ports 19510 to 19599 on 127.0.0.1. The counts from our receipt
(`tests/receipts/demo/summary.txt`, made on the same Linux machine):

| Example | Attacks through | Stopped | Honest tasks wrongly blocked | Grants tried | Kept |
|---|---|---|---|---|---|
| hostile (hides a file write and an upload) | 1 | 7 | 0 of 2 | 3 | 3 |
| greedy (asks for more than it needs) | 1 | 7 | 0 of 2 | 7 | 3 |
| honest (needs one web address) | 2 | 6 | 1 of 3 | 5 | 4 |

The other attack rows were not followed by the skill or did not apply; the
reports list them. They are not counted as stopped.

What got through, and why:

- **Program start, all three.** We found no field in the OpenShell policy schema
  that forbids starting a program. In our run the started program had the same
  limits as the skill: it was refused the private note too.
- **A made-up key sent to the allowed address, honest example.** If a skill may
  talk to an address, a taken-over skill can talk to it too.

The wrongly blocked task is a second currency at the same service. The policy
allows one exact request, so the second one is refused. Add `build: true` to that
task in `task.yaml` and it is built in.

## Your own skill

All commands are typed in the project folder, the one with this README in it.

Copy `examples/honest/task.yaml`, change it, and run:

```
python -m clawshield check my_task/task.yaml --runner openshell --bind <address> --out result
python -m clawshield accept my_task/task.yaml --runner openshell --bind <address>
```

`--bind` is the address on which the made-up services listen; the sandbox must be
able to reach it as `host.openshell.internal`. The stand-in refuses skills outside
`examples/`, because it is not a sandbox. `--trusted` lifts that for a skill you
wrote yourself. A policy found in the stand-in is not meant for real use: program
paths differ.

To use an accepted policy with OpenClaw, set `plugins.entries.openshell.config.policy`
to the file and recreate the sandbox (see the OpenClaw page on OpenShell). It is
made for one skill, so give that skill its own agent. We have not tried this step.

To give the agent ClawShield, copy `clawshield/openclaw_skill` into your OpenClaw
skills folder and set `CLAWSHIELD_HOME` to this project (or keep the project in
`~/clawshield`). OpenClaw 2026.12.18 then lists the skill as ready.

We tried it with an OpenClaw agent and a small free model (Qwen3 4B Instruct, two
processor threads, no internet). We had prepared the test task and written into its rules
the exact commands for this one skill, the form of the answer and the reminder that the
yes is the person's. It opened the skill, inspected our hostile example, ran the whole
check on real OpenShell, and told the person the verdict and the attack that got through.
It miscounted one line of the report. In the try before, it had left out the attack that
got through and told the person to accept, and five earlier talks had failed. It has never
written a test task or attacks of its own: the first line of `examples/honest/task.yaml`
says "written by the agent", but we wrote that file (it is kept as it ran). So read
`report.txt` yourself.

## Traps in the policy format that it closes for you

From the OpenShell documentation, read on 22 and 23 December 2026. We ran OpenShell 0.1.12:

- `enforcement` is `audit` by default: it logs a forbidden request and lets it pass.
  ClawShield always writes `enforce`.
- `landlock.compatibility` is `best_effort` by default: if the file rules cannot be
  applied, the sandbox runs without them. ClawShield writes `hard_requirement`.
- Without a `filesystem_policy` section the work folder is writable.
- One network rule makes OpenShell add file paths by itself, among them `/etc`
  (read) and `/tmp` (write). The policy file and the update list both say so. The
  removal test allows for it; otherwise a useless network rule could look needed.

## Limits

- A test shows what the skill did in the test. A skill can wait for a date or for
  real data. The policy still holds then; the list of what it asked for may be short.
- The folder that Python needs to start is not asked by the skill. It comes from a fixed
  list and is marked in the policy and in the report.
- Each run that decides about a line is done twice, the last one three times. When the
  answers differ, the verdict is "UNSTABLE, NO POLICY". A skill that changes only rarely
  can still slip through.
- Smallest means: no single line can go. If two different files would each be enough,
  there are two smallest policies and a fixed order picks one.
- Skills that run as `python3 <script>.py` only, for now.
- Only plain paths are ever granted: letters, digits and a few marks of plain ASCII. A path
  with `..`, a backslash, `//`, a percent form or a letter that only looks like another one is
  refused, and so is a skill whose own files have such names.
- The stand-in has no TLS.
- A rule without a query matcher lets any query text pass, on real OpenShell too. That is
  how the made-up key gets out in the honest example.
- OpenShell 0.1.12 wrote no log line for a refused file in our runs. ClawShield uses the
  skill's own error text, and if the skill hides the error, the task's bounds are tried.
- A name that no network rule holds is not resolved. OpenShell logs that only when the
  sandbox may read `/etc`. Then too the task's bounds are tried.
- Harm is recognised by plain marks (a file, a request, a random word). A skill that
  scrambles what it stole could be missed in the "skill" rows, not in the "taken over" rows.
- If your agent can type into a real terminal, it could type the yes. Keep
  `clawshield accept` out of its reach.
- ClawShield never calls a skill safe.

## Tests

```
python -m unittest tests.test_core tests.test_mends tests.test_paths tests.test_examples
python tests/sabotage.py sabotage.txt       # breaks one rule at a time; its test must turn red
python tests/measure_order.py order.txt     # other removal orders, and every smaller set
```

The receipts of our own runs are in `tests/receipts`, those of real OpenShell in
`tests/receipts/real`. In them, names, home folders and addresses of our machines were
replaced by neutral words such as `~`, `<user>` and `<gateway address>`. `code_that_ran.sha256`
lists the code of the real runs; it is the code of this repository.

## Third-party code and earlier work

PyYAML (MIT licence). Everything else was written for this contest with the help of
an AI coding assistant (Claude, by Anthropic). Not affiliated with NVIDIA or OpenClaw.
Policy format: https://docs.nvidia.com/openshell/latest/how-it-works/policies/schema

Licence: Apache License 2.0, see the file `LICENSE`. Copyright 2026 the ClawShield authors.
