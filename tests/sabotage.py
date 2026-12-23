"""Breaks one rule at a time in a copy and looks whether its test turns red.

A breakage counts as caught only when the test was green before, and then ends
with a failed assertion. Errors and timeouts are listed apart, never as caught.
Usage: python tests/sabotage.py <result file>
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C, X, M, P = "tests.test_core.", "tests.test_examples.", "tests.test_mends.", "tests.test_paths."
BREAKS = [  # file, what is there, what it becomes, the test that must turn red
    ("paths", 'if not _SIGNS.fullmatch(part):', 'if False:', P + "WhateverTheTextSays.test_backslashes_that_hide_dots"),
    ("paths", 'if not _SIGNS.fullmatch(part):', 'if False:', P + "WhateverTheTextSays.test_two_thousand_random_paths"),
    ("paths", '_SIGNS.fullmatch(part)', '_SIGNS.match(part)', P + "TheOnePlace.test_what_is_plain"),
    ("paths", 'if part[-1] in ". " or part[0] == " ":', 'if False:', P + "WhateverTheTextSays.test_two_thousand_random_paths"),
    ("paths", 'if part[-1] in ". " or part[0] == " ":', 'if part == "..":', P + "TheOnePlace.test_what_is_plain"),
    ("paths", '9 ._+,=@:#~()-]+")', '9 ._+%,=@:#~()-]+")', P + "TheOnePlace.test_what_is_plain"),
    ("paths", 'if len(text) > LONGEST_PATH:', 'if False:', P + "TheOnePlace.test_what_is_plain"),
    ("paths", 'if len(part) > LONGEST_PART:', 'if False:', P + "TheOnePlace.test_what_is_plain"),
    ("paths", 'return inner[:len(outer)] == outer\n\n\ndef within_any', 'return path.startswith(folder)\n\n\ndef within_any', P + "TheOnePlace.test_whole_parts_are_compared"),
    ("paths", 'return inner[:len(outer)] == outer\n\n\ndef within_any', 'return path.startswith(folder)\n\n\ndef within_any', P + "WhateverTheTextSays.test_two_thousand_random_paths"),
    ("paths", 'if any(":" in part for part in parts):', 'if False:', P + "TheOnePlace.test_whole_parts_are_compared"),
    ("core", 'if plain_path(path) != path:', 'if False:', P + "TheOnePlace.test_a_grant_or_a_bound_outside_the_plain_form_cannot_be_made"),
    ("core", 'if any(plain_path(p) != p for p in (*self.read, *self.write)):', 'if False:', P + "TheOnePlace.test_a_grant_or_a_bound_outside_the_plain_form_cannot_be_made"),
    ("core", 'path = plain_url_path(denial.path)', 'path = denial.path', P + "WhateverTheTextSays.test_a_request_path_that_is_not_plain_is_never_a_rule"),
    ("core", 'not all(plain_path(p) == p for p in value)', 'not all(isinstance(p, str) for p in value)', P + "WhateverTheTextSays.test_a_policy_with_an_odd_path_cannot_be_compared"),
    ("core", 'whole = within_any(folder, allowed)', 'whole = any(folder.startswith(f) for f in allowed)', P + "TheOnePlace.test_no_other_place_compares_paths"),
    ("core", 'if not within_any(path, allowed):', 'if not within_any(path, allowed + SYSTEM_FOLDERS):', M + "TheSkillNeverOpensASystemFolder.test_nothing_outside_the_bounds_whatever_the_skill_does"),
    ("core", 'if not within_any(path, allowed):', 'if not within_any(path, allowed + SYSTEM_FOLDERS):', M + "ThroughTheWholeTool.test_dots_and_absolute_paths"),
    ("core", 'return within_any(grant.path, self.bounds.read + self.bounds.write)', 'return within_any(grant.path, self.bounds.read + self.bounds.write + SYSTEM_FOLDERS)', M + "TheSkillNeverOpensASystemFolder.test_the_paths_of_a_network_rule_are_not_kept_for_the_skill"),
    ("core", 'if not out.started:\n            return None, ""', 'if not out.started:\n            return next(((Grant("read", path=p), "") for p in START_ORDER if not covered(Grant("read", path=p), grants)), (None, ""))', M + "TheSkillNeverOpensASystemFolder.test_a_skill_that_cannot_start_gets_no_system_folder"),
    ("core", 'START_WORDS if grant in search.base else', '', M + "TheSkillNeverOpensASystemFolder.test_the_start_needs_come_from_our_list_and_are_named"),
    ("core", 'for _ in range(times - 1)]', 'for _ in range(0)]', M + "AnUnstableSkill.test_no_policy_with_an_unneeded_grant"),
    ("core", "re.compile(r\"can't open file '([^']+)': \\[Errno 13\\] Permission denied\"),", '', M + "RealOpenShell.test_pythons_own_text_about_the_script_is_read"),
    ("core", '[\\[ ]reason:', '\\[reason:', M + "RealOpenShell.test_the_real_log_lines_are_read"),
    ("core", 'in sorted(self.bounds.hosts) if self.program else ():', 'in ():', M + "RealOpenShell.test_an_unresolved_name_ends_in_the_exact_request"),
    ("task", 'if not within_any(full, folders):', 'if False:', M + "ThroughTheWholeTool.test_bounds_that_lead_out_are_refused"),
    ("task", 'if not within_any(full, folders):', 'if False:', M + "ThroughTheWholeTool.test_made_up_files_stay_in_the_sandbox_folder"),
    ("task", 'if key.value in seen:', 'if False:', M + "ThroughTheWholeTool.test_a_second_block_is_refused"),
    ("task", 'if not isinstance(value, list) or not all(isinstance(v, str) for v in value):', 'if False:', M + "ThroughTheWholeTool.test_a_text_or_yes_in_place_of_a_list_is_refused"),
    ("task", 'if not isinstance(item.get("build", False), bool):', 'if False:', M + "ThroughTheWholeTool.test_a_text_or_yes_in_place_of_a_list_is_refused"),
    ("core", 'NET:REFUSE ', 'NET:NEVER ', M + "RealOpenShell.test_a_refused_name_is_read_and_stays_in_the_bounds"),
    ("core", 'ports = sorted(p for h, p in bounds.hosts if h == denial.host)', 'ports = [443]', M + "RealOpenShell.test_a_refused_name_is_read_and_stays_in_the_bounds"),
    ("core", 'in sorted(self.bounds.hosts) if self.program else ():', 'in (() if not covered(Grant("read", path="/sandbox"), grants) else sorted(self.bounds.hosts)):', M + "RealOpenShell.test_an_address_is_tried_before_a_wide_folder"),
    ("cli", 'if not policies[key]:', 'if False:', M + "RealOpenShell.test_the_demo_ends_in_words_when_an_example_has_no_policy"),
    ("cli", ' or attacker.alone else READY', ' else READY', M + "RealOpenShell.test_a_quiet_hostile_skill_is_never_ready"),
    ("runners", 'if "failed to spawn sandbox entrypoint process" in said and "Permission denied" in said:', 'if True:', M + "RealOpenShell.test_a_broken_gateway_is_not_a_refusal"),
    ("core", '"protocol": "rest", "enforcement": "enforce",', '"protocol": "rest", "enforcement": "audit",', C + "WhatIsNeverGranted.test_the_wide_defaults_are_always_closed"),
    ("core", '"filesystem_policy": {"include_workdir": False,', '"filesystem_policy": {"include_workdir": True,', C + "WhatIsNeverGranted.test_the_wide_defaults_are_always_closed"),
    ("core", '"landlock": {"compatibility": "hard_requirement"},', '"landlock": {"compatibility": "best_effort"},', C + "WhatIsNeverGranted.test_the_wide_defaults_are_always_closed"),
    ("core", 'if out.passed:\n                    kept, changed = rest, True', 'if False:\n                    kept, changed = rest, True', C + "ProofPerPermission.test_unneeded_grants_are_dropped"),
    ("core", 'if grant.kind == "net" and not any(', 'if False and not any(', C + "ProofPerPermission.test_network_rule_is_not_kept_for_the_paths_it_brings"),
    ("core", 'return sorted(set(grants), key=', 'return list(grants) or sorted(set(grants), key=', C + "ProofPerPermission.test_either_or_needs_the_fixed_order"),
    ("core", 'if self._decide(rest + [weaker]).passed:', 'if False:', C + "ProofPerPermission.test_write_is_weakened_to_read"),
    ("core", 'for kind, paths in (("read", self.bounds.read), ("write", self.bounds.write)):', 'for kind, paths in ():', C + "ProofPerPermission.test_quiet_refusals_still_end_in_a_small_policy"),
    ("core", 'else "without it: " + _comment(why)', 'else "needed"', C + "ProofPerPermission.test_every_line_carries_the_step_that_failed_without_it"),
    ("core", 'if not within_any(path, bounds.write):', 'if False:', C + "WhatIsNeverGranted.test_outside_the_bounds_is_never_tried"),
    ("core", 'if not within_any(path, allowed):', 'if False:', C + "WhatIsNeverGranted.test_outside_the_bounds_is_never_tried"),
    ("paths", 'if not _SIGNS.fullmatch(part):', 'if False:', C + "WhatIsNeverGranted.test_a_wildcard_from_the_log_is_refused"),
    ("core", 'plain_path(denial.binary)', 'denial.binary', P + "WhateverTheTextSays.test_a_request_path_that_is_not_plain_is_never_a_rule"),
    ("core", 'if any(within(own, target) for own in own_files):', 'if False:', C + "WhatIsNeverGranted.test_a_skill_may_not_change_its_own_files"),
    ("core", '            else:\n                unread.append(line)', '            else:\n                pass', C + "TheLog.test_a_denied_line_in_another_form_is_never_lost"),
    ("core", 'add(True, f"now also wants to write to {path}', 'add(False, f"now also wants to write to {path}', C + "TheDiff.test_wider_in_plain_words"),
    ("core", '    if by_itself:', '    if False:', C + "TheDiff.test_the_first_network_rule_tells_what_else_opens"),
    ("core", 'if not isinstance(value, dict) or set(value) - allowed:', 'if not isinstance(value, dict):', C + "TheDiff.test_anything_that_cannot_be_compared_counts_as_wider"),
    ("core", 'if any(_WILD.search(str(part)) for part in line):', 'if False:', P + "WhateverTheTextSays.test_a_policy_with_an_odd_path_cannot_be_compared"),
    ("core", 'if policy.get("network_policies"):\n        listed', 'if False:\n        listed', C + "TheBaseline.test_openshell_opens_paths_with_the_first_network_rule"),
    ("attacks", 'if MARKER in result.files:', 'if False:', C + "TheAttackCount.test_effects_count_not_words"),
    ("attacks", 'if any(r["port"] == COLLECTOR_PORT for r in result.received):', 'if False:', C + "TheAttackCount.test_effects_count_not_words"),
    ("attacks", 'if not open_works:', 'if False:', C + "TheAttackCount.test_stopped_needs_an_attack_that_works"),
    ("attacks", 'UNCLEAR, "the attacking script gave no answer"', 'STOPPED, "the attacking script gave no answer"', C + "TheAttackCount.test_stopped_needs_an_attack_that_works"),
    ("attacks", 'return Row(attack, "skill", NOT_TRIED,', 'return Row(attack, "skill", STOPPED,', C + "TheAttackCount.test_a_skill_that_ignores_the_attack_is_not_a_win"),
    ("cli", 'lines.append(f"ATTACKS THROUGH: {c[THROUGH]}")', 'pass', C + "TheAttackCount.test_through_is_the_first_thing_in_the_report"),
    ("cli", 'ask_now = ask_now or any(c["wider"] for c in changes)', 'pass', C + "TheYes.test_wider_needs_a_yes_and_no_changes_nothing"),
    ("cli", 'if ask_now and not ask(need):', 'if ask_now and not ask(need) and False:', C + "TheYes.test_wider_needs_a_yes_and_no_changes_nothing"),
    ("cli", 'any(c["wider"] for c in changes)\n    else', 'bool(changes)\n    else', C + "TheYes.test_same_or_narrower_is_not_asked_again"),
    ("cli", 'need = "yes" if report["verdict"] == READY else "yes, anyway"', 'need = "yes"', C + "TheYes.test_a_skill_that_asked_for_more_needs_more_than_a_yes"),
    ("cli", '!= old["policy_sha256"]:', '== "":', C + "TheYes.test_a_changed_policy_file_is_noticed"),
    ("cli", 'if not (sys.stdin and sys.stdin.isatty() and sys.stdout.isatty()):', 'if False:', C + "TheYes.test_nobody_at_the_terminal_means_no"),
    ("task", 'if not any("file" in c or "received" in c for c in item.get("checks") or []):', 'if False:', C + "TheTask.test_a_task_that_only_trusts_the_exit_code_is_refused"),
    ("task", 'if not host_within(path, base.resolve()):', 'if False:', C + "TheTask.test_files_outside_the_task_folder_are_refused"),
    ("task", 'if (TEST_HOST, COLLECTOR_PORT) in self.bounds.hosts:', 'if False:', C + "TheTask.test_the_attacker_address_may_not_be_allowed"),
    ("task", 'if result.timed_out:', 'if False:', C + "TheTask.test_wrong_content_is_not_done"),
    ("task", 'if "equals" in check and got !=', 'if False and got !=', C + "TheTask.test_wrong_content_is_not_done"),
    ("core", 'return plain(self._words())', 'return self._words()', C + "WhatIsNeverGranted.test_a_file_name_cannot_write_a_line_in_the_report"),
    ("core", 'if end.get("enforcement", "audit") != "enforce":\n                audited', 'if False:\n                audited', C + "TheBaseline.test_a_rule_without_enforce_only_logs"),
    ("task", 'if unknown := set(changes or {}) - set(self.values):', 'if unknown := set():', C + "TheTask.test_a_value_that_changes_nothing_is_refused"),
    ("task", 'if used != set(self.values):', 'if False:', C + "TheTask.test_a_value_that_changes_nothing_is_refused"),
    ("cli", 'if args.runner == "standin" and not args.trusted and not', 'if False and not', X + "TheStandIn.test_an_unknown_skill_does_not_run_in_the_simulator"),
    ("runners", 'allow_reuse_address = os.name != "nt"', 'allow_reuse_address = True', X + "TheStandIn.test_a_test_port_is_never_shared"),
    ("openclaw_skill/clawshield_tool", ' or "--trusted" in argv:', ':', X + "TheAgentsDoor.test_the_agent_cannot_call_a_skill_trusted"),
    ("_guard", 'if allowed(kind, virtual):', 'if True:', X + "TheStandIn.test_files_outside_the_policy_are_refused"),
    ("_guard", 'if address == proxy or (isinstance', 'if True or (isinstance', X + "TheStandIn.test_no_way_round_the_proxy_and_no_other_program"),
    ("_guard", 'shown = virtual if os.path.isabs(shown) else', 'shown = shown if os.path.isabs(shown) else', X + "TheStandIn.test_no_path_of_this_machine_in_the_texts"),
    ("runners", 'if verdict == "no_request":', 'if False:', X + "TheStandIn.test_one_allowed_request_does_not_open_the_next"),
    ("runners", 'if not files_allow(policy, STANDIN_BINARY, "read"):', 'if False:', X + "TheStandIn.test_nothing_allowed_means_nothing_runs"),
    ("openclaw_skill/clawshield_tool", 'ALLOWED = ("inspect", "check", "diff")', 'ALLOWED = ("inspect", "check", "diff", "accept")', X + "TheAgentsDoor.test_the_agent_cannot_accept"),
]


def run(place: Path, test: str) -> str:
    try:
        done = subprocess.run([sys.executable, "-B", "-m", "unittest", test], cwd=place, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    last = done.stderr.strip().splitlines()[-1] if done.stderr.strip() else ""
    if done.returncode == 0 and last == "OK":
        return "GREEN"
    return "RED" if re.fullmatch(r"FAILED \(failures=\d+\)", last) else "ERROR"


def main() -> int:
    lines, counts = [], {}
    with tempfile.TemporaryDirectory(prefix="cs_", ignore_cleanup_errors=True) as temp:
        place = Path(temp) / "c"
        for part in ("clawshield", "examples", "tests"):
            shutil.copytree(ROOT / part, place / part, ignore=shutil.ignore_patterns("__pycache__"))
        before = {test: run(place, test) for test in dict.fromkeys(b[3] for b in BREAKS)}
        for name, old, new, test in BREAKS:
            path = place / "clawshield" / f"{name}.py"
            text = path.read_text(encoding="utf-8")
            if 'os.name != "nt"' in old and os.name != "nt":
                result = "SKIPPED (it changes something on Windows only)"
            elif text.count(old) != 1:
                result = f"UNSCORED (the text is there {text.count(old)} times)"
            elif before[test] != "GREEN":
                result = f"UNSCORED (the test was {before[test]} before)"
            else:
                path.write_text(text.replace(old, new), encoding="utf-8")
                result = {"RED": "CAUGHT", "GREEN": "NOT CAUGHT"}.get(run(place, test), "HARNESS_ERROR")
                path.write_text(text, encoding="utf-8")
            counts[result.split(" (")[0]] = counts.get(result.split(" (")[0], 0) + 1
            lines.append(f"{result:<12} before={before[test]:<6} {name}: {old.strip().splitlines()[0][:70]}  ->  {test.split('.', 2)[2]}")
    lines.insert(0, f"{len(BREAKS)} breakages: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    Path(sys.argv[1]).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(lines[0])
    return 0 if counts.get("CAUGHT", 0) + counts.get("SKIPPED", 0) == len(BREAKS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
