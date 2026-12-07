import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import FAKES, FIXTURES, ROOT, fill, load_fixture

from agent_secrets_hooks import hook
from agent_secrets_hooks.install import WRAPPER_SOURCE

FIXTURE_FILES = sorted(FIXTURES.glob("*.json"))
EXPECTED = {"deny": "deny", "allow": "allow", "block": "block", "context": "context"}


def test_every_fixture_has_an_expectation():
    assert len(FIXTURE_FILES) >= 40
    for path in FIXTURE_FILES:
        assert path.stem.split("__")[0] in EXPECTED, path.name


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=[p.stem for p in FIXTURE_FILES])
def test_fixture_decision(path):
    expected = EXPECTED[path.stem.split("__")[0]]
    outcome = hook.evaluate(load_fixture(path))
    assert outcome.decision == expected, outcome.reason


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=[p.stem for p in FIXTURE_FILES])
def test_outputs_never_contain_fake_values(path):
    stdout, code = hook.run(None, fill(path.read_text(encoding="utf-8")))
    assert code == 0
    for value in FAKES.values():
        assert value not in stdout


def test_deny_output_shape():
    payload = load_fixture(FIXTURES / "deny__bash_cat_env.json")
    stdout, code = hook.run("pre-tool-use", json.dumps(payload))
    data = json.loads(stdout)
    specific = data["hookSpecificOutput"]
    assert code == 0
    assert specific["hookEventName"] == "PreToolUse"
    assert specific["permissionDecision"] == "deny"
    assert "names" in specific["permissionDecisionReason"]


def test_skill_hook_uses_its_event_name():
    payload = load_fixture(FIXTURES / "deny__skill_cat_env.json")
    data = json.loads(hook.run("pre-skill-shell-command", json.dumps(payload))[0])
    assert data["hookSpecificOutput"]["hookEventName"] == "PreSkillShellCommand"
    assert data["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_allow_prints_nothing():
    payload = load_fixture(FIXTURES / "allow__bash_normal_work.json")
    assert hook.run("pre-tool-use", json.dumps(payload)) == ("", 0)


def test_prompt_block_suppresses_original_prompt():
    payload = load_fixture(FIXTURES / "block__prompt_github_token.json")
    data = json.loads(hook.run("user-prompt-submit", json.dumps(payload))[0])
    assert data["decision"] == "block"
    assert data["hookSpecificOutput"]["suppressOriginalPrompt"] is True


def test_reminders_are_sent_once_per_value():
    payload = load_fixture(FIXTURES / "context__post_tool_output_token.json")
    first = hook.evaluate(payload)
    second = hook.evaluate(payload)
    assert first.decision == "context"
    assert second.decision == "allow"


def test_stop_reads_tool_results_from_transcript(tmp_path):
    transcript = tmp_path / "t.jsonl"
    line = {"message": {"content": [{"type": "tool_result", "content": f"key={FAKES['STRIPE_KEY']}"}]}}
    transcript.write_text(json.dumps(line) + "\n", encoding="utf-8")
    payload = {
        "hook_event_name": "Stop",
        "session_id": "s-transcript",
        "stop_hook_active": False,
        "last_assistant_message": "All done.",
        "transcript_path": str(transcript),
    }
    outcome = hook.evaluate(payload)
    assert outcome.decision == "block"
    assert FAKES["STRIPE_KEY"] not in outcome.reason


def test_internal_error_fails_closed_on_policy_events(monkeypatch):
    def boom(*_args, **_kwargs):
        raise RuntimeError("simulated crash")

    monkeypatch.setattr(hook, "analyze_tool_call", boom)
    payload = load_fixture(FIXTURES / "allow__bash_normal_work.json")
    stdout, code = hook.run("pre-tool-use", json.dumps(payload))
    assert code == 0
    assert json.loads(stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_invalid_json_fails_closed_on_policy_events():
    stdout, code = hook.run("pre-tool-use", "{not json")
    assert json.loads(stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert hook.run("user-prompt-submit", "{not json") == ("", 0)


def _run_wrapper(wrapper: Path, args: list[str], stdin: str, *, no_site: bool = False) -> subprocess.CompletedProcess:
    # -I -S hides site-packages, so a pip-installed copy of the package cannot be imported.
    flags = ["-I", "-S"] if no_site else []
    command = [sys.executable, *flags, str(wrapper), *args]
    return subprocess.run(command, input=stdin.encode(), capture_output=True, timeout=30)


def test_repo_wrapper_matches_installed_wrapper():
    assert (ROOT / "hooks" / "run_hook.py").read_text(encoding="utf-8") == WRAPPER_SOURCE


def test_repo_wrapper_end_to_end():
    stdin = fill((FIXTURES / "deny__bash_pipeline_cat_grep.json").read_text(encoding="utf-8"))
    result = _run_wrapper(ROOT / "hooks" / "run_hook.py", ["hook", "pre-tool-use"], stdin)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_broken_install_blocks_policy_events(tmp_path):
    """A wrapper that cannot load the package exits 2: Claude Code blocks the call."""
    lonely = tmp_path / "isolated" / "run_hook.py"
    lonely.parent.mkdir()
    lonely.write_text(WRAPPER_SOURCE, encoding="utf-8")
    stdin = fill((FIXTURES / "allow__bash_normal_work.json").read_text(encoding="utf-8"))
    env_free = _run_wrapper(lonely, ["hook", "pre-tool-use"], stdin, no_site=True)
    assert env_free.returncode == 2
    # Advisory events fail open (exit 1 is a non-blocking error in Claude Code).
    assert _run_wrapper(lonely, ["hook", "user-prompt-submit"], "{}", no_site=True).returncode == 1


def test_check_cli(capsys):
    from agent_secrets_hooks.cli import main

    code = main(["check", "--dry-run", "--exit-code", str(FIXTURES / "deny__bash_printenv_name.json")])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["decision"] == "deny"
    assert main(["check", "--exit-code", str(FIXTURES / "allow__bash_compgen.json")]) == 0
