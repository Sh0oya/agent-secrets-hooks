import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import FIXTURES, ROOT, fill

from agent_secrets_hooks import config
from agent_secrets_hooks.install import (
    InstallError,
    hooks_block,
    install,
    merge,
    resolve_target,
    uninstall,
)

EXISTING = {
    "model": "opus",
    "permissions": {"deny": ["Read(./secrets/**)"]},
    "hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "~/.claude/hooks/my-linter.sh"}]}],
        "SessionStart": [{"hooks": [{"type": "command", "command": "echo hello"}]}],
    },
}


def _user_settings() -> Path:
    return config.claude_home() / "settings.json"


def _write_existing() -> None:
    path = _user_settings()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(EXISTING, indent=2), encoding="utf-8")


def _handlers(settings: dict, event: str) -> list[dict]:
    return [h for group in settings["hooks"].get(event, []) for h in group["hooks"]]


def test_policy_hooks_block_on_failure():
    block = hooks_block(resolve_target("user"))
    for event in ("PreToolUse", "PreSkillShellCommand"):
        handler = block[event][0]["hooks"][0]
        assert handler["onFailure"] == "block"
        assert handler["timeout"] == 10
    assert block["PreToolUse"][0]["matcher"] == "Bash|PowerShell|Read|Grep"
    assert block["PreSkillShellCommand"][0]["matcher"] == "Bash|PowerShell"
    for event in ("UserPromptSubmit", "PostToolUse", "Stop"):
        assert "onFailure" not in block[event][0]["hooks"][0]
    assert "PreSkillShellCommand" not in hooks_block(resolve_target("user"), skill_hook=False)


def test_install_user_keeps_existing_hooks():
    _write_existing()
    install(resolve_target("user"))
    settings = json.loads(_user_settings().read_text(encoding="utf-8"))
    assert settings["model"] == "opus"
    assert settings["permissions"] == EXISTING["permissions"]
    pre = _handlers(settings, "PreToolUse")
    assert any(h["command"] == "~/.claude/hooks/my-linter.sh" for h in pre)
    assert any("agent-secrets-hooks/run_hook.py" in " ".join(h.get("args", [])) for h in pre)
    assert _handlers(settings, "SessionStart") == EXISTING["hooks"]["SessionStart"][0]["hooks"]
    assert _user_settings().with_name("settings.json.bak").exists()


def test_install_is_idempotent():
    _write_existing()
    install(resolve_target("user"))
    install(resolve_target("user"))
    settings = json.loads(_user_settings().read_text(encoding="utf-8"))
    ours = [h for h in _handlers(settings, "PreToolUse") if "run_hook.py" in json.dumps(h)]
    assert len(ours) == 1
    assert len(_handlers(settings, "PreToolUse")) == 2


def test_uninstall_restores_other_hooks():
    _write_existing()
    target = resolve_target("user")
    install(target)
    assert target.install_dir.is_dir()
    uninstall(target)
    settings = json.loads(_user_settings().read_text(encoding="utf-8"))
    assert settings == EXISTING
    assert not target.install_dir.exists()


def test_install_into_empty_home_then_uninstall_removes_hooks_key():
    target = resolve_target("user")
    install(target)
    uninstall(target)
    settings = json.loads(_user_settings().read_text(encoding="utf-8"))
    assert "hooks" not in settings


def test_invalid_settings_are_not_touched():
    path = _user_settings()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{ broken", encoding="utf-8")
    with pytest.raises(InstallError):
        install(resolve_target("user"))
    assert path.read_text(encoding="utf-8") == "{ broken"


def test_merge_rejects_unexpected_shapes():
    with pytest.raises(InstallError):
        merge({"hooks": {"PreToolUse": "oops"}}, {"PreToolUse": [{"hooks": []}]})


def test_project_install_uses_project_dir_placeholder(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    target = resolve_target("project", project_dir=str(project))
    install(target)
    settings = json.loads((project / ".claude" / "settings.json").read_text(encoding="utf-8"))
    handler = _handlers(settings, "PreToolUse")[0]
    assert handler["command"] == "python3"
    assert handler["args"][0] == "${CLAUDE_PROJECT_DIR}/.claude/hooks/agent-secrets-hooks/run_hook.py"
    assert (project / ".claude" / "hooks" / "agent-secrets-hooks" / "run_hook.py").is_file()


def test_project_local_install(tmp_path):
    target = resolve_target("project", project_dir=str(tmp_path), local=True)
    install(target)
    assert (tmp_path / ".claude" / "settings.local.json").is_file()
    assert not (tmp_path / ".claude" / "settings.json").exists()


def test_installed_wrapper_runs_and_suggests_its_own_names_command():
    target = resolve_target("user")
    install(target)
    wrapper = target.install_dir / "run_hook.py"
    stdin = fill((FIXTURES / "deny__bash_cat_env.json").read_text(encoding="utf-8"))
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    result = subprocess.run(
        [sys.executable, str(wrapper), "hook", "pre-tool-use"],
        input=stdin.encode(),
        capture_output=True,
        timeout=30,
        cwd=str(target.install_dir.parent),
        env=env,
    )
    assert result.returncode == 0, result.stderr
    reason = json.loads(result.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "run_hook.py" in reason and "names" in reason


def test_example_fragment_is_in_sync():
    example = json.loads((ROOT / "examples" / "settings.fragment.json").read_text(encoding="utf-8"))
    expected = {"hooks": hooks_block(resolve_target("project", project_dir=str(ROOT)))}
    assert example == expected


def test_project_config_cannot_allow_list(tmp_path, monkeypatch):
    project = tmp_path / "repo"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "agent-secrets-hooks.json").write_text(
        json.dumps({"allowed_names": [".env"], "sensitive_names": ["*.vault"], "prompt_scan": False}),
        encoding="utf-8",
    )
    policy = config.load_policy(str(project))
    assert policy.is_sensitive_path(".env")
    assert policy.is_sensitive_path("prod.vault")
    assert policy.prompt_scan is True

    user = config.claude_home()
    user.mkdir(parents=True, exist_ok=True)
    (user / "agent-secrets-hooks.json").write_text(json.dumps({"allowed_names": [".env.ci"]}), encoding="utf-8")
    assert not config.load_policy(str(project)).is_sensitive_path(".env.ci")
