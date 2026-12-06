"""Hook entry point: event JSON on stdin -> decision JSON on stdout.

Policy events (PreToolUse, PreSkillShellCommand) fail closed: any internal
error becomes a deny. Advisory events (UserPromptSubmit, PostToolUse, Stop)
fail open, so a broken hook never locks you out of your own session.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import scan
from .config import load_policy
from .detect import Finding, Policy, analyze_tool_call

EVENT_ALIASES = {
    "pre-tool-use": "PreToolUse",
    "pre-skill-shell-command": "PreSkillShellCommand",
    "user-prompt-submit": "UserPromptSubmit",
    "post-tool-use": "PostToolUse",
    "stop": "Stop",
}
POLICY_EVENTS = {"PreToolUse", "PreSkillShellCommand"}
HEADER = "agent-secrets-hooks"


@dataclass
class Outcome:
    event: str
    decision: str  # "allow", "deny", "block" or "context"
    output: dict | None = None
    reason: str = ""


def normalize_event(name: str | None) -> str:
    if not name:
        return ""
    return EVENT_ALIASES.get(name.strip().lower(), name.strip())


# Messages


def deny_reason(findings: list[Finding]) -> str:
    lines = [f"{HEADER} blocked this call. Names are fine, values are not."]
    for finding in findings[:4]:
        lines.append(f"- {finding.message}")
    alternatives = []
    for finding in findings:
        if finding.alternative and finding.alternative not in alternatives:
            alternatives.append(finding.alternative)
    if alternatives:
        lines.append("Safe alternative (names only):")
        lines.extend(f"  {alt}" for alt in alternatives[:3])
    lines.append(
        "To use a secret, reference it by name in the command that needs it "
        '(for example "$STRIPE_API_KEY") instead of printing it.'
    )
    return "\n".join(lines)


def _deny(event: str, reason: str) -> Outcome:
    output = {
        "hookSpecificOutput": {
            "hookEventName": event,
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    return Outcome(event, "deny", output, reason)


# De-duplication of reminders


def _state_file(session_id: str) -> Path:
    digest = hashlib.sha256(session_id.encode("utf-8", "replace")).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / "agent-secrets-hooks" / f"{digest}.json"


def _new_hits(session_id: str, hits: list[scan.Hit]) -> list[scan.Hit]:
    """Keep only hits not already reported in this session. Stores fingerprints, never values."""
    if not session_id or not hits:
        return hits
    path = _state_file(session_id)
    try:
        seen = set(json.loads(path.read_text(encoding="utf-8")).get("seen", []))
    except (OSError, ValueError, AttributeError):
        seen = set()
    fresh = [h for h in hits if h.fingerprint not in seen]
    if fresh:
        seen.update(h.fingerprint for h in fresh)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"seen": sorted(seen)}), encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"{HEADER}: could not save reminder state ({exc})\n")
    return fresh


def _transcript_tool_results(path: str, max_bytes: int = 256_000) -> str:
    """Best effort: text of recent tool results in the transcript (internal format)."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            data = handle.read().decode("utf-8", "replace")
    except (OSError, TypeError):
        return ""
    chunks: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            if node.get("type") == "tool_result":
                chunks.append(json.dumps(node.get("content"), ensure_ascii=False))
                return
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for line in data.splitlines():
        try:
            walk(json.loads(line))
        except ValueError:
            continue
    return "\n".join(chunks)


def evaluate(payload: dict, event: str | None = None, policy: Policy | None = None) -> Outcome:
    event = normalize_event(event) or normalize_event(payload.get("hook_event_name"))
    policy = policy or load_policy(payload.get("cwd") if not os.environ.get("CLAUDE_PROJECT_DIR") else None)
    if event in POLICY_EVENTS:
        return _check_tool_call(event, payload, policy)
    if event == "UserPromptSubmit":
        return _check_prompt(payload, policy)
    if event == "PostToolUse":
        return _check_tool_output(payload, policy)
    if event == "Stop":
        return _check_before_stop(payload, policy)
    return Outcome(event or "unknown", "allow")


def _check_tool_call(event: str, payload: dict, policy: Policy) -> Outcome:
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    if event == "PreSkillShellCommand" and tool_name not in ("Bash", "PowerShell"):
        tool_name = "Bash"
    findings = analyze_tool_call(tool_name, tool_input, policy)
    if findings:
        return _deny(event, deny_reason(findings))
    return Outcome(event, "allow")


def _check_prompt(payload: dict, policy: Policy) -> Outcome:
    event = "UserPromptSubmit"
    if not policy.prompt_scan:
        return Outcome(event, "allow")
    hits = scan.scan_text(str(payload.get("prompt") or ""), policy.disabled_detectors)
    if not hits:
        return Outcome(event, "allow")
    reason = (
        f"{HEADER}: this prompt looks like it contains a credential ({scan.describe(hits)}). "
        "It was not sent to Claude. Keep the value in an environment variable or your secret manager "
        "and refer to it by name (for example $GITHUB_TOKEN). If this is a false positive, add the "
        'detector id to "disabled_detectors" in agent-secrets-hooks.json.'
    )
    output = {
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {"hookEventName": event, "suppressOriginalPrompt": True},
    }
    return Outcome(event, "block", output, reason)


def _check_tool_output(payload: dict, policy: Policy) -> Outcome:
    event = "PostToolUse"
    if not policy.output_scan:
        return Outcome(event, "allow")
    response = payload.get("tool_response")
    text = response if isinstance(response, str) else json.dumps(response, ensure_ascii=False)
    hits = _new_hits(str(payload.get("session_id") or ""), scan.scan_text(text, policy.disabled_detectors, output=True))
    if not hits:
        return Outcome(event, "allow")
    tool = payload.get("tool_name") or "tool"
    context = (
        f"{HEADER}: the output of this {tool} call appears to contain a secret value ({scan.describe(hits)}). "
        "Do not repeat, quote, store or commit it. Tell the user it may now be in the session transcript "
        "and suggest rotating it."
    )
    output = {"hookSpecificOutput": {"hookEventName": event, "additionalContext": context}}
    return Outcome(event, "context", output, context)


def _check_before_stop(payload: dict, policy: Policy) -> Outcome:
    event = "Stop"
    if payload.get("stop_hook_active") or not policy.output_scan:
        return Outcome(event, "allow")
    session = str(payload.get("session_id") or "")
    text = str(payload.get("last_assistant_message") or "")
    transcript = payload.get("transcript_path")
    if isinstance(transcript, str) and transcript:
        text += "\n" + _transcript_tool_results(os.path.expanduser(transcript))
    hits = _new_hits(session, scan.scan_text(text, policy.disabled_detectors, output=True))
    if not hits:
        return Outcome(event, "allow")
    reason = (
        f"{HEADER} review before you hand back: the recent conversation appears to contain a secret value "
        f"({scan.describe(hits)}). Do not repeat it. Tell the user plainly that it may now be stored in the "
        "session transcript and that rotating it is the safe option, then finish."
    )
    return Outcome(event, "block", {"decision": "block", "reason": reason}, reason)


def run(event: str | None, stdin_text: str) -> tuple[str, int]:
    """Return (stdout, exit_code) for one hook invocation."""
    name = normalize_event(event)
    try:
        payload = json.loads(stdin_text) if stdin_text.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("event JSON must be an object")
        outcome = evaluate(payload, name or None)
    except Exception as exc:  # noqa: BLE001 - a policy hook must never crash open
        name = name or "PreToolUse"
        if name in POLICY_EVENTS:
            reason = f"{HEADER} could not check this call ({type(exc).__name__}: {exc}); blocking to be safe."
            return json.dumps(_deny(name, reason).output), 0
        sys.stderr.write(f"{HEADER}: {type(exc).__name__}: {exc}\n")
        return "", 0
    if outcome.output is None:
        return "", 0
    return json.dumps(outcome.output), 0


def main(event: str | None = None) -> int:
    raw = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read().encode()
    stdout, code = run(event, raw.decode("utf-8", "replace"))
    if stdout:
        sys.stdout.write(stdout + "\n")
    return code
