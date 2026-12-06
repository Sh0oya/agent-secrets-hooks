"""Detectors for credentials pasted into text (prompts, tool output, replies).

Each detector has a stable id so it can be disabled in the config file.
Hits never carry the full value: only a short preview and a fingerprint.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass

_PLACEHOLDER = re.compile(
    r"(?i)(example|your[_-]?|changeme|change_me|placeholder|dummy|redacted|xxxx|\*\*\*|<[^>]*>|\$\{|^\$|\.\.\.)"
)


@dataclass(frozen=True)
class Detector:
    id: str
    label: str
    pattern: re.Pattern[str]
    group: int = 0  # regex group holding the secret value
    check_placeholder: bool = True
    in_output: bool = True  # also used on tool output and replies


@dataclass(frozen=True)
class Hit:
    detector: str
    label: str
    preview: str
    fingerprint: str


def _entropy(value: str) -> float:
    counts = Counter(value)
    total = len(value)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


DETECTORS: list[Detector] = [
    Detector(
        "private-key",
        "private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
        check_placeholder=False,
    ),
    Detector("aws-access-key", "AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    Detector("github-token", "GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"), 1),
    Detector("github-pat", "GitHub fine-grained token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{40,255})\b"), 1),
    Detector("gitlab-token", "GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"), 1),
    Detector("slack-token", "Slack token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"), 1),
    Detector(
        "slack-webhook",
        "Slack webhook URL",
        re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+)"),
        1,
    ),
    Detector("stripe-key", "Stripe secret key", re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b"), 1),
    Detector("anthropic-key", "Anthropic API key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"), 1),
    Detector(
        "openai-key",
        "OpenAI API key",
        re.compile(r"\b(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})\b"),
        1,
    ),
    Detector("google-api-key", "Google API key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), 1),
    Detector("huggingface-token", "Hugging Face token", re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b"), 1),
    Detector("npm-token", "npm token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), 1),
    Detector(
        "sendgrid-key",
        "SendGrid API key",
        re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
        1,
    ),
    Detector(
        "jwt",
        "JSON Web Token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        1,
    ),
    Detector(
        "connection-string",
        "connection string with a password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)://"
            r"[^\s:/@]+:([^\s@/]{3,})@[^\s/]+",
            re.IGNORECASE,
        ),
        1,
    ),
    Detector(
        "secret-assignment",
        "secret-looking assignment",
        re.compile(
            r"(?im)^[ \t]*(?:export[ \t]+)?([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|"
            r"PRIVATE_KEY|AUTH)[A-Z0-9_]*)[ \t]*[=:][ \t]*['\"]?([^\s'\"#]{12,})"
        ),
        2,
    ),
    Detector(
        "high-entropy",
        "high-entropy string that looks like a key",
        re.compile(r"(?<![\w/+=.-])((?!sha\d{3}-)[A-Za-z0-9+/_=-]{32,128})(?![\w/+=.-])"),
        1,
        in_output=False,
    ),
]

DETECTOR_IDS = [d.id for d in DETECTORS]


def _valid(detector: Detector, value: str) -> bool:
    if detector.check_placeholder and _PLACEHOLDER.search(value):
        return False
    if detector.id == "connection-string" and value.lower() in ("password", "pass", "secret", "pwd"):
        return False
    if detector.id == "secret-assignment":
        if _entropy(value) < 3.0 or not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            return False
    if detector.id == "high-entropy":
        classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
        if classes < 3 or _entropy(value) < 4.2:
            return False
    return True


def _preview(detector: Detector, value: str) -> str:
    if detector.id == "private-key":
        return "-----BEGIN … PRIVATE KEY-----"
    return f"{value[:4]}… ({len(value)} chars)"


def scan_text(text: str, disabled: set[str] | frozenset[str] = frozenset(), output: bool = False) -> list[Hit]:
    """Return credential-looking values found in ``text``."""
    if not text:
        return []
    hits: list[Hit] = []
    seen: set[str] = set()
    covered: list[tuple[int, int]] = []
    for detector in DETECTORS:
        if detector.id in disabled or (output and not detector.in_output):
            continue
        for match in detector.pattern.finditer(text):
            value = match.group(detector.group)
            start, end = match.span(detector.group)
            if any(s <= start and end <= e for s, e in covered):
                continue  # already reported by a more specific detector
            if not _valid(detector, value):
                continue
            fingerprint = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            covered.append((start, end))
            hits.append(Hit(detector.id, detector.label, _preview(detector, value), fingerprint))
    return hits


def describe(hits: list[Hit], limit: int = 3) -> str:
    parts = [f"{h.label} `{h.preview}` [{h.detector}]" for h in hits[:limit]]
    if len(hits) > limit:
        parts.append(f"and {len(hits) - limit} more")
    return "; ".join(parts)
