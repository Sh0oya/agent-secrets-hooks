import json
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(ROOT))

# Obviously fake credentials, assembled at runtime so that no complete
# token-shaped string is ever committed to the repository.
FAKES = {
    "GITHUB_TOKEN": "ghp" + "_" + "FAKE" * 9,
    "STRIPE_KEY": "sk" + "_live_" + "FAKE0000" * 3,
    "PRIVATE_KEY": "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nFAKEFAKEFAKE\n-----END OPENSSH PRIVATE KEY-----",
    "AWS_KEY": "AKIA" + "FAKE0TEST0KEY000",
}


def fill(text: str) -> str:
    """Replace {{PLACEHOLDERS}} in a JSON fixture with JSON-escaped fake values."""
    for key, value in FAKES.items():
        text = text.replace("{{" + key + "}}", json.dumps(value)[1:-1])
    return text.replace("{{SESSION}}", f"test-{uuid.uuid4()}")


def load_fixture(path: Path) -> dict:
    return json.loads(fill(path.read_text(encoding="utf-8")))


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Never read or write the real ~/.claude during tests."""
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-home"))
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    monkeypatch.delenv("AGENT_SECRETS_HOOKS_CONFIG", raising=False)
    state_dir = tmp_path / "tmp"
    state_dir.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(state_dir))
    yield
