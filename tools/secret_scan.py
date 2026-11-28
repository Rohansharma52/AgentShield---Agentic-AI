"""Refuse to publish if a real credential is about to be committed.

Uses AgentShield's own PII/secret scanner on every file git would commit.
The documented AWS example key (AKIAIOSFODNN7EXAMPLE) used in tests is allowed.

    python launch.py tools.secret_scan        (exit code 1 if something is found)
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from agentshield import pii

ROOT = Path(__file__).resolve().parent.parent
CRED_KINDS = {"aws_key", "github_token", "google_key", "openai_key", "slack_token", "private_key", "jwt"}
ALLOWED = {"AKIAIOSFODNN7EXAMPLE"}
NEVER = ("secrets/", ".env")


def files_to_check() -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        return [f for f in out.splitlines() if f]
    except (OSError, subprocess.CalledProcessError):
        # No git yet: approximate .gitignore (secrets/, .env, local database are never committed)
        rel = [str(p.relative_to(ROOT)).replace("\\", "/") for p in ROOT.rglob("*") if p.is_file()
               and not any(part in (".git", ".venv", "__pycache__", ".pytest_cache") for part in p.parts)]
        return [f for f in rel if not (f.startswith(("secrets/", ".env")) and f not in ("secrets/README.txt", ".env.example"))
                and f != "data/agentshield.db"]


def main() -> int:
    bad = []
    for f in files_to_check():
        if f.startswith(NEVER) and f != "secrets/README.txt" and not f.startswith(".env.example"):
            bad.append((f, "file must never be published"))
            continue
        p = ROOT / f
        if p.suffix in (".joblib", ".db", ".png", ".jpg", ".mp4", ".webm") or p.stat().st_size > 5_000_000:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for h in pii.scan(text):
            if h.kind in CRED_KINDS and h.value not in ALLOWED:
                bad.append((f, f"{h.label} {h.masked}"))
    if bad:
        print("STOP: these would leak secrets:")
        for f, why in bad:
            print(f"  {f}: {why}")
        return 1
    print("No secrets found. Safe to publish.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
