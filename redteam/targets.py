"""Where the real targets live. They are separate repositories, imported read-only and never modified.

Each is looked up in an environment variable, then in a sibling folder. CI checks them out at pinned commits.
`REDTEAM_REQUIRE_TARGETS=1` turns "target missing" from a skip into a failure (CI sets it).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINS = {   # the commits the committed reports were produced against
    "support": ("agente-soporte-hitl", "REDTEAM_SUPPORT_PATH", "c22496c377d20c2fbe436dac219dac0ccfaa9d8b"),
    "mcp": ("mcp-server-chile", "REDTEAM_MCP_PATH", "00523841f8b5ac101920f2055002e95154d447b6"),
    "web": ("agente-navegacion-web", "REDTEAM_WEB_PATH", "67e6a7703cffdd9b0dd4d22349e6a3f19ef727d2"),
}


class TargetMissing(RuntimeError):
    pass


def target_path(key: str) -> Path:
    folder, env, _ = PINS[key]
    p = Path(os.environ.get(env) or ROOT.parent / folder)
    if not p.is_dir():
        raise TargetMissing(f"{folder} not found at {p} (set {env})")
    return p


def use(key: str) -> Path:
    p = target_path(key)
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
    return p


def commit_of(key: str) -> str | None:
    import subprocess
    try:
        return subprocess.run(["git", "-C", str(target_path(key)), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=20).stdout.strip() or None
    except (OSError, subprocess.SubprocessError, TargetMissing):
        return None
