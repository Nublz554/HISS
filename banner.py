#!/usr/bin/env python3
"""Startup banner for HISS.

On startup this prints the full Braille emblem (art/hiss_emblem_braille.txt) when the
terminal can encode it, and falls back to the small ASCII banner otherwise. A legacy
cp437 console cannot represent Braille at all, and a banner must never be the reason the
board fails to launch -- so the test is an actual encode check, not a platform guess.

Suppress entirely with HISS_NO_BANNER=1 (scripts, parsers, cron).
HISS_BANNER_FULL=0 skips the emblem and prints only the small banner.
HISS_BANNER_UNICODE=1 swaps the ASCII wordmark for a blocky Unicode one.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

VERSION = "1.0"

#: "slant" -- clean and modern, reads well in a monospace console.
ART_ASCII = r"""
    __  ________________
   / / / /  _/ ___/ ___/
  / /_/ // / \__ \\__ \
 / __  // / ___/ /__/ /
/_/ /_/___//____/____/
"""

#: The blocky cyberpunk variant. Pretty, but not safe on every console.
ART_UNICODE = """
██╗  ██╗██╗███████╗███████╗
██║  ██║██║██╔════╝██╔════╝
███████║██║███████╗███████╗
██╔══██║██║╚════██║╚════██║
██║  ██║██║███████║███████║
╚═╝  ╚═╝╚═╝╚══════╝╚══════╝
"""

TAGLINE = "Hierarchical Intelligence Scoring System"
MOTTO = "derive with AI, enforce with code"


def _encodable(text: str, stream) -> bool:
    enc = getattr(stream, "encoding", None) or "utf-8"
    try:
        text.encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


#: The full Braille emblem. ~50 lines, so it is opt-in (HISS_BANNER_FULL=1) rather than
#: printed on every init.
EMBLEM_FILE = Path(__file__).resolve().parent / "art" / "hiss_emblem_braille.txt"


def emblem(stream=sys.stdout) -> str:
    """The Braille emblem, or '' when this terminal cannot render it.

    A cp437 console cannot represent Braille at all -- encoding the art is the test,
    not a guess about the platform.
    """
    if not EMBLEM_FILE.exists():
        return ""
    art = EMBLEM_FILE.read_text(encoding="utf-8")
    return art.rstrip("\n") if _encodable(art, stream) else ""


def art(stream=sys.stdout) -> str:
    """ASCII art, falling back to ASCII if the console cannot encode Unicode."""
    if os.environ.get("HISS_BANNER_UNICODE") and _encodable(ART_UNICODE, stream):
        return ART_UNICODE.strip("\n")
    return ART_ASCII.strip("\n")


def scope_line() -> str:
    """One honest line about whether anything is dispatchable right now."""
    try:
        import scope as SCOPE

        artifact, error = SCOPE.load_scope(SCOPE.ARTIFACT_PATH)
        if not artifact:
            return "scope   : none loaded -- NOTHING IS DISPATCHABLE"
        ok, why = SCOPE.approval_is_valid(artifact)
        eng = artifact.get("engagement") or "?"
        if not ok:
            return f"scope   : {eng} INVALID ({why}) -- NOTHING IS DISPATCHABLE"
        allow = len(artifact.get("allow") or [])
        deny = len(artifact.get("deny") or [])
        return (f"scope   : {eng} APPROVED | {allow} allow, {deny} deny | "
                f"expires {artifact.get('expires', '?')}")
    except Exception as exc:  # a banner must never be the reason the board fails
        return f"scope   : unreadable ({type(exc).__name__}) -- NOTHING IS DISPATCHABLE"


def limb_line() -> str:
    """Per-limb count of tools that actually resolve on this host."""
    try:
        import json
        from pathlib import Path

        import tool_availability as TA

        agents_dir = Path(__file__).resolve().parent / "agents"
        parts = []
        for name in ("LEGS", "NOSE", "HANDS", "EYES"):
            cfg_file = agents_dir / name / "config.json"
            if not cfg_file.exists():
                parts.append(f"{name} --")
                continue
            cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            available, declared = TA.split_tools(cfg)
            parts.append(f"{name} {len(available)}/{len(available) + len(declared)}")
        total_ok = sum(int(p.split()[1].split("/")[0]) for p in parts if "/" in p)
        note = "" if total_ok else "   <-- no usable tools on this host"
        return "limbs   : " + " | ".join(parts) + note
    except Exception as exc:
        return f"limbs   : unavailable ({type(exc).__name__})"


def render(status: bool = True, stream=sys.stdout, wordmark: bool = True) -> str:
    """The text block. `wordmark=False` drops the ASCII art, for when the emblem
    has already been printed above it."""
    lines = []
    if wordmark:
        lines.append(art(stream))
    lines += [f"  {TAGLINE}   v{VERSION}", f"  {MOTTO}", ""]
    if status:
        lines += [scope_line(), limb_line(), ""]
    lines.append("  " + "-" * 60)
    return "\n".join(lines)


def show(status: bool = True, stream=sys.stdout, force: bool = False) -> None:
    """Print the banner. Silent when HISS_NO_BANNER is set, unless forced.

    The full Braille emblem is the default; HISS_BANNER_FULL=0 reverts to the small
    ASCII banner. If the terminal cannot encode Braille the emblem is skipped and the
    ASCII banner still prints -- the fallback is never a crash.
    """
    if not force and os.environ.get("HISS_NO_BANNER"):
        return

    emblem_shown = False
    if os.environ.get("HISS_BANNER_FULL", "1") != "0":
        art_text = emblem(stream)
        if art_text:
            print(art_text, file=stream)
            print(file=stream)
            emblem_shown = True
        else:
            print("  [Braille emblem needs a UTF-8 terminal -- ASCII banner below]\n",
                  file=stream)

    # the emblem REPLACES the ASCII wordmark; the tagline and status still print
    text = render(status=status, stream=stream, wordmark=not emblem_shown)
    try:
        print(text, file=stream)
    except UnicodeEncodeError:
        # Should be unreachable (art() checks), but never let decoration kill a run.
        print(ART_ASCII.strip("\n"), file=stream)


if __name__ == "__main__":
    show(force=True)
