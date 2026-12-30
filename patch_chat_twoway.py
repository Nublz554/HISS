#!/usr/bin/env python3
"""chat_listener patch - two-way fallback to LLM for non-command chat.

FIX: Use synchronous hermes CLI call for plain chat (same as original handle_plain_chat)
instead of dispatching to EYES agent queue which never gets executed by the daemon.
The original handle_plain_chat works correctly - we just need to restore that path
while adding chat logging.
"""

import json
import time
import subprocess
from pathlib import Path

BASE_DIR = Path(r"{REPO_ROOT}/HISS")


def clean_hermes_output(output):
    """Return only assistant text from Hermes CLI output."""
    import re
    text = output.replace("╭", "")
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    ignored = ("╭", "╰", "│", "─", "Initializing agent", "Session:", "Title:", "Duration:", "Messages:", "Resume this session with:", "hermes --", "hermes -c")
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(ignored) or stripped.startswith("[LOGIC]"):
            continue
        lines.append(stripped)
    return "\n".join(lines).strip() or "Hermes returned an empty response."


def build_chat_prompt(text):
    """Build a bounded prompt containing recent orchestrator chat context."""
    core_file = Path(BASE_DIR) / "hermes_core.json"
    try:
        core = json.loads(core_file.read_text(encoding="utf-8")) if core_file.exists() else {}
    except (OSError, json.JSONDecodeError):
        core = {}
    recent = core.get("chat_log", [])[-20:]
    history = "\n".join(f"{x.get('direction')}: {x.get('text', '')}" for x in recent)
    return (
        "You are the chat-facing assistant under LOGIC orchestration. "
        "Bug-bounty work is paused unless explicitly resumed.\n"
        f"RECENT CHAT:\n{history}\n\nUSER:\n{text}"
    )


def handle_plain_chat(text):
    """Synchronous plain text answer via hermes CLI with chat context."""
    try:
        result = subprocess.run(
            ["hermes", "chat", "-q", build_chat_prompt(text), "-Q"],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=str(BASE_DIR),
        )
        if result.returncode == 0 and result.stdout.strip():
            return clean_hermes_output(result.stdout)[-3800:]
        error = result.stderr.strip() or "Hermes returned no response."
        return f"[LOGIC] Chat backend failed: {error[:500]}"
    except subprocess.TimeoutExpired:
        return "[LOGIC] Chat backend timed out; bug-bounty work remains halted."
    except Exception as exc:
        return f"[LOGIC] Chat backend error: {exc}"


# Monkey-patch forward_to_logic
import chat_listener as cl

_orig_forward = cl.forward_to_logic


def _patched_forward(messages):
    """Patched forward that handles plain chat synchronously via hermes CLI,
    while preserving command handling from the original forward_to_logic."""
    from logic_orchestrator import load_core_memory, save_core_memory
    from logic_main import handle_dispatch
    from telegram_notifier import send_notification

    core = load_core_memory()
    if "chat_log" not in core:
        core["chat_log"] = []
    if "session_vars" not in core:
        core["session_vars"] = {}

    for msg in messages:
        update = msg.get("message", {})
        text = update.get("text", "")
        chat_id = update.get("chat", {}).get("id")

        # AUTHENTICATION -- the same gate as chat_listener.forward_to_logic. This function
        # REPLACES that one (see the assignment at the bottom of this file), so the check
        # must live here too or the monkey-patch silently bypasses it.
        if not cl.is_authorised_sender(chat_id):
            core["chat_log"].append({
                "direction": "incoming",
                "text": "[REJECTED: unauthorised sender]",
                "sender_id": str(chat_id),
                "timestamp": update.get("date", time.time()),
            })
            print(f"[AUTH] rejected message from unauthorised chat_id={chat_id}")
            continue

        # Non-text messages (photo, sticker, voice note, document) carry NO "text" key, so
        # `text` is "" and the old flow fell straight through to handle_plain_chat("") --
        # spending a full hermes CLI call to answer nothing, then replying with the bare
        # "Hermes returned an empty response." Answer honestly and cheaply instead.
        if not text or not text.strip():
            kind = next((k for k in ("photo", "voice", "video", "sticker", "document", "audio",
                                     "location", "contact", "poll") if k in update), "empty")
            reply = f"[LOGIC] I can only read text messages (got: {kind}). Reply as text."
            core["chat_log"].append({
                "direction": "incoming",
                "text": f"[{kind} message, no text]",
                "timestamp": update.get("date", time.time()),
            })
            core["chat_log"].append({
                "direction": "outgoing",
                "text": reply,
                "timestamp": time.time(),
            })
            print(f"[CHAT] non-text message ({kind}); answered without a model call")
            send_notification(reply)
            continue

        entry = {
            "direction": "incoming",
            "text": text,
            "timestamp": update.get("date", time.time()),
        }
        core["chat_log"].append(entry)

        if text.startswith("/dispatch"):
            parts = text.split(" ", 2)
            if len(parts) >= 3:
                target_agent = parts[1]
                task_desc = parts[2]
                result = handle_dispatch(target_agent, task_desc)
                reply = f"Dispatch to {target_agent}: {'OK' if result else 'FAILED'}"
            else:
                reply = "Usage: /dispatch <agent> <task>"
        elif text.startswith("/status"):
            reply = f"Agent statuses: {json.dumps(core.get('agent_status', {}), indent=2)}"
        elif text.startswith("/reset"):
            from logic_main import reset_core_memory
            reset_core_memory()
            reply = "[LOGIC] Memory reset."
        elif text.startswith("/wake"):
            core["session_vars"]["halt_all"] = False
            save_core_memory(core)
            reply = "[LOGIC] Wake acknowledged. System online. Bug bounty work HALTED until /resume."
        elif text.startswith("/resume"):
            core["session_vars"]["halt_all"] = False
            save_core_memory(core)
            reply = "[LOGIC] Bug bounty work RESUMED. Agents active."
        elif text.startswith("/halt"):
            core["session_vars"]["halt_all"] = True
            save_core_memory(core)
            reply = "[LOGIC] Bug bounty work HALTED. Agents paused until /resume."
        elif text.startswith("/"):
            reply = f"[LOGIC] Unknown command: {text.split()[0]}"
        else:
            # Two-way chat fallback - use synchronous hermes CLI call
            result_text = handle_plain_chat(text)
            reply = result_text

        # Log outgoing message and notify
        core["chat_log"].append({
            "direction": "outgoing",
            "text": reply,
            "timestamp": time.time(),
        })
        send_notification(reply)

    # Cap the log. hermes_core.json is fully rewritten on every message and build_chat_prompt
    # embeds the tail of this list in EVERY prompt, so an unbounded chat_log makes each
    # round-trip progressively slower and more expensive. Keep a rolling window.
    core["chat_log"] = core.get("chat_log", [])[-200:]
    save_core_memory(core)


cl.forward_to_logic = _patched_forward
print("[PATCH] chat_listener two-way chat enabled (synchronous hermes CLI fallback)")
