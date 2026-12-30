#!/usr/bin/env python3
"""Long-polling listener for Telegram chat -> LOGIC."""

import requests
import json
import time
from pathlib import Path
from telegram_notifier import send_notification

BASE_DIR = Path(r"{REPO_ROOT}/HISS")


def handle_plain_chat(text):
    """Answer ordinary chat synchronously without starting bug-bounty work."""
    import subprocess
    try:
        result = subprocess.run(
            ["hermes", "chat", "-q", text, "-Q"],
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

OFFSET_FILE = BASE_DIR / "chat_offset.txt"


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
    # NOTE: this was "\\n".join(...), i.e. a LITERAL backslash-n in the middle of the reply
    # rather than a line break. (patch_chat_twoway.py has the correct version; this file's
    # copy is a fallback path and was wrong.)
    return "\n".join(lines).strip() or "Hermes returned an empty response."


def get_config():
    cfg_file = BASE_DIR / "telegram_config.json"
    if cfg_file.exists():
        return json.loads(cfg_file.read_text())
    # No hardcoded fallback: a built-in token is a credential that cannot be rotated and
    # that ships in the source. Missing config -> empty dict -> callers fail closed.
    return {}


def is_authorised_sender(chat_id):
    """Is this sender the configured operator? Fails closed.

    The Telegram path is an INSTRUCTION channel: it drives the model, dispatches tasks, and
    can reset/halt the board. Containment does not apply -- the operator's message IS the
    instruction -- so it must be AUTHENTICATED instead. Without this check, anyone who can
    message the bot can dispatch scans and wipe state.
    """
    allowed = str(get_config().get("chat_id", "")).strip()
    if not allowed:
        return False
    return str(chat_id).strip() == allowed


def load_offset():
    if OFFSET_FILE.exists():
        return int(OFFSET_FILE.read_text().strip())
    return 0


def save_offset(offset):
    OFFSET_FILE.write_text(str(offset))


def poll_chat():
    """Poll for new messages. Returns list of new chat messages.

    The offset is deliberately NOT advanced here. It used to be saved for every fetched
    message before any of them were handled, so a crash mid-reply silently consumed the
    message: the user's text was gone and no reply ever came. The caller now acknowledges
    AFTER handling via ack_offset().
    """
    cfg = get_config()
    token = cfg.get("bot_token")
    if not token:
        print("[POLL] no bot_token configured; polling disabled (fail closed)")
        return []
    offset = load_offset()
    url = f"https://api.telegram.org/bot{token}/getUpdates"
    params = {"offset": offset + 1, "timeout": 30}

    try:
        resp = requests.get(url, params=params, timeout=35)
        data = resp.json()
        if not data.get("ok"):
            # Never let a failure look like "no messages": an unreadable poll and an empty
            # poll are different conditions and must not collapse into the same silent [].
            detail = str(data.get("description") or data)[:200]
            hint = " (another poller is holding this bot token)" if "Conflict" in detail else ""
            print(f"[POLL] getUpdates failed: {detail}{hint}")
            return []

        return data.get("result", [])
    except Exception as e:
        print(f"[POLL] getUpdates exception: {type(e).__name__}: {e}")
        return []


def ack_offset(messages):
    """Advance the stored offset past the messages the caller has now handled."""
    if not messages:
        return
    highest = max(m.get("update_id", 0) for m in messages)
    if highest:
        save_offset(highest)


def forward_to_logic(messages):
    """Forward chat messages to LOGIC for processing."""
    from logic_orchestrator import load_core_memory, save_core_memory
    from logic_main import handle_dispatch

    core = load_core_memory()
    if "chat_log" not in core:
        core["chat_log"] = []

    for msg in messages:
        update = msg.get("message", {})
        text = update.get("text", "")
        chat_id = update.get("chat", {}).get("id")
        # AUTHENTICATION before anything else. Checked BEFORE command parsing so that
        # /dispatch, /reset, /halt, /resume and plain chat are all gated by it.
        if not is_authorised_sender(chat_id):
            core["chat_log"].append({
                "direction": "incoming",
                "text": "[REJECTED: unauthorised sender]",
                "sender_id": str(chat_id),
                "timestamp": update.get("date", time.time()),
            })
            print(f"[AUTH] rejected message from unauthorised chat_id={chat_id}")
            continue

        # Log incoming message
        entry = {
            "direction": "incoming",
            "text": text,
            "timestamp": update.get("date", time.time())
        }
        core["chat_log"].append(entry)

        # Simple command parsing
        if text.startswith("/dispatch"):
            parts = text.split(" ", 2)
            if len(parts) >= 3:
                target_agent = parts[1]
                task_desc = parts[2]
                result = handle_dispatch(target_agent, task_desc)
                reply = f"Dispatch to {target_agent}: {'OK' if result else 'FAILED'}"
            else:
                reply = "Usage: /dispatch <agent> <task_description>"
        elif text.startswith("/status"):
            reply = f"Agent statuses: {json.dumps(core.get('agent_status', {}), indent=2)}"
        elif text.startswith("/reset"):
            from logic_main import reset_core_memory
            reset_core_memory()
            reply = "[LOGIC] Memory reset."
        elif text.startswith("/chat"):
            reply = "[LOGIC] Chat bridge online. Available: /dispatch, /status, /reset, /halt, /resume"
        elif text.startswith("/wake"):
            core["session_vars"]["halt_all"] = False
            save_core_memory(core)
            reply = "[LOGIC] Wake acknowledged. System online and work is active. Use /halt to pause."
        elif text.startswith("/resume"):
            core["session_vars"]["halt_all"] = False
            save_core_memory(core)
            reply = "[LOGIC] Bug bounty work RESUMED. Agents active."
        elif text.startswith("/halt"):
            core["session_vars"]["halt_all"] = True
            save_core_memory(core)
            reply = "[LOGIC] Bug bounty work HALTED. Agents paused until /resume."
        else:
            reply = handle_plain_chat(text)

        # Log and reply via Telegram
        core["chat_log"].append({
            "direction": "outgoing",
            "text": reply,
            "timestamp": time.time()
        })
        send_notification(reply)

    core["chat_log"] = core.get("chat_log", [])[-200:]
    save_core_memory(core)
