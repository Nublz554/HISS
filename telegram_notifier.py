#!/usr/bin/env python3
"""Telegram notification bridge for LOGIC_OLLAMA_PREEM."""

import requests
from pathlib import Path
import json

BASE_DIR = Path(r"{REPO_ROOT}/HISS")
CONFIG_FILE = BASE_DIR / "telegram_config.json"

# Load credentials from config file or use hardcoded fallback
def load_config():
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    # Fail closed -- no hardcoded fallback. A shipped default token cannot be rotated
    # and is a credential in the source tree. Callers must handle an empty config.
    return {}

def send_notification(message, config=None):
    """Send a message to the Telegram chat."""
    cfg = config or load_config()
    token = cfg.get("bot_token")
    chat_id = cfg.get("chat_id")
    if not token or not chat_id:
        # Refuse cleanly rather than raising KeyError. Missing credentials must be a
        # handled no-op, not a crash that takes down whatever called us.
        print("[NOTIFY] no credentials configured; notification skipped")
        return {"ok": False, "error": "no credentials configured"}
    
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {"chat_id": chat_id, "text": message}
    
    try:
        resp = requests.post(url, json=payload, timeout=10)
        return resp.json()
    except Exception as e:
        print(f"[NOTIFY] Telegram send failed: {e}")
        return {"ok": False, "error": str(e)}

def notify_task_update(agent, task, result):
    """Notify on major task lifecycle events."""
    status_emoji = {
        "dispatched": "📤",
        "completed": "✅",
        "failed": "❌",
        "blocked": "🚫"
    }
    emoji = status_emoji.get(result.get("status", ""), "⚙️")
    
    payload = task.get("payload", "N/A")
    if isinstance(payload, (dict, list)):
        payload_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    else:
        payload_text = str(payload)

    message = (
        f"{emoji} Agent {agent} — {result.get('status', 'unknown')}\n"
        f"Task: {payload_text[:100]}\n"
        f"Model: {task.get('model', 'unknown')}\n"
        f"Tokens: {task.get('estimated_tokens', 0)}\n"
        f"Result: {json.dumps(result.get('summary', {}), indent=2)[:300]}"
    )
    return send_notification(message)
