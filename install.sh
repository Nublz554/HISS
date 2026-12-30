#!/usr/bin/env bash
# HISS - one-line setup for POSIX (Linux/macOS/WSL).
set -e
cd "$(dirname "$0")"
echo
echo " HISS installer - Hierarchical Intelligence Scoring System"
echo " --------------------------------------------------------"
echo
command -v python3 >/dev/null 2>&1 || { echo " [!] python3 not found. Install Python 3.11+."; exit 1; }
python3 --version
if [ ! -d .venv ]; then
  echo " [*] creating virtualenv .venv"
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
if [ -f requirements.txt ]; then
  echo " [*] installing requirements.txt"
  pip install -r requirements.txt
fi
echo
echo " [OK] HISS is ready."
echo
echo " Next steps:"
echo "   export HERMES_CHAT=hermes     # path to the hermes runtime the limbs dispatch through"
echo "   python logic_main.py --help"
echo "   python live_view.py --graph --progress"
