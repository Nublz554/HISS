@echo off
setlocal
REM HISS - one-line setup for Windows.
REM   git clone ... && start.bat
echo.
echo  HISS installer - Hierarchical Intelligence Scoring System
echo  -----------------------------------------------
echo.
REM 1) Python present?
where python >nul 2>nul
if errorlevel 1 (
  echo  [!] Python not on PATH. Install Python 3.11+ first: https://www.python.org/downloads/
  goto :need_python
)
python --version
REM 2) venv
if not exist ".venv" (
  echo  [*] creating virtualenv .venv
  python -m venv .venv
)
call .venv\Scripts\activate.bat
REM 3) deps - HISS is stdlib-only so there is nothing to install here,
REM    but a pyproject/requirements file is honoured if you add one later.
if exist requirements.txt (
  echo  [*] installing requirements.txt
  python -m pip install -r requirements.txt
)
echo.
echo  [OK] HISS is ready.
echo.
echo  Next steps:
echo    set HERMES_CHAT=hermes            (path to the hermes runtime the limbs dispatch through)
echo    python logic_main.py --help
echo    python live_view.py --graph --progress
echo.
goto :eof
:need_python
echo.
echo  Install Python 3.11+ (check "Add to PATH"), reopen this prompt, then run start.bat again.
:end
