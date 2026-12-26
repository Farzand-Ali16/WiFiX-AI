@echo off
cd /d "%~dp0"
if not exist .venv (
    py -3 -m venv .venv || python -m venv .venv
)
.venv\Scripts\python -m pip install -r requirements.txt || goto :error
.venv\Scripts\python -m streamlit run app.py
goto :eof
:error
echo Installation failed. See docs\WINDOWS.md
pause
