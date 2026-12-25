@echo off
cd /d "%~dp0"
python -c "import webview, psutil, pystray" 2>nul || python -m pip install -r requirements.txt || goto failed
start "" pythonw main.py
exit /b
:failed
echo Python 3.10 to 3.13 is required: https://www.python.org/downloads/
pause
