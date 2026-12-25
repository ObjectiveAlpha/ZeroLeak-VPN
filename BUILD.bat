@echo off
cd /d "%~dp0"
python -m pip install -r requirements-build.txt || goto failed
python build_exe.py %* || goto failed
pause
exit /b
:failed
echo The build did not finish. The reason is shown above.
pause
