@echo off
cd /d "%~dp0"
rem Kept outside the project so OneDrive does not sync thousands of package files.
set "VENV=%LOCALAPPDATA%\threat-platform-v2\venv"
if not exist "%VENV%\Scripts\python.exe" (
    py -3 -c "import sys; sys.exit(sys.version_info < (3, 10))" || (
        echo Python 3.10 or newer is needed. Get it from https://www.python.org/downloads/
        pause
        exit /b 1
    )
    py -3 -m venv "%VENV%" || goto :failed
)
"%VENV%\Scripts\python" -m pip install -q -r requirements.txt || goto :failed
"%VENV%\Scripts\python" first_run.py || goto :failed
"%VENV%\Scripts\python" manage.py setup || goto :failed
echo.
echo Open http://127.0.0.1:8000/ in your browser. Press Ctrl+C here to stop.
"%VENV%\Scripts\python" manage.py runserver
pause
exit /b 0

:failed
echo.
echo Setup stopped because of the error above.
pause
exit /b 1
