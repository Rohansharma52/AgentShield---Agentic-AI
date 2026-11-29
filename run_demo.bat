@echo off
REM AgentShield one-click demo for Windows
cd /d "%~dp0"
echo.
echo  [1/5] Checking Python...
python --version || goto :err
if not exist .venv (
  echo  [2/5] Creating virtual environment ^(first run only^)...
  python -m venv .venv || goto :err
) else (
  echo  [2/5] Virtual environment found.
)
call .venv\Scripts\activate.bat
echo  [3/5] Installing packages ^(first run can take 2-5 minutes^)...
python -m pip install -q --disable-pip-version-check -r requirements-demo.txt || goto :err
echo        Optional image checks (OCR)...
python -m pip install -q --disable-pip-version-check rapidocr-onnxruntime opencv-python-headless pillow || python -m pip install -q --disable-pip-version-check rapidocr onnxruntime opencv-python-headless pillow || echo        Image checks skipped. Everything else works.
echo  [4/5] Building benchmark and training detector...
python launch.py data.build_dataset || goto :err
python launch.py ml.train_detector > nul || goto :err
python launch.py eval.run_eval || goto :err
python -c "import secrets,pathlib;p=pathlib.Path('secrets/owner_token.txt');p.parent.mkdir(exist_ok=True);(p.exists() and p.read_text().strip()) or p.write_text(secrets.token_urlsafe(24))" || goto :err
set /p OWNER_KEY=<secrets\owner_token.txt
echo.
echo  [5/5] AgentShield running at http://localhost:8000  (Ctrl+C to stop)
echo        Owner key (needed to approve actions): %OWNER_KEY%
start "" cmd /c "timeout /t 5 /nobreak >nul & start http://localhost:8000/#owner=%OWNER_KEY%"
python launch.py uvicorn server.app:app --port 8000
goto :eof

:err
echo.
echo  Something failed. Send a screenshot of this window.
pause
