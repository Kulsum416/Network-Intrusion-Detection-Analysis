@echo off
setlocal
cd /d "%~dp0"

if exist "%~dp0venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0venv\Scripts\python.exe"
) else if exist "%~dp0..\venv\Scripts\python.exe" (
    set "PYTHON_EXE=%~dp0..\venv\Scripts\python.exe"
) else (
    echo Could not find the project's virtual environment.
    echo Open this folder in VS Code and run:
    echo python -m venv venv
    echo venv\Scripts\activate
    echo pip install -r requirements.txt
    pause
    exit /b 1
)

if not exist "app.py" (
    echo app.py was not found. Make sure this launcher is in the project root.
    pause
    exit /b 1
)

"%PYTHON_EXE%" -m streamlit run app.py
pause
