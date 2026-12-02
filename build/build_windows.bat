@echo off
setlocal enabledelayedexpansion

REM ============================================================================
REM GLOW Flow Link v0.1.0 — Native Windows 10/11 Onefile EXE Builder
REM Chay tu thu muc goc sau khi giai nen glow-flow-link-v0.1.0-win-src.zip:
REM   build\build_windows.bat
REM ============================================================================

cd /d "%~dp0\.."
echo == GLOW Flow Link v0.1.0 Windows Builder ==
echo Thu muc goc: %CD%

if not exist ".venv\Scripts\python.exe" (
    echo [1/4] Dang tao Python virtual environment (.venv)...
    py -3 -m venv .venv 2>nul
    if errorlevel 1 (
        python -m venv .venv
        if errorlevel 1 (
            echo LOI: Khong tim thay Python 3.11+ tren Windows. Hay cai Python truoc.
            exit /b 2
        )
    )
)

echo [2/4] Dang cai dat playwright + pyinstaller vao .venv...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 exit /b 2
".venv\Scripts\python.exe" -m pip install -r requirements.txt -r build\requirements-build.txt
if errorlevel 1 exit /b 2

echo [3/4] Dang dong goi glow-flow-link-0.1.0.exe (PyInstaller onefile)...
".venv\Scripts\python.exe" -B -m build.build_windows --build-exe
if errorlevel 1 (
    echo LOI: Dong goi PyInstaller that bai!
    exit /b 2
)

if not exist "dist\config.json" (
    copy /Y "config.json" "dist\config.json" >nul
)

echo [4/4] HOAN TAT!
echo   Binary  : %CD%\dist\glow-flow-link-0.1.0.exe
echo   SHA-256 : %CD%\dist\glow-flow-link-0.1.0.exe.sha256
echo   Config  : %CD%\dist\config.json (tao them dist\config.local.json chua license key)
echo.
echo Luu y SmartScreen: Ban noi bo chua ky EV Code-Signing. Khi Windows hien
echo "Windows protected your PC", kiem tra dung ma SHA-256 roi bam More info -^> Run anyway.
exit /b 0
