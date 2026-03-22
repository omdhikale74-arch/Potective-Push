@echo off
title Protective Push — Setup
color 0A
cls

echo.
echo  +==========================================================+
echo  |                                                          |
echo  |    SSSSS EEEEE  CCCC  U   U RRRR  EEEEE                 |
echo  |    S     E     C      U   U R   R E                     |
echo  |    SSSSS EEEE  C      U   U RRRR  EEEE                  |
echo  |        S E     C      U   U R  R  E                     |
echo  |    SSSSS EEEEE  CCCC   UUU  R   R EEEEE                 |
echo  |                                                          |
echo  |    Protective Push — Enterprise Security Platform        |
echo  |    Desktop Edition  v2.0                                 |
echo  |                                                          |
echo  +==========================================================+
echo.
echo    Installing on: %COMPUTERNAME%
echo    Date: %DATE%  Time: %TIME%
echo.
echo  ----------------------------------------------------------
echo.

:: ── Step 1: Check Python ──────────────────────────────────────────────
echo  [STEP 1/5]  Checking Python installation...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo  [!] Python is NOT installed.
    echo.
    echo      Please install Python 3.8+ from:
    echo      https://www.python.org/downloads/
    echo.
    echo      IMPORTANT: Tick "Add Python to PATH" during install!
    echo.
    set /p DL="  Open Python download page? (y/n): "
    if /i "!DL!"=="y" start https://www.python.org/downloads/
    pause
    exit /b 1
)
for /f "tokens=2" %%v in ('python --version 2^>^&1') do set PY=%%v
echo  [OK] Python %PY% detected.

:: ── Step 2: Virtual environment ───────────────────────────────────────
echo.
echo  [STEP 2/5]  Setting up virtual environment...
if exist ".venv\Scripts\python.exe" (
    echo  [OK] Virtual environment already exists.
) else (
    python -m venv .venv
    if %errorlevel% neq 0 (
        echo  [!] Failed to create virtual environment.
        pause & exit /b 1
    )
    echo  [OK] Virtual environment created.
)
call .venv\Scripts\activate.bat

:: ── Step 3: Upgrade pip ───────────────────────────────────────────────
echo.
echo  [STEP 3/5]  Upgrading pip...
python -m pip install --upgrade pip --quiet
echo  [OK] pip up to date.

:: ── Step 4: Install packages ──────────────────────────────────────────
echo.
echo  [STEP 4/5]  Installing packages...
echo              (This may take 2-4 minutes on first run)
echo.

echo    Installing: customtkinter (modern UI)...
pip install customtkinter --quiet
if %errorlevel% neq 0 ( echo  [!] customtkinter failed. & pause & exit /b 1 )
echo    [OK] customtkinter

echo    Installing: psutil (system monitoring)...
pip install psutil --quiet
if %errorlevel% neq 0 ( echo  [WARN] psutil failed - system stats limited. )
echo    [OK] psutil

echo    Installing: requests (network checks)...
pip install requests --quiet
echo    [OK] requests

echo    Installing: pillow (icons)...
pip install pillow --quiet
echo    [OK] pillow

echo.
echo  [OK] All packages installed.

:: ── Step 5: Create launchers ──────────────────────────────────────────
echo.
echo  [STEP 5/5]  Creating launch shortcuts...

:: launch.bat
(
echo @echo off
echo title Protective Push
echo cd /d "%%~dp0"
echo call .venv\Scripts\activate.bat
echo python app.py
echo if %%errorlevel%% neq 0 pause
) > launch.bat
echo  [OK] launch.bat created.

:: Desktop shortcut
powershell -ExecutionPolicy Bypass -Command ^
  "try { $ws=New-Object -COM WScript.Shell; $s=$ws.CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Protective Push.lnk'); $s.TargetPath='%~dp0launch.bat'; $s.WorkingDirectory='%~dp0'; $s.Description='Protective Push Security Platform'; $s.Save(); Write-Host '[OK] Desktop shortcut created.' } catch { Write-Host '[INFO] Could not create shortcut.' }" 2>nul

:: Start menu shortcut
powershell -ExecutionPolicy Bypass -Command ^
  "try { $p=[Environment]::GetFolderPath('Programs')+'\Protective Push'; New-Item -ItemType Directory -Path $p -Force | Out-Null; $ws=New-Object -COM WScript.Shell; $s=$ws.CreateShortcut($p+'\Protective Push.lnk'); $s.TargetPath='%~dp0launch.bat'; $s.WorkingDirectory='%~dp0'; $s.Save(); Write-Host '[OK] Start menu shortcut created.' } catch { Write-Host '[INFO] Could not create start menu entry.' }" 2>nul

:: ── Done ──────────────────────────────────────────────────────────────
echo.
echo  +==========================================================+
echo  |                                                          |
echo  |   INSTALLATION COMPLETE!                                 |
echo  |                                                          |
echo  |   How to open Protective Push:                           |
echo  |                                                          |
echo  |   1.  Desktop shortcut  "Protective Push"                |
echo  |   2.  Start Menu  - Protective Push                      |
echo  |   3.  Double-click  launch.bat  in this folder           |
echo  |                                                          |
echo  |   The app opens as a real desktop window                 |
echo  |   — NO browser needed!                                   |
echo  |                                                          |
echo  +==========================================================+
echo.

set /p RUN="  Launch Protective Push now? (y/n): "
if /i "%RUN%"=="y" (
    echo.
    echo  Starting application...
    start "" launch.bat
)

echo.
echo  Press any key to close this installer...
pause >nul
