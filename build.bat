@echo off
title Protective Push — Build EXE
color 0A

echo.
echo  ============================================================
echo    Protective Push — Build Desktop .EXE
echo  ============================================================
echo.

:: Check Python
python --version >nul 2>&1 || (echo [ERROR] Python not found. & pause & exit /b 1)
echo [OK] Python found.

:: Install build deps
echo.
echo  Installing build dependencies...
pip install customtkinter psutil pyinstaller --quiet
echo  [OK] Dependencies installed.

:: Build EXE
echo.
echo  Building EXE (this takes 1-3 minutes)...
echo.

pyinstaller ^
  --onefile ^
  --windowed ^
  --name "Protective Push" ^
  --add-data "app.py;." ^
  --hidden-import customtkinter ^
  --hidden-import psutil ^
  --hidden-import PIL ^
  --hidden-import PIL._tkinter_finder ^
  --collect-all customtkinter ^
  app.py

if %errorlevel% neq 0 (
    echo.
    echo  [ERROR] Build failed. See errors above.
    pause
    exit /b 1
)

echo.
echo  ============================================================
echo    BUILD COMPLETE!
echo    Your EXE is at:  dist\Protective Push.exe
echo  ============================================================
echo.

set /p OPEN="Open the dist folder now? (y/n): "
if /i "%OPEN%"=="y" explorer dist

pause
